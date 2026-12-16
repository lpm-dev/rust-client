//! Raw `libxpc` client transport for macOS (`dev.lpm.vault.agent`).
//!
//! Classifies connection failures in the exact order required by the protocol:
//! 1. `sandbox_check(mach-lookup)` denied -> `SandboxDetected`
//! 2. `bootstrap_look_up` returning `1102` -> `HelperOff`
//! 3. `hello` with `xpc_connection_set_peer_code_signing_requirement` ->
//!    `HelperImpostor` / `SessionRefused` / `HelperIncompatible` /
//!    `HelperUnresponsive`.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use block2::RcBlock;
use lpm_broker_protocol::{
    AGENT_MACH_SERVICE, BrokerError, BrokerErrorCode, BrokerWireRequestRef, BrokerWireResponse,
    HelloRequest, NoticeRequest, cli_agent_peer_requirement, decode_payload, encode_payload,
    encode_payload_with_capacity,
};

use crate::{BrokerTransport, TransportError, sandbox_detected_message, validate_hello_reply};

const BOOTSTRAP_UNKNOWN_SERVICE: c_int = 1102;
const XPC_CONNECTION_MACH_SERVICE_USER_SESSION: u64 = 0;
const PAYLOAD_KEY: &CStr = c"payload";
const AGENT_MACH_SERVICE_CSTR: &CStr = c"dev.lpm.vault.agent";

#[cfg(debug_assertions)]
const CLI_AGENT_PEER_REQUIREMENT_CSTR: &CStr = c"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"823S8YKMRW\" and identifier \"dev.lpm.vault.agent\"";

#[cfg(not(debug_assertions))]
const CLI_AGENT_PEER_REQUIREMENT_CSTR: &CStr = c"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"823S8YKMRW\" and identifier \"dev.lpm.vault.agent\" and notarized";

type XpcObject = *mut c_void;
type XpcConnection = *mut c_void;
type XpcType = *const c_void;
type DispatchQueue = *mut c_void;
type MachPort = u32;

const DISPATCH_QUEUE_SERIAL: *const c_void = ptr::null();
const DISPATCH_TIME_NOW: u64 = 0;
const NOTICE_TIMEOUT_NS: i64 = 2_000_000_000;

unsafe extern "C" {
    static bootstrap_port: MachPort;
    static mach_task_self_: MachPort;

    fn bootstrap_look_up(bp: MachPort, service_name: *const c_char, sp: *mut MachPort) -> c_int;
    fn mach_port_deallocate(task: MachPort, name: MachPort) -> c_int;

    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> DispatchQueue;
    fn dispatch_retain(object: *mut c_void);
    fn dispatch_release(object: *mut c_void);
    fn dispatch_time(when: u64, delta: i64) -> u64;
    fn dispatch_after(when: u64, queue: DispatchQueue, block: *const c_void);

    static _xpc_type_dictionary: c_void;
    static _xpc_type_error: c_void;
    static _xpc_error_connection_interrupted: c_void;
    static _xpc_error_connection_invalid: c_void;
    static _xpc_error_key_description: *const c_char;

    fn xpc_connection_create_mach_service(
        name: *const c_char,
        targetq: DispatchQueue,
        flags: u64,
    ) -> XpcConnection;
    fn xpc_connection_set_event_handler(conn: XpcConnection, handler: *const c_void);
    fn xpc_connection_resume(conn: XpcConnection);
    fn xpc_connection_cancel(conn: XpcConnection);
    fn xpc_connection_send_message(conn: XpcConnection, message: XpcObject);
    fn xpc_connection_send_message_with_reply(
        conn: XpcConnection,
        message: XpcObject,
        replyq: DispatchQueue,
        handler: *const c_void,
    );

    fn xpc_dictionary_create(
        keys: *const *const c_char,
        values: *const XpcObject,
        count: usize,
    ) -> XpcObject;
    fn xpc_dictionary_set_data(
        xdict: XpcObject,
        key: *const c_char,
        bytes: *const c_void,
        length: usize,
    );
    fn xpc_dictionary_get_data(
        xdict: XpcObject,
        key: *const c_char,
        length_out: *mut usize,
    ) -> *const c_void;
    fn xpc_dictionary_get_string(xdict: XpcObject, key: *const c_char) -> *const c_char;
    fn xpc_get_type(object: XpcObject) -> XpcType;
    fn xpc_release(object: XpcObject);
}

type SetPeerRequirementFn = unsafe extern "C" fn(XpcConnection, *const c_char) -> c_int;

static SET_PEER_REQUIREMENT: OnceLock<Option<SetPeerRequirementFn>> = OnceLock::new();

fn resolve_set_peer_requirement() -> Option<SetPeerRequirementFn> {
    *SET_PEER_REQUIREMENT.get_or_init(|| {
        // Dynamically resolve `xpc_connection_set_peer_code_signing_requirement`
        // (macOS 12+) so we fail closed cleanly on unsupported OS versions without
        // weak-symbol linker noise at older deployment targets.
        let sym = unsafe {
            libc::dlsym(
                libc::RTLD_DEFAULT,
                c"xpc_connection_set_peer_code_signing_requirement".as_ptr(),
            )
        };
        if sym.is_null() {
            None
        } else {
            // SAFETY: symbol signature matches Apple's `<xpc/connection.h>`.
            Some(unsafe { std::mem::transmute::<*mut c_void, SetPeerRequirementFn>(sym) })
        }
    })
}

/// Checks step 1 (`sandbox_check`) and step 2 (`bootstrap_look_up`) before
/// opening an XPC connection or allocating a dispatch queue.
fn preflight_mach_service() -> Result<(), BrokerError> {
    debug_assert_eq!(
        AGENT_MACH_SERVICE_CSTR.to_str().ok(),
        Some(AGENT_MACH_SERVICE)
    );
    // SAFETY: `getpid` has no preconditions and cannot fail.
    let pid = unsafe { libc::getpid() };
    if lpm_common::platform::macos_mach_lookup_denied(pid, AGENT_MACH_SERVICE_CSTR) == Some(true) {
        return Err(BrokerError::new(
            BrokerErrorCode::SandboxDetected,
            sandbox_detected_message(),
        ));
    }
    let mut port: MachPort = 0;
    // SAFETY: `bootstrap_port` is the process's bootstrap port and
    // `AGENT_MACH_SERVICE_CSTR` is a static NUL-terminated C string.
    let kr =
        unsafe { bootstrap_look_up(bootstrap_port, AGENT_MACH_SERVICE_CSTR.as_ptr(), &mut port) };
    if kr == 0 {
        if port != 0 {
            // SAFETY: `port` is a valid send right returned by `bootstrap_look_up`.
            unsafe {
                mach_port_deallocate(mach_task_self_, port);
            }
        }
        return Ok(());
    }
    if kr == BOOTSTRAP_UNKNOWN_SERVICE {
        return Err(BrokerError::default_for(BrokerErrorCode::HelperOff));
    }
    Err(BrokerError::new(
        BrokerErrorCode::HelperOff,
        format!("unable to look up LPM Vault helper service (Mach error {kr})"),
    ))
}

type ReplyOutcome = Result<BrokerWireResponse, TransportError>;
type ReplyWaiter = Arc<(Mutex<Option<ReplyOutcome>>, Condvar)>;
#[derive(Default)]
struct ConnState {
    interrupted: AtomicBool,
    invalidated: AtomicBool,
}

type PendingNoticeSlot = Arc<Mutex<Option<usize>>>;
const MAX_PENDING_NOTICE_CONNS: usize = 8;

fn close_notice_slot(slot: &PendingNoticeSlot) {
    if let Ok(mut guard) = slot.lock()
        && let Some(conn_addr) = guard.take()
    {
        let conn = conn_addr as XpcConnection;
        unsafe {
            xpc_connection_cancel(conn);
            xpc_release(conn);
        }
    }
}

struct RetainedQueue(DispatchQueue);

// SAFETY: Apple `dispatch_queue_t` is thread-safe and refcounted via
// `dispatch_retain` / `dispatch_release`.
unsafe impl Send for RetainedQueue {}
unsafe impl Sync for RetainedQueue {}

impl RetainedQueue {
    unsafe fn retain(queue: DispatchQueue) -> Self {
        unsafe {
            dispatch_retain(queue);
        }
        Self(queue)
    }
}

impl Drop for RetainedQueue {
    fn drop(&mut self) {
        unsafe {
            dispatch_release(self.0);
        }
    }
}

/// Sends a message over a raw `libxpc` connection to `dev.lpm.vault.agent`.
pub(crate) struct MacosXpcTransport {
    queue: Option<DispatchQueue>,
    conn: Option<XpcConnection>,
    conn_state: Option<Arc<ConnState>>,
    hello_verified: bool,
    pending_notices: Vec<PendingNoticeSlot>,
}

// SAFETY: `MacosXpcTransport` synchronizes access through `&mut self`, and both
// `dispatch_queue_t` and `xpc_connection_t` are thread-safe Apple OS objects.
unsafe impl Send for MacosXpcTransport {}

impl MacosXpcTransport {
    pub(crate) fn new() -> Self {
        debug_assert_eq!(
            CLI_AGENT_PEER_REQUIREMENT_CSTR.to_str().ok(),
            Some(cli_agent_peer_requirement())
        );
        Self {
            queue: None,
            conn: None,
            conn_state: None,
            hello_verified: false,
            pending_notices: Vec::new(),
        }
    }

    fn ensure_queue(&mut self) -> Result<DispatchQueue, BrokerError> {
        if let Some(q) = self.queue {
            return Ok(q);
        }
        let q =
            unsafe { dispatch_queue_create(c"dev.lpm.cli.broker".as_ptr(), DISPATCH_QUEUE_SERIAL) };
        if q.is_null() {
            return Err(BrokerError::new(
                BrokerErrorCode::HelperUnresponsive,
                "failed to create XPC dispatch queue",
            ));
        }
        self.queue = Some(q);
        Ok(q)
    }

    fn create_verified_connection(
        queue: DispatchQueue,
    ) -> Result<(XpcConnection, Arc<ConnState>), BrokerError> {
        let set_req = resolve_set_peer_requirement().ok_or_else(|| {
            BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "macOS 12 or later is required for verified XPC connections to LPM Vault Agent",
            )
        })?;

        // SAFETY: static C string and live serial dispatch queue.
        let conn = unsafe {
            xpc_connection_create_mach_service(
                AGENT_MACH_SERVICE_CSTR.as_ptr(),
                queue,
                XPC_CONNECTION_MACH_SERVICE_USER_SESSION,
            )
        };
        if conn.is_null() {
            return Err(BrokerError::default_for(BrokerErrorCode::HelperOff));
        }

        let rc = unsafe { set_req(conn, CLI_AGENT_PEER_REQUIREMENT_CSTR.as_ptr()) };
        if rc != 0 {
            unsafe {
                xpc_connection_cancel(conn);
                xpc_release(conn);
            }
            return Err(BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                format!("failed to install XPC peer code-signing requirement (code {rc})"),
            ));
        }

        let state = Arc::new(ConnState::default());
        let state_for_handler = Arc::clone(&state);
        let conn_addr = conn as usize;
        let handler: RcBlock<dyn Fn(XpcObject)> = RcBlock::new(move |event: XpcObject| {
            // SAFETY: event is a live XPC object passed by libxpc.
            unsafe {
                if !event.is_null() && xpc_get_type(event) == ptr::addr_of!(_xpc_type_error) {
                    if event.cast_const() == ptr::addr_of!(_xpc_error_connection_interrupted) {
                        // Do NOT cancel on CONNECTION_INTERRUPTED so in-flight
                        // replies still surface `Interrupted` (triggering the
                        // 12 s re-hello retry) instead of `CONNECTION_INVALID`.
                        state_for_handler.interrupted.store(true, Ordering::Release);
                    } else {
                        state_for_handler.invalidated.store(true, Ordering::Release);
                        xpc_connection_cancel(conn_addr as XpcConnection);
                    }
                }
            }
        });
        unsafe {
            xpc_connection_set_event_handler(conn, &*handler as *const _ as *const c_void);
            xpc_connection_resume(conn);
        }

        Ok((conn, state))
    }

    fn ensure_connection(&mut self) -> Result<(XpcConnection, DispatchQueue), BrokerError> {
        if let Some(conn) = self.conn
            && let Some(queue) = self.queue
        {
            return Ok((conn, queue));
        }
        preflight_mach_service()?;
        let queue = self.ensure_queue()?;
        let (conn, state) = Self::create_verified_connection(queue)?;
        self.conn = Some(conn);
        self.conn_state = Some(state);
        self.hello_verified = false;
        Ok((conn, queue))
    }

    fn drop_connection(&mut self) {
        self.hello_verified = false;
        self.conn_state = None;
        if let Some(conn) = self.conn.take() {
            unsafe {
                xpc_connection_cancel(conn);
                xpc_release(conn);
            }
        }
    }
    fn prune_pending_notices(&mut self) {
        self.pending_notices
            .retain(|slot| slot.lock().ok().is_some_and(|guard| guard.is_some()));
    }

    fn cancel_all_pending_notices(&mut self) {
        for slot in self.pending_notices.drain(..) {
            close_notice_slot(&slot);
        }
    }
}

impl Drop for MacosXpcTransport {
    fn drop(&mut self) {
        self.cancel_all_pending_notices();
        self.drop_connection();
        if let Some(queue) = self.queue.take() {
            unsafe {
                dispatch_release(queue);
            }
        }
    }
}

impl BrokerTransport for MacosXpcTransport {
    fn round_trip(
        &mut self,
        request: BrokerWireRequestRef<'_>,
        timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError> {
        // Observe any idle interruption or invalidation before sending.
        if let Some(state) = self.conn_state.as_ref()
            && (state.interrupted.load(Ordering::Acquire)
                || state.invalidated.load(Ordering::Acquire))
        {
            self.drop_connection();
            if !request.is_hello() {
                return Err(TransportError::PreSendInterrupted);
            }
        }

        if !request.is_hello() && !self.hello_verified {
            return Err(TransportError::Broker(BrokerError::default_for(
                BrokerErrorCode::HelperOff,
            )));
        }

        let (conn, queue) = self.ensure_connection().map_err(TransportError::Broker)?;
        let payload = encode_payload_with_capacity(&request, request.estimated_encoded_bytes())
            .map_err(|msg| {
                TransportError::Broker(BrokerError::new(BrokerErrorCode::HelperIncompatible, msg))
            })?;

        let msg = unsafe { xpc_dictionary_create(ptr::null(), ptr::null(), 0) };
        if msg.is_null() {
            return Err(TransportError::Broker(BrokerError::new(
                BrokerErrorCode::HelperUnresponsive,
                "failed to allocate XPC dictionary",
            )));
        }
        unsafe {
            xpc_dictionary_set_data(
                msg,
                PAYLOAD_KEY.as_ptr(),
                payload.as_ptr().cast::<c_void>(),
                payload.len(),
            );
        }

        let waiter: ReplyWaiter = Arc::new((Mutex::new(None), Condvar::new()));
        let waiter_for_block = Arc::clone(&waiter);

        let reply_block: RcBlock<dyn Fn(XpcObject)> = RcBlock::new(move |reply: XpcObject| {
            let outcome = unsafe { parse_xpc_reply(reply) };
            let (lock, cvar) = &*waiter_for_block;
            if let Ok(mut guard) = lock.lock() {
                *guard = Some(outcome);
                cvar.notify_one();
            }
        });

        unsafe {
            xpc_connection_send_message_with_reply(
                conn,
                msg,
                queue,
                &*reply_block as *const _ as *const c_void,
            );
            xpc_release(msg);
        }

        let deadline = Instant::now() + timeout;
        let (lock, cvar) = &*waiter;
        let outcome = {
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(_) => {
                    self.drop_connection();
                    return Err(TransportError::Broker(BrokerError::default_for(
                        BrokerErrorCode::HelperUnresponsive,
                    )));
                }
            };
            while guard.is_none() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next_guard, wait_res) = match cvar.wait_timeout(guard, remaining) {
                    Ok(pair) => pair,
                    Err(_) => {
                        self.drop_connection();
                        return Err(TransportError::Broker(BrokerError::default_for(
                            BrokerErrorCode::HelperUnresponsive,
                        )));
                    }
                };
                guard = next_guard;
                if wait_res.timed_out() {
                    break;
                }
            }
            guard.take()
        };

        let Some(outcome) = outcome else {
            // Drop/cancel the connection immediately; `waiter` is Arc-owned so
            // any late cancellation reply safely writes and drops with zero stall.
            self.drop_connection();
            return Err(TransportError::Broker(BrokerError::default_for(
                BrokerErrorCode::HelperUnresponsive,
            )));
        };

        match &outcome {
            Ok(BrokerWireResponse::Hello(resp))
                if request.is_hello() && validate_hello_reply(resp).is_ok() =>
            {
                self.hello_verified = true;
            }
            Ok(_) if request.is_hello() => {
                self.drop_connection();
            }
            Err(TransportError::Interrupted)
            | Err(TransportError::Broker(BrokerError {
                code:
                    BrokerErrorCode::HelperImpostor
                    | BrokerErrorCode::HelperOff
                    | BrokerErrorCode::HelperUnresponsive,
                ..
            })) => {
                self.drop_connection();
            }
            _ => {}
        }

        outcome
    }

    fn is_connection_hello_verified(&self) -> bool {
        if !self.hello_verified || self.conn.is_none() {
            return false;
        }
        self.conn_state.as_ref().is_none_or(|state| {
            !state.interrupted.load(Ordering::Acquire) && !state.invalidated.load(Ordering::Acquire)
        })
    }

    fn take_was_interrupted(&mut self) -> bool {
        if let Some(state) = self.conn_state.as_ref()
            && state.interrupted.load(Ordering::Acquire)
        {
            self.drop_connection();
            return true;
        }
        false
    }

    fn send_notices_nonblocking(&mut self, notices: &[NoticeRequest], client_version: &str) {
        if notices.is_empty() {
            return;
        }

        // Fast path: reuse an already hello-verified connection.
        if self.is_connection_hello_verified()
            && let Some(conn) = self.conn
        {
            for notice in notices {
                if let Ok(notice_payload) = encode_payload(&BrokerWireRequestRef::Notice(notice)) {
                    unsafe {
                        send_xpc_payload_no_reply(conn, &notice_payload);
                    }
                }
            }
            return;
        }

        // Cold path: verify Agent via preflight + secret-free `hello`
        // asynchronously before encoding or sending any notices, so a dormant
        // helper does zero JSON work and a squatter never receives vault_id /
        // home_digest on an unverified connection.
        if preflight_mach_service().is_err() {
            return;
        }
        self.prune_pending_notices();
        if self.pending_notices.len() >= MAX_PENDING_NOTICE_CONNS {
            let oldest = self.pending_notices.remove(0);
            close_notice_slot(&oldest);
        }
        let Ok(queue) = self.ensure_queue() else {
            return;
        };
        let hello = HelloRequest::current(client_version);
        let Ok(hello_payload) = encode_payload(&BrokerWireRequestRef::Hello(&hello)) else {
            return;
        };
        let mut notice_payloads = Vec::with_capacity(notices.len());
        for notice in notices {
            if let Ok(payload) = encode_payload(&BrokerWireRequestRef::Notice(notice)) {
                notice_payloads.push(payload);
            }
        }
        if notice_payloads.is_empty() {
            return;
        }
        let Ok((conn, _state)) = Self::create_verified_connection(queue) else {
            return;
        };
        let hello_msg = unsafe { make_xpc_message(&hello_payload) };
        if hello_msg.is_null() {
            unsafe {
                xpc_connection_cancel(conn);
                xpc_release(conn);
            }
            return;
        }

        let slot: PendingNoticeSlot = Arc::new(Mutex::new(Some(conn as usize)));
        let reply_slot = Arc::clone(&slot);
        let retained_queue = unsafe { RetainedQueue::retain(queue) };
        let reply_block: RcBlock<dyn Fn(XpcObject)> = RcBlock::new(move |reply: XpcObject| {
            let verified = matches!(
                unsafe { parse_xpc_reply(reply) },
                Ok(BrokerWireResponse::Hello(ref resp)) if validate_hello_reply(resp).is_ok()
            );
            let mut close_now = true;
            if verified
                && let Ok(guard) = reply_slot.lock()
                && let Some(conn_addr) = *guard
            {
                let live_conn = conn_addr as XpcConnection;
                if let Some((last, preceding)) = notice_payloads.split_last() {
                    for payload in preceding {
                        unsafe {
                            send_xpc_payload_no_reply(live_conn, payload);
                        }
                    }
                    let notice_msg = unsafe { make_xpc_message(last) };
                    if !notice_msg.is_null() {
                        let ack_slot = Arc::clone(&reply_slot);
                        let ack_block: RcBlock<dyn Fn(XpcObject)> = RcBlock::new(move |_| {
                            close_notice_slot(&ack_slot);
                        });
                        unsafe {
                            xpc_connection_send_message_with_reply(
                                live_conn,
                                notice_msg,
                                retained_queue.0,
                                &*ack_block as *const _ as *const c_void,
                            );
                            xpc_release(notice_msg);
                        }
                        close_now = false;
                    }
                }
            }
            if close_now {
                close_notice_slot(&reply_slot);
            }
        });

        // Send `hello_msg` while holding `slot.lock()` and BEFORE arming the
        // 2 s timeout or registering in `self.pending_notices`, so neither
        // `reply_block` nor `timeout_block` nor `Drop` can release `conn`
        // while this send is in progress.
        let still_active = {
            let guard = slot.lock();
            if let Ok(guard) = guard
                && let Some(conn_addr) = *guard
            {
                unsafe {
                    xpc_connection_send_message_with_reply(
                        conn_addr as XpcConnection,
                        hello_msg,
                        queue,
                        &*reply_block as *const _ as *const c_void,
                    );
                    xpc_release(hello_msg);
                }
                true
            } else {
                unsafe {
                    xpc_release(hello_msg);
                }
                false
            }
        };

        if still_active {
            // Bound cold-notice connection lifetime at 2 s so a stopped or hung
            // Agent never leaks an untracked XPC connection.
            let timeout_slot = Arc::clone(&slot);
            let timeout_block: RcBlock<dyn Fn()> = RcBlock::new(move || {
                close_notice_slot(&timeout_slot);
            });
            unsafe {
                let deadline = dispatch_time(DISPATCH_TIME_NOW, NOTICE_TIMEOUT_NS);
                dispatch_after(
                    deadline,
                    queue,
                    &*timeout_block as *const _ as *const c_void,
                );
            }
            self.pending_notices.push(slot);
        }
    }

    fn reset(&mut self) {
        self.drop_connection();
    }
}

unsafe fn make_xpc_message(payload: &[u8]) -> XpcObject {
    let msg = unsafe { xpc_dictionary_create(ptr::null(), ptr::null(), 0) };
    if !msg.is_null() {
        unsafe {
            xpc_dictionary_set_data(
                msg,
                PAYLOAD_KEY.as_ptr(),
                payload.as_ptr().cast::<c_void>(),
                payload.len(),
            );
        }
    }
    msg
}

unsafe fn send_xpc_payload_no_reply(conn: XpcConnection, payload: &[u8]) {
    let msg = unsafe { make_xpc_message(payload) };
    if !msg.is_null() {
        unsafe {
            xpc_connection_send_message(conn, msg);
            xpc_release(msg);
        }
    }
}

unsafe fn parse_xpc_reply(reply: XpcObject) -> Result<BrokerWireResponse, TransportError> {
    if reply.is_null() {
        return Err(TransportError::Broker(BrokerError::default_for(
            BrokerErrorCode::HelperUnresponsive,
        )));
    }
    let kind = unsafe { xpc_get_type(reply) };
    if kind == ptr::addr_of!(_xpc_type_error) {
        if reply.cast_const() == ptr::addr_of!(_xpc_error_connection_interrupted) {
            return Err(TransportError::Interrupted);
        }
        let desc_ptr = unsafe { xpc_dictionary_get_string(reply, _xpc_error_key_description) };
        let desc = if desc_ptr.is_null() {
            ""
        } else {
            unsafe { CStr::from_ptr(desc_ptr) }
                .to_str()
                .unwrap_or_default()
        };
        if desc.contains("Code Signing Requirement")
            || desc.contains("Peer Forbidden")
            || desc.contains("-67050")
        {
            return Err(TransportError::Broker(BrokerError::default_for(
                BrokerErrorCode::HelperImpostor,
            )));
        }
        if reply.cast_const() == ptr::addr_of!(_xpc_error_connection_invalid) {
            return Err(TransportError::Broker(BrokerError::default_for(
                BrokerErrorCode::HelperOff,
            )));
        }
        return Err(TransportError::Broker(BrokerError::new(
            BrokerErrorCode::HelperUnresponsive,
            if desc.is_empty() {
                BrokerErrorCode::HelperUnresponsive
                    .default_message()
                    .to_owned()
            } else {
                format!("LPM Vault helper XPC error: {desc}")
            },
        )));
    }

    if kind != ptr::addr_of!(_xpc_type_dictionary) {
        return Err(TransportError::Broker(BrokerError::new(
            BrokerErrorCode::HelperIncompatible,
            "LPM Vault helper returned a non-dictionary XPC reply",
        )));
    }

    let mut len: usize = 0;
    let data = unsafe { xpc_dictionary_get_data(reply, PAYLOAD_KEY.as_ptr(), &mut len) };
    if data.is_null() || len == 0 {
        return Err(TransportError::Broker(BrokerError::new(
            BrokerErrorCode::HelperIncompatible,
            "LPM Vault helper returned an empty XPC payload",
        )));
    }
    let slice = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) };
    decode_payload(slice).map_err(|err| {
        TransportError::Broker(BrokerError::new(BrokerErrorCode::HelperIncompatible, err))
    })
}
