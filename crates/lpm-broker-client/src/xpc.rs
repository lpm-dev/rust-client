//! Raw `libxpc` client transport for macOS (`dev.lpm.vault.agent`).
//!
//! Classifies connection failures in the exact order required by the protocol:
//! 1. `sandbox_check(mach-lookup)` denied -> `SandboxDetected`
//! 2. `bootstrap_look_up` returning `1102` -> `HelperOff`
//! 3. `hello` with `xpc_connection_set_peer_code_signing_requirement` ->
//!    `HelperImpostor` / `SessionRefused` / `HelperIncompatible` /
//!    `HelperUnresponsive`.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use block2::RcBlock;
use lpm_broker_protocol::{
    AGENT_MACH_SERVICE, BrokerError, BrokerErrorCode, BrokerWireRequest, BrokerWireResponse,
    NoticeRequest, cli_agent_peer_requirement, decode_payload, encode_payload,
};

use crate::{BrokerTransport, TransportError, sandbox_detected_message};

const BOOTSTRAP_UNKNOWN_SERVICE: c_int = 1102;
const XPC_CONNECTION_MACH_SERVICE_PRIVILEGED: u64 = 0;
const PAYLOAD_KEY: &CStr = c"payload";

type XpcObject = *mut c_void;
type XpcConnection = *mut c_void;
type XpcType = *const c_void;
type DispatchQueue = *mut c_void;
type DispatchSemaphore = *mut c_void;
type MachPort = u32;

const DISPATCH_QUEUE_SERIAL: *const c_void = ptr::null();

unsafe extern "C" {
    static bootstrap_port: MachPort;
    static mach_task_self_: MachPort;

    fn bootstrap_look_up(bp: MachPort, service_name: *const c_char, sp: *mut MachPort) -> c_int;
    fn mach_port_deallocate(task: MachPort, name: MachPort) -> c_int;

    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> DispatchQueue;
    fn dispatch_release(object: *mut c_void);
    fn dispatch_semaphore_create(value: isize) -> DispatchSemaphore;
    fn dispatch_semaphore_signal(dsema: DispatchSemaphore) -> isize;
    fn dispatch_semaphore_wait(dsema: DispatchSemaphore, timeout: u64) -> isize;
    fn dispatch_time(when: u64, delta: i64) -> u64;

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

fn resolve_set_peer_requirement() -> Option<SetPeerRequirementFn> {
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
}

/// Checks step 1 (`sandbox_check`) and step 2 (`bootstrap_look_up`) before
/// opening an XPC connection.
fn preflight_mach_service() -> Result<(), BrokerError> {
    let service_c = CString::new(AGENT_MACH_SERVICE).expect("static mach service name");
    // SAFETY: `getpid` has no preconditions and cannot fail.
    let pid = unsafe { libc::getpid() };
    if lpm_common::platform::macos_mach_lookup_denied(pid, &service_c) == Some(true) {
        return Err(BrokerError::new(
            BrokerErrorCode::SandboxDetected,
            sandbox_detected_message(),
        ));
    }
    let mut port: MachPort = 0;
    // SAFETY: `bootstrap_port` is the process's bootstrap port and `service_c`
    // is a NUL-terminated C string.
    let kr = unsafe { bootstrap_look_up(bootstrap_port, service_c.as_ptr(), &mut port) };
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

/// Sends a message over a raw `libxpc` connection to `dev.lpm.vault.agent`.
pub(crate) struct MacosXpcTransport {
    queue: DispatchQueue,
    conn: Option<XpcConnection>,
}

// SAFETY: `MacosXpcTransport` synchronizes access through `&mut self`, and both
// `dispatch_queue_t` and `xpc_connection_t` are thread-safe Apple OS objects.
unsafe impl Send for MacosXpcTransport {}

impl MacosXpcTransport {
    pub(crate) fn new() -> Self {
        let queue =
            unsafe { dispatch_queue_create(c"dev.lpm.cli.broker".as_ptr(), DISPATCH_QUEUE_SERIAL) };
        Self { queue, conn: None }
    }

    fn ensure_connection(&mut self) -> Result<XpcConnection, BrokerError> {
        if let Some(conn) = self.conn {
            return Ok(conn);
        }
        preflight_mach_service()?;

        let set_req = resolve_set_peer_requirement().ok_or_else(|| {
            BrokerError::new(
                BrokerErrorCode::HelperIncompatible,
                "macOS 12 or later is required for verified XPC connections to LPM Vault Agent",
            )
        })?;
        let service_c = CString::new(AGENT_MACH_SERVICE).expect("static mach service name");
        let req_c =
            CString::new(cli_agent_peer_requirement()).expect("static peer requirement string");

        // SAFETY: valid C strings and serial dispatch queue owned by `self`.
        let conn = unsafe {
            xpc_connection_create_mach_service(
                service_c.as_ptr(),
                self.queue,
                XPC_CONNECTION_MACH_SERVICE_PRIVILEGED,
            )
        };
        if conn.is_null() {
            return Err(BrokerError::default_for(BrokerErrorCode::HelperOff));
        }

        let rc = unsafe { set_req(conn, req_c.as_ptr()) };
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

        // Cancel on any connection-level error so peers rejected by peer
        // requirements never hang.
        let conn_addr = conn as usize;
        let handler: RcBlock<dyn Fn(XpcObject)> = RcBlock::new(move |event: XpcObject| {
            // SAFETY: event is a live XPC object passed by libxpc.
            unsafe {
                if !event.is_null() && xpc_get_type(event) == ptr::addr_of!(_xpc_type_error) {
                    xpc_connection_cancel(conn_addr as XpcConnection);
                }
            }
        });
        unsafe {
            xpc_connection_set_event_handler(conn, &*handler as *const _ as *const c_void);
            xpc_connection_resume(conn);
        }

        self.conn = Some(conn);
        Ok(conn)
    }

    fn drop_connection(&mut self) {
        if let Some(conn) = self.conn.take() {
            unsafe {
                xpc_connection_cancel(conn);
                xpc_release(conn);
            }
        }
    }
}

impl Drop for MacosXpcTransport {
    fn drop(&mut self) {
        self.drop_connection();
        if !self.queue.is_null() {
            unsafe {
                dispatch_release(self.queue);
            }
        }
    }
}

impl BrokerTransport for MacosXpcTransport {
    fn round_trip(
        &mut self,
        request: &BrokerWireRequest,
        timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError> {
        let conn = self.ensure_connection().map_err(TransportError::Broker)?;
        let payload = encode_payload(request).map_err(|msg| {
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

        let sem = unsafe { dispatch_semaphore_create(0) };
        let result_slot: Arc<Mutex<Option<Result<BrokerWireResponse, TransportError>>>> =
            Arc::new(Mutex::new(None));
        let slot_for_block = Arc::clone(&result_slot);
        let sem_addr = sem as usize;

        let reply_block: RcBlock<dyn Fn(XpcObject)> = RcBlock::new(move |reply: XpcObject| {
            let outcome = unsafe { parse_xpc_reply(reply) };
            if let Ok(mut guard) = slot_for_block.lock() {
                *guard = Some(outcome);
            }
            unsafe {
                dispatch_semaphore_signal(sem_addr as DispatchSemaphore);
            }
        });

        unsafe {
            xpc_connection_send_message_with_reply(
                conn,
                msg,
                self.queue,
                &*reply_block as *const _ as *const c_void,
            );
            xpc_release(msg);
        }

        let delta_ns = i64::try_from(timeout.as_nanos()).unwrap_or(i64::MAX);
        let deadline = unsafe { dispatch_time(0, delta_ns) };
        let timed_out = unsafe { dispatch_semaphore_wait(sem, deadline) } != 0;

        if timed_out {
            // Cancel the connection so any late reply fires before `sem` is released.
            self.drop_connection();
            // Drain the cancellation reply so `reply_block` never touches a freed semaphore.
            let drain_deadline = unsafe { dispatch_time(0, 500_000_000) };
            let _ = unsafe { dispatch_semaphore_wait(sem, drain_deadline) };
            unsafe {
                dispatch_release(sem);
            }
            return Err(TransportError::Broker(BrokerError::default_for(
                BrokerErrorCode::HelperUnresponsive,
            )));
        }

        unsafe {
            dispatch_release(sem);
        }

        let outcome = result_slot
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
            .unwrap_or_else(|| {
                Err(TransportError::Broker(BrokerError::default_for(
                    BrokerErrorCode::HelperUnresponsive,
                )))
            });
        if matches!(
            outcome,
            Err(TransportError::Interrupted)
                | Err(TransportError::Broker(BrokerError {
                    code: BrokerErrorCode::HelperImpostor
                        | BrokerErrorCode::HelperOff
                        | BrokerErrorCode::HelperUnresponsive,
                    ..
                }))
        ) {
            self.drop_connection();
        }
        outcome
    }

    fn send_notice_nonblocking(&mut self, notice: &NoticeRequest) {
        // Never block for a missing Agent on fire-and-forget notices.
        let Ok(conn) = self.ensure_connection() else {
            return;
        };
        let wire = BrokerWireRequest::Notice(notice.clone());
        let Ok(payload) = encode_payload(&wire) else {
            return;
        };
        unsafe {
            let msg = xpc_dictionary_create(ptr::null(), ptr::null(), 0);
            if !msg.is_null() {
                xpc_dictionary_set_data(
                    msg,
                    PAYLOAD_KEY.as_ptr(),
                    payload.as_ptr().cast::<c_void>(),
                    payload.len(),
                );
                xpc_connection_send_message(conn, msg);
                xpc_release(msg);
            }
        }
    }

    fn reset(&mut self) {
        self.drop_connection();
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
