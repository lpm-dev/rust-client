//! Static C ABI for LPM Vault Relay (`LPMRelayCore`).
//!
//! Owns the bounded Tokio runtime, one shared `HttpBrokerServer` for concurrent
//! HTTPS sessions, and live `lpm-pg-broker` session listeners (supporting
//! Agent-bound socket FD passing and Unix-socket upstream FD delegation).
//! Contains zero Keychain access and zero `lpm-broker-core` dependency. Uses
//! the system allocator + `Zeroizing` + explicit volatile wiping in
//! [`lpm_relay_release`].

mod frame;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_broker_protocol::{
    BrokerError, BrokerErrorCode, MAX_BINDINGS_PER_SESSION, MAX_IDENTIFIER_LEN, RelayEvent,
    RelayGrantResponse, RelayHealthResponse, RelayLeaseRequest, RelayLeaseResponse,
    RelayRevokeRequest, RelayRevokeResponse, SessionId, is_in_port_block,
};
use lpm_env_companion::brokered::{HttpBinding, MAX_BINDING_LIFETIME_SECS, PostgresqlBinding};
use lpm_http_broker::{
    ChainedUpstreamProxy, HttpBindingGrant, HttpBrokerConfig, HttpBrokerServer, HttpSessionSpec,
    SessionCaMaterial, SessionLogCursor, SessionLogDelta,
};
use lpm_pg_broker::{EndCheckCircuitBreaker, EndCheckOutcome, PgBrokerSession, PgSessionConfig};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;
use x509_parser::prelude::FromDer as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::frame::{decode_frame, get_blob};

pub const ABI_VERSION: u32 = 1;
const MAX_JSON_INPUT_BYTES: usize = 512 * 1024;
const MAX_FRAME_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_BLOBS: usize = 256;
const MAX_PASSED_FDS: usize = 128;
const MAX_QUEUED_EVENTS: usize = 2_048;
const MAX_CIRCUIT_BREAKERS: usize = 512;
const MAX_CONCURRENT_END_CHECKS: usize = 8;
/// Shared wall-clock budget for concurrent HTTP + PG teardown so revocation
/// completes within the 100 ms target even with many bindings or sessions.
const CONCURRENT_REVOKE_BUDGET: Duration = Duration::from_millis(85);
/// macOS normal Mach/POSIX thread scheduling priority; values below 31 indicate
/// launchd / App Nap / QoS throttling (`relay_throttled = true`).
const MACOS_NORMAL_SCHEDULING_PRIORITY: i32 = 31;

const STATUS_OK: u32 = 0;
const STATUS_INTERNAL: u32 = 1;
const STATUS_INVALID_INPUT: u32 = 2;
const STATUS_SERIALIZATION: u32 = 3;
const STATUS_REFUSED: u32 = 5;

/// Optional host callback invoked when a sandboxed Relay needs a connected
/// Unix-domain socket descriptor for a local PostgreSQL upstream.
pub type LPMRelayUnixDialFn = Option<
    unsafe extern "C" fn(
        user_data: *mut c_void,
        session_id: *const c_char,
        binding_id: *const c_char,
        socket_path: *const c_char,
    ) -> i32,
>;

#[cfg(unix)]
#[derive(Clone, Copy)]
struct UnixDialCallback {
    func: LPMRelayUnixDialFn,
    user_data: usize,
}

struct SharedHttpEntry {
    server: Arc<HttpBrokerServer>,
    sessions: BTreeSet<SessionId>,
    /// Number of in-flight `apply_grant` calls currently attaching to this
    /// server so concurrent `detach_session` never shuts it down mid-attach.
    pending_attaches: usize,
}

struct ActivePgBinding {
    binding_id: String,
    session: Arc<PgBrokerSession>,
    reported_dbs: BTreeSet<String>,
    reported_privilege: bool,
}

struct ActiveRelaySession {
    pg_bindings: Vec<ActivePgBinding>,
    http_port: Option<u16>,
    http_cursor: SessionLogCursor,
    expiry_abort: Option<AbortHandle>,
}

enum SessionSlot {
    Starting { cancelled: Arc<AtomicBool> },
    Active(ActiveRelaySession),
}

struct RelayState {
    sessions: BTreeMap<SessionId, SessionSlot>,
    /// Shared HTTPS proxy servers keyed strictly by loopback port (`23552..=23615`).
    /// Per-session chained proxy settings live inside each `HttpSessionSpec`.
    http_servers: BTreeMap<u16, SharedHttpEntry>,
    circuit_breakers: BTreeMap<String, Arc<Mutex<EndCheckCircuitBreaker>>>,
    #[cfg(unix)]
    unix_dial: UnixDialCallback,
    last_reported_throttled: Option<bool>,
}

impl RelayState {
    fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            http_servers: BTreeMap::new(),
            circuit_breakers: BTreeMap::new(),
            #[cfg(unix)]
            unix_dial: UnixDialCallback {
                func: None,
                user_data: 0,
            },
            last_reported_throttled: None,
        }
    }

    fn circuit_breaker_for(&mut self, group_key: &str) -> Arc<Mutex<EndCheckCircuitBreaker>> {
        if let Some(existing) = self.circuit_breakers.get(group_key) {
            return Arc::clone(existing);
        }
        if self.circuit_breakers.len() >= MAX_CIRCUIT_BREAKERS {
            // Prefer evicting an untripped breaker; if all 512 are tripped,
            // evict the first key so the map strictly respects MAX_CIRCUIT_BREAKERS.
            let evict_key = self
                .circuit_breakers
                .iter()
                .find(|(_, b)| !b.lock().is_tripped())
                .map(|(k, _)| k.clone())
                .or_else(|| self.circuit_breakers.keys().next().cloned());
            if let Some(key) = evict_key {
                self.circuit_breakers.remove(&key);
            }
        }
        let breaker = Arc::new(Mutex::new(EndCheckCircuitBreaker::new()));
        self.circuit_breakers
            .insert(group_key.to_owned(), Arc::clone(&breaker));
        breaker
    }
}

struct InFlightTeardownGuard(Arc<RelayShared>);

impl InFlightTeardownGuard {
    fn acquire(shared: &Arc<RelayShared>) -> Self {
        shared.in_flight_teardowns.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(shared))
    }
}

impl Drop for InFlightTeardownGuard {
    fn drop(&mut self) {
        self.0.in_flight_teardowns.fetch_sub(1, Ordering::AcqRel);
    }
}

struct RelayShared {
    state: Mutex<RelayState>,
    events: Mutex<VecDeque<RelayEvent>>,
    in_flight_teardowns: AtomicUsize,
    end_check_semaphore: Arc<Semaphore>,
}

impl RelayShared {
    fn new() -> Self {
        Self {
            state: Mutex::new(RelayState::new()),
            events: Mutex::new(VecDeque::new()),
            in_flight_teardowns: AtomicUsize::new(0),
            end_check_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_END_CHECKS)),
        }
    }
}

/// Opaque handle owning the bounded Tokio runtime and live Relay listeners.
pub struct LPMRelayHandle {
    runtime: tokio::runtime::Runtime,
    shared: Arc<RelayShared>,
}

/// C ABI return envelope. Caller MUST pass every returned value to
/// [`lpm_relay_release`] to wipe and free its buffers.
#[repr(C)]
pub struct LPMRelayResult {
    pub status: u32,
    pub data: *mut u8,
    pub data_len: usize,
    pub error_code: *mut c_char,
}

fn make_result(status: u32, payload: Vec<u8>, error_code: Option<&str>) -> LPMRelayResult {
    let (data, data_len) = if payload.is_empty() {
        (ptr::null_mut(), 0)
    } else {
        let boxed: Box<[u8]> = payload.into_boxed_slice();
        let len = boxed.len();
        let raw = Box::into_raw(boxed).cast::<u8>();
        (raw, len)
    };
    let error_code = error_code.map_or(ptr::null_mut(), |code| {
        CString::new(code)
            .unwrap_or_else(|_| CString::new("internal_error").expect("static ASCII"))
            .into_raw()
    });
    LPMRelayResult {
        status,
        data,
        data_len,
        error_code,
    }
}

fn ok_json(value: &impl Serialize) -> LPMRelayResult {
    match serde_json::to_vec(value) {
        Ok(bytes) => make_result(STATUS_OK, bytes, None),
        Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
    }
}

fn refused_json(err: &BrokerError) -> LPMRelayResult {
    match serde_json::to_vec(err) {
        Ok(bytes) => make_result(STATUS_REFUSED, bytes, None),
        Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
    }
}

fn failure(status: u32, code: &str) -> LPMRelayResult {
    make_result(status, Vec::new(), Some(code))
}

unsafe fn slice_input<'a>(ptr: *const u8, len: usize, max_len: usize) -> Option<&'a [u8]> {
    if len > max_len {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is readable for `len` bytes for this call.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

unsafe fn slice_fds<'a>(ptr: *const i32, len: usize) -> Option<&'a [i32]> {
    if len > MAX_PASSED_FDS {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is readable for `len` `i32` descriptors.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

fn push_event(queue: &Mutex<VecDeque<RelayEvent>>, event: RelayEvent) {
    let mut guard = queue.lock();
    if guard.len() >= MAX_QUEUED_EVENTS {
        // Never allow telemetry chatter to evict a holding PgEndCheckAlert.
        if let Some(pos) = guard.iter().position(|e| {
            !matches!(
                e,
                RelayEvent::PgEndCheckAlert {
                    hold_binding: true,
                    ..
                }
            )
        }) {
            guard.remove(pos);
        } else if matches!(
            event,
            RelayEvent::PgEndCheckAlert {
                hold_binding: true,
                ..
            }
        ) {
            guard.pop_front();
        } else {
            return;
        }
    }
    guard.push_back(event);
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Queries the current OS thread's scheduling priority and whether the Relay
/// appears throttled (`priority < 31` on macOS).
fn current_scheduling_priority() -> (Option<i32>, bool) {
    #[cfg(target_os = "macos")]
    {
        let mut policy: libc::c_int = 0;
        // SAFETY: `sched_param` is a plain C POD struct safe to zero-initialize.
        let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
        // SAFETY: POSIX `pthread_getschedparam` on the calling thread with valid output pointers.
        let rc =
            unsafe { libc::pthread_getschedparam(libc::pthread_self(), &mut policy, &mut param) };
        if rc == 0 {
            let prio = param.sched_priority;
            return (Some(prio), prio < MACOS_NORMAL_SCHEDULING_PRIORITY);
        }
        (None, false)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = MACOS_NORMAL_SCHEDULING_PRIORITY;
        // Clear thread errno before calling `getpriority` so a valid nice value
        // of `-1` is distinguished from an error return.
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        // SAFETY: POSIX `getpriority` for the current process.
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        #[cfg(target_os = "linux")]
        if nice == -1 && unsafe { *libc::__errno_location() } != 0 {
            return (None, false);
        }
        (Some(nice), nice > 0)
    }
    #[cfg(not(unix))]
    {
        let _ = MACOS_NORMAL_SCHEDULING_PRIORITY;
        (None, false)
    }
}

/// Duplicates an Agent-passed listening socket descriptor with `FD_CLOEXEC` and
/// wraps it as a `std::net::TcpListener` without closing the caller's fd.
#[cfg(unix)]
fn dup_listener_fd(raw_fd: i32) -> Result<(std::net::TcpListener, u16), String> {
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    if raw_fd < 0 {
        return Err(format!("invalid negative listener fd {raw_fd}"));
    }
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` returns a new owned descriptor >= 0 or -1 on error.
    let duped = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(format!(
            "failed to duplicate listener fd {raw_fd}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `duped` is a newly created owned descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(duped) };
    let fd = owned.as_raw_fd();

    let mut sock_type: libc::c_int = 0;
    let mut sock_type_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_TYPE)` on valid owned fd with properly sized out buffer.
    let rc_type = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast(),
            &mut sock_type_len,
        )
    };
    if rc_type != 0 || sock_type != libc::SOCK_STREAM {
        return Err(format!("passed fd {raw_fd} is not a SOCK_STREAM socket"));
    }

    let mut acceptconn: libc::c_int = 0;
    let mut acceptconn_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_ACCEPTCONN)` on valid owned fd with properly sized out buffer.
    let rc_listen = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut acceptconn as *mut libc::c_int).cast(),
            &mut acceptconn_len,
        )
    };
    if rc_listen == 0 {
        if acceptconn == 0 {
            return Err(format!("passed fd {raw_fd} is not in listening state"));
        }
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOPROTOOPT) {
        // macOS does not implement `getsockopt(SO_ACCEPTCONN)`; confirm the
        // stream socket is unconnected (`getpeername` -> `ENOTCONN`). Actual
        // listening state on macOS is verified when Tokio starts accepting.
        // SAFETY: `sockaddr_storage` is plain POD safe to zero-initialize.
        let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: Valid owned socket fd and output storage pointers.
        let rc_peer = unsafe {
            libc::getpeername(
                fd,
                (&mut peer as *mut libc::sockaddr_storage).cast(),
                &mut peer_len,
            )
        };
        if rc_peer == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOTCONN) {
            return Err(format!(
                "passed fd {raw_fd} is a connected socket, not a listener"
            ));
        }
    } else {
        return Err(format!(
            "passed fd {raw_fd} failed SO_ACCEPTCONN check: {}",
            std::io::Error::last_os_error()
        ));
    }

    let listener = std::net::TcpListener::from(owned);
    let addr = listener
        .local_addr()
        .map_err(|e| format!("passed fd {raw_fd} is not a bound TCP listener: {e}"))?;
    if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(format!(
            "passed fd {raw_fd} must be bound to 127.0.0.1, got {}",
            addr.ip()
        ));
    }
    if !is_in_port_block(addr.port()) {
        return Err(format!(
            "passed fd {raw_fd} port {} is outside local broker port block",
            addr.port()
        ));
    }
    Ok((listener, addr.port()))
}

#[cfg(not(unix))]
fn dup_listener_fd(_raw_fd: i32) -> Result<(std::net::TcpListener, u16), String> {
    Err("socket descriptor passing is only supported on Unix platforms".to_owned())
}

#[cfg(unix)]
fn make_unix_connector(
    shared: Arc<RelayShared>,
    session_id: String,
    binding_id: String,
) -> lpm_pg_broker::connect::UnixUpstreamConnector {
    Arc::new(move |socket_path: &str| {
        use std::os::fd::FromRawFd as _;
        let cb = shared.state.lock().unix_dial;
        let Some(func) = cb.func else {
            return std::os::unix::net::UnixStream::connect(socket_path);
        };
        let c_sid = CString::new(session_id.as_str())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let c_bid = CString::new(binding_id.as_str())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let c_path = CString::new(socket_path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        // SAFETY: Host registered `func` and `user_data` via `lpm_relay_set_unix_dial_callback`
        // and guarantees thread safety and valid connected fd ownership on return >= 0.
        let fd = unsafe {
            func(
                cb.user_data as *mut c_void,
                c_sid.as_ptr(),
                c_bid.as_ptr(),
                c_path.as_ptr(),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::other(
                "host unix dial callback refused or failed to open upstream socket",
            ));
        }
        // SAFETY: Callback transfers ownership of a newly opened connected Unix stream fd.
        Ok(unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn lpm_relay_abi_version() -> u32 {
    ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn lpm_relay_create() -> *mut LPMRelayHandle {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(16)
            .thread_name("lpm-relay-worker")
            .enable_all()
            .build()
            .ok()?;
        Some(Box::into_raw(Box::new(LPMRelayHandle {
            runtime,
            shared: Arc::new(RelayShared::new()),
        })))
    }));
    match res {
        Ok(Some(ptr)) => ptr,
        _ => ptr::null_mut(),
    }
}

/// # Safety
/// `handle` must be null or a pointer returned by [`lpm_relay_create`] with no
/// concurrent calls in flight.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_destroy(handle: *mut LPMRelayHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Ownership transfers back to Rust for teardown and drop.
        let boxed = unsafe { Box::from_raw(handle) };
        let (all_sessions, all_servers) = {
            let mut st = boxed.shared.state.lock();
            (
                std::mem::take(&mut st.sessions),
                std::mem::take(&mut st.http_servers),
            )
        };
        boxed.runtime.block_on(async move {
            let mut join_set = JoinSet::new();
            for (_, slot) in all_sessions {
                match slot {
                    SessionSlot::Starting { cancelled } => {
                        cancelled.store(true, Ordering::Release);
                    }
                    SessionSlot::Active(mut sess) => {
                        if let Some(abort) = sess.expiry_abort.take() {
                            abort.abort();
                        }
                        for pg in sess.pg_bindings {
                            let s = pg.session;
                            join_set.spawn(async move {
                                let _ = s.revoke().await;
                            });
                        }
                    }
                }
            }
            for (_, entry) in all_servers {
                let server = entry.server;
                join_set.spawn(async move {
                    server.shutdown().await;
                });
            }
            let _ = timeout(CONCURRENT_REVOKE_BUDGET, async {
                while join_set.join_next().await.is_some() {}
            })
            .await;
        });
        boxed.runtime.shutdown_timeout(Duration::from_millis(200));
    }));
}

/// # Safety
/// `result` must have been returned by an `lpm_relay_*` call and not yet released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_release(result: LPMRelayResult) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !result.data.is_null() && result.data_len > 0 {
            // SAFETY: Allocated via `Box<[u8]>::into_raw` with exact length `data_len`.
            let mut boxed = unsafe {
                Box::from_raw(ptr::slice_from_raw_parts_mut(result.data, result.data_len))
            };
            boxed.zeroize();
            drop(boxed);
        }
        if !result.error_code.is_null() {
            // SAFETY: Allocated via `CString::into_raw`.
            let _ = unsafe { CString::from_raw(result.error_code) };
        }
    }));
}

/// # Safety
/// `handle` must be valid. When `callback` is non-null, `user_data` must remain
/// valid until `lpm_relay_destroy` returns and any already-in-flight callback
/// invocation has returned, and `callback` must be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_set_unix_dial_callback(
    handle: *mut LPMRelayHandle,
    callback: LPMRelayUnixDialFn,
    user_data: *mut c_void,
) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        #[cfg(unix)]
        {
            h.shared.state.lock().unix_dial = UnixDialCallback {
                func: callback,
                user_data: user_data as usize,
            };
        }
        #[cfg(not(unix))]
        let _ = (h, callback, user_data);
        ok_json(&serde_json::json!({ "abiVersion": ABI_VERSION, "ok": true }))
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

// ---------------------------------------------------------------------------
// Framed RelayGrant input matching `LPMAgentCore` standalone grant frame
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedRelayPgGrantInput {
    binding_id: String,
    env_key: String,
    binding: PostgresqlBinding,
    upstream_password_blob: usize,
    local_port: u16,
    session_token_blob: usize,
    max_connections: u32,
    #[serde(default)]
    initial_scram_plus_pin: bool,
    credential_group_key: String,
    #[serde(default)]
    listener_fd_index: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedRelayHttpBindingInput {
    binding_id: String,
    env_key: String,
    binding: HttpBinding,
    real_secret_blob: usize,
    standin: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedRelayChainedProxyInput {
    host: String,
    port: u16,
    #[serde(default)]
    proxy_authorization_blob: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedRelayHttpSessionInput {
    local_port: u16,
    proxy_token_blob: usize,
    root_cert_pem: String,
    intermediate_cert_pem: String,
    intermediate_key_der_blob: usize,
    bindings: Vec<FramedRelayHttpBindingInput>,
    #[serde(default)]
    chained_proxy: Option<FramedRelayChainedProxyInput>,
    #[serde(default)]
    listener_fd_index: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedRelayGrantInput {
    session_id: SessionId,
    vault_id: String,
    environment: String,
    lifetime_secs: u64,
    #[serde(default)]
    pg_bindings: Vec<FramedRelayPgGrantInput>,
    #[serde(default)]
    http_session: Option<FramedRelayHttpSessionInput>,
}

fn decode_cert_pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem
        .find(BEGIN)
        .ok_or_else(|| "intermediate_cert_pem missing BEGIN CERTIFICATE".to_owned())?
        + BEGIN.len();
    let rest = &pem[start..];
    let end = rest
        .find(END)
        .ok_or_else(|| "intermediate_cert_pem missing END CERTIFICATE".to_owned())?;
    let b64: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("invalid base64 in intermediate_cert_pem: {e}"))
}

fn build_http_ca_material(
    root_cert_pem: String,
    intermediate_cert_pem: &str,
    intermediate_key_der: Zeroizing<Vec<u8>>,
    bindings: &[FramedRelayHttpBindingInput],
) -> Result<SessionCaMaterial, String> {
    let intermediate_cert_der = decode_cert_pem_to_der(intermediate_cert_pem)?;
    let (not_before_unix, not_after_unix) = {
        let (_, x509) = x509_parser::prelude::X509Certificate::from_der(&intermediate_cert_der)
            .map_err(|e| format!("invalid intermediate certificate DER: {e}"))?;
        (
            x509.validity().not_before.timestamp(),
            x509.validity().not_after.timestamp(),
        )
    };

    let mut permitted_hosts = Vec::new();
    for b in bindings {
        for h in &b.binding.hosts {
            permitted_hosts.push(h.clone());
        }
    }
    Ok(SessionCaMaterial {
        root_cert_pem,
        intermediate_cert_der,
        intermediate_key_der,
        permitted_hosts,
        not_before_unix,
        not_after_unix,
    })
}

struct PreparedPgStart {
    binding_id: String,
    group_key: String,
    config: PgSessionConfig,
    prebound: Option<std::net::TcpListener>,
}

struct PreparedHttpStart {
    local_port: u16,
    spec: HttpSessionSpec,
    prebound: Option<std::net::TcpListener>,
}

struct StartedGrant {
    pg_bindings: Vec<ActivePgBinding>,
    pg_ports: BTreeMap<String, u16>,
    http_port: Option<u16>,
    newly_started_http_server: Option<Arc<HttpBrokerServer>>,
}

/// # Safety
/// `handle` must be valid, `frame` must point to `frame_len` readable bytes
/// formatted as an `"LPMF"` v1 frame, and if `fds_len > 0`, `fds` must point to
/// `fds_len` valid readable `int32_t` file descriptors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_apply_grant(
    handle: *mut LPMRelayHandle,
    frame: *const u8,
    frame_len: usize,
    fds: *const i32,
    fds_len: usize,
) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    // SAFETY: Caller contract guarantees readable slices.
    let Some(raw) = (unsafe { slice_input(frame, frame_len, MAX_FRAME_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    let Some(passed_fds) = (unsafe { slice_fds(fds, fds_len) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_fds");
    };

    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        let Some(decoded) = decode_frame(raw, MAX_FRAME_BLOBS) else {
            return failure(STATUS_INVALID_INPUT, "invalid_frame");
        };
        let Ok(input) = serde_json::from_slice::<FramedRelayGrantInput>(decoded.json) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };

        if input.vault_id.is_empty() || input.environment.is_empty() {
            return failure(STATUS_INVALID_INPUT, "invalid_session_metadata");
        }
        if input.pg_bindings.is_empty() && input.http_session.is_none() {
            return failure(STATUS_INVALID_INPUT, "empty_grant");
        }
        if input.pg_bindings.len() > MAX_BINDINGS_PER_SESSION {
            return failure(STATUS_INVALID_INPUT, "too_many_bindings");
        }
        if input.lifetime_secs == 0 || input.lifetime_secs > MAX_BINDING_LIFETIME_SECS {
            return failure(STATUS_INVALID_INPUT, "invalid_lifetime");
        }

        // Validate ALL inputs, blobs, uniqueness, tokens, ports, and FDs BEFORE
        // mutating `RelayState` or reserving the session slot.
        let mut seen_binding_ids = BTreeSet::new();
        let mut seen_env_keys = BTreeSet::new();
        let mut seen_pg_ports = BTreeSet::new();
        let mut seen_fd_indices = BTreeSet::new();
        let has_explicit_fd_indices = input
            .pg_bindings
            .iter()
            .any(|pg| pg.listener_fd_index.is_some())
            || input
                .http_session
                .as_ref()
                .is_some_and(|h| h.listener_fd_index.is_some());
        let mut fds_by_port: BTreeMap<u16, std::net::TcpListener> = BTreeMap::new();
        if !has_explicit_fd_indices && !passed_fds.is_empty() {
            for &raw_fd in passed_fds {
                match dup_listener_fd(raw_fd) {
                    Ok((listener, port)) => {
                        if fds_by_port.insert(port, listener).is_some() {
                            return failure(STATUS_INVALID_INPUT, "duplicate_listener_fd_port");
                        }
                    }
                    Err(detail) => {
                        return refused_json(&BrokerError::new(
                            BrokerErrorCode::OperationForbidden,
                            detail,
                        ));
                    }
                }
            }
        }
        let mut pg_starts = Vec::with_capacity(input.pg_bindings.len());
        for pg in input.pg_bindings {
            if pg.binding_id.is_empty()
                || pg.binding_id.len() > MAX_IDENTIFIER_LEN
                || !seen_binding_ids.insert(pg.binding_id.clone())
                || !seen_env_keys.insert(pg.env_key.clone())
            {
                return failure(STATUS_INVALID_INPUT, "duplicate_or_invalid_binding");
            }
            if !is_in_port_block(pg.local_port) || !seen_pg_ports.insert(pg.local_port) {
                return failure(STATUS_INVALID_INPUT, "invalid_or_duplicate_pg_port");
            }
            let Some(pw) = get_blob(&decoded.blobs, pg.upstream_password_blob) else {
                return failure(STATUS_INVALID_INPUT, "missing_blob");
            };
            let Some(tok_bytes) = get_blob(&decoded.blobs, pg.session_token_blob) else {
                return failure(STATUS_INVALID_INPUT, "missing_blob");
            };
            let Ok(tok_str) = std::str::from_utf8(tok_bytes) else {
                return failure(STATUS_INVALID_INPUT, "invalid_utf8_blob");
            };
            if tok_str.len() < 16 {
                return failure(STATUS_INVALID_INPUT, "invalid_pg_session_token");
            }
            let prebound = match pg.listener_fd_index {
                None => fds_by_port.remove(&pg.local_port),
                Some(idx) => {
                    if !seen_fd_indices.insert(idx) {
                        return failure(STATUS_INVALID_INPUT, "duplicate_listener_fd_index");
                    }
                    let Some(&raw_fd) = passed_fds.get(idx) else {
                        return failure(STATUS_INVALID_INPUT, "missing_listener_fd");
                    };
                    match dup_listener_fd(raw_fd) {
                        Ok((l, port)) if port == pg.local_port => Some(l),
                        Ok((_, port)) => {
                            return refused_json(&BrokerError::new(
                                BrokerErrorCode::OperationForbidden,
                                format!(
                                    "passed fd {raw_fd} bound to port {port}, expected {}",
                                    pg.local_port
                                ),
                            ));
                        }
                        Err(detail) => {
                            return refused_json(&BrokerError::new(
                                BrokerErrorCode::OperationForbidden,
                                detail,
                            ));
                        }
                    }
                }
            };
            let mut cfg =
                PgSessionConfig::new(pg.env_key.clone(), pg.binding, Zeroizing::new(pw.to_vec()));
            cfg.listen_port = Some(pg.local_port);
            cfg.session_token = Some(Zeroizing::new(tok_str.to_owned()));
            cfg.max_connections = pg.max_connections.clamp(1, 256);
            cfg.initial_scram_plus_pin = pg.initial_scram_plus_pin;
            #[cfg(unix)]
            {
                cfg.unix_upstream_connector = Some(make_unix_connector(
                    Arc::clone(&h.shared),
                    input.session_id.as_str().to_owned(),
                    pg.binding_id.clone(),
                ));
            }
            pg_starts.push(PreparedPgStart {
                binding_id: pg.binding_id,
                group_key: pg.credential_group_key,
                config: cfg,
                prebound,
            });
        }

        let http_plan = match input.http_session {
            None => None,
            Some(http) => {
                if !is_in_port_block(http.local_port)
                    || seen_pg_ports.contains(&http.local_port)
                    || http.bindings.is_empty()
                    || http.bindings.len() > MAX_BINDINGS_PER_SESSION
                {
                    return failure(STATUS_INVALID_INPUT, "invalid_http_grant");
                }
                let Some(tok_bytes) = get_blob(&decoded.blobs, http.proxy_token_blob) else {
                    return failure(STATUS_INVALID_INPUT, "missing_blob");
                };
                let Ok(tok_str) = std::str::from_utf8(tok_bytes) else {
                    return failure(STATUS_INVALID_INPUT, "invalid_utf8_blob");
                };
                if tok_str.len() != 64
                    || !tok_str
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return failure(STATUS_INVALID_INPUT, "invalid_http_proxy_token");
                }
                let Some(key_bytes) = get_blob(&decoded.blobs, http.intermediate_key_der_blob)
                else {
                    return failure(STATUS_INVALID_INPUT, "missing_blob");
                };
                let ca_material = match build_http_ca_material(
                    http.root_cert_pem,
                    &http.intermediate_cert_pem,
                    Zeroizing::new(key_bytes.to_vec()),
                    &http.bindings,
                ) {
                    Ok(mat) => mat,
                    Err(detail) => {
                        return refused_json(&BrokerError::new(
                            BrokerErrorCode::OperationForbidden,
                            detail,
                        ));
                    }
                };
                let mut grants = Vec::with_capacity(http.bindings.len());
                for b in http.bindings {
                    if b.binding_id.is_empty()
                        || b.binding_id.len() > MAX_IDENTIFIER_LEN
                        || !seen_binding_ids.insert(b.binding_id)
                        || !seen_env_keys.insert(b.env_key.clone())
                    {
                        return failure(STATUS_INVALID_INPUT, "duplicate_or_invalid_binding");
                    }
                    let Some(sec) = get_blob(&decoded.blobs, b.real_secret_blob) else {
                        return failure(STATUS_INVALID_INPUT, "missing_blob");
                    };
                    grants.push(HttpBindingGrant {
                        env_key: b.env_key,
                        binding: b.binding,
                        real_secret: Zeroizing::new(sec.to_vec()),
                        standin: Some(b.standin),
                    });
                }
                let chained_proxy = match http.chained_proxy {
                    None => None,
                    Some(cp) => {
                        let auth = match cp.proxy_authorization_blob {
                            None => None,
                            Some(idx) => {
                                let Some(b) = get_blob(&decoded.blobs, idx) else {
                                    return failure(STATUS_INVALID_INPUT, "missing_blob");
                                };
                                let Ok(s) = std::str::from_utf8(b) else {
                                    return failure(STATUS_INVALID_INPUT, "invalid_utf8_blob");
                                };
                                Some(Zeroizing::new(s.to_owned()))
                            }
                        };
                        Some(ChainedUpstreamProxy {
                            host: cp.host,
                            port: cp.port,
                            proxy_authorization: auth,
                        })
                    }
                };
                let prebound = match http.listener_fd_index {
                    None => fds_by_port.remove(&http.local_port),
                    Some(idx) => {
                        if !seen_fd_indices.insert(idx) {
                            return failure(STATUS_INVALID_INPUT, "duplicate_listener_fd_index");
                        }
                        let Some(&raw_fd) = passed_fds.get(idx) else {
                            return failure(STATUS_INVALID_INPUT, "missing_listener_fd");
                        };
                        match dup_listener_fd(raw_fd) {
                            Ok((l, port)) if port == http.local_port => Some(l),
                            Ok((_, port)) => {
                                return refused_json(&BrokerError::new(
                                    BrokerErrorCode::OperationForbidden,
                                    format!(
                                        "passed fd {raw_fd} bound to port {port}, expected {}",
                                        http.local_port
                                    ),
                                ));
                            }
                            Err(detail) => {
                                return refused_json(&BrokerError::new(
                                    BrokerErrorCode::OperationForbidden,
                                    detail,
                                ));
                            }
                        }
                    }
                };
                Some(PreparedHttpStart {
                    local_port: http.local_port,
                    spec: HttpSessionSpec {
                        session_id: input.session_id.as_str().to_owned(),
                        bindings: grants,
                        lifetime: Duration::from_secs(input.lifetime_secs),
                        proxy_token: Some(Zeroizing::new(tok_str.to_owned())),
                        ca_material: Some(ca_material),
                        chained_proxy,
                    },
                    prebound,
                })
            }
        };

        // Atomically reserve the session slot and (if attaching to an existing
        // shared HTTP server) pin `pending_attaches` under `state.lock()` so a
        // concurrent detach of the last active session cannot shut it down mid-attach.
        let cancelled = Arc::new(AtomicBool::new(false));
        let attached_http_port: Option<u16>;
        let existing_http_server: Option<Arc<HttpBrokerServer>>;
        {
            let mut st = h.shared.state.lock();
            if st.sessions.contains_key(&input.session_id) {
                return refused_json(&BrokerError::new(
                    BrokerErrorCode::OperationForbidden,
                    format!("session {} is already active in Relay", input.session_id),
                ));
            }
            for pg in &mut pg_starts {
                pg.config.circuit_breaker = Some(st.circuit_breaker_for(&pg.group_key));
            }
            if let Some(hp) = http_plan.as_ref()
                && let Some(entry) = st.http_servers.get_mut(&hp.local_port)
            {
                entry.pending_attaches = entry.pending_attaches.saturating_add(1);
                attached_http_port = Some(hp.local_port);
                existing_http_server = Some(Arc::clone(&entry.server));
            } else {
                attached_http_port = None;
                existing_http_server = None;
            }
            st.sessions.insert(
                input.session_id.clone(),
                SessionSlot::Starting {
                    cancelled: Arc::clone(&cancelled),
                },
            );
        }

        // Start all PG listeners concurrently + attach to existing (or start new)
        // shared HTTP server WITHOUT holding `h.shared.state`.
        let sid_str = input.session_id.as_str().to_owned();
        let start_result: Result<StartedGrant, String> = h.runtime.block_on(async move {
            let mut pg_join = JoinSet::new();
            for pg in pg_starts {
                pg_join.spawn(async move {
                    let bid = pg.binding_id;
                    match PgBrokerSession::start_with_listener(pg.config, pg.prebound).await {
                        Ok(sess) => Ok((bid, Arc::new(sess))),
                        Err(err) => Err(format!("failed to start PG listener for {bid}: {err}")),
                    }
                });
            }

            let mut pg_bindings = Vec::new();
            let mut pg_ports = BTreeMap::new();
            let mut pg_err: Option<String> = None;
            while let Some(joined) = pg_join.join_next().await {
                match joined {
                    Ok(Ok((bid, sess))) => {
                        pg_ports.insert(bid.clone(), sess.port());
                        pg_bindings.push(ActivePgBinding {
                            binding_id: bid,
                            session: sess,
                            reported_dbs: BTreeSet::new(),
                            reported_privilege: false,
                        });
                    }
                    Ok(Err(e)) => {
                        if pg_err.is_none() {
                            pg_err = Some(e);
                        }
                    }
                    Err(e) => {
                        if pg_err.is_none() {
                            pg_err = Some(format!("PG listener startup task failed: {e}"));
                        }
                    }
                }
            }
            if let Some(err) = pg_err {
                rollback_pg_bindings_concurrent(pg_bindings).await;
                return Err(err);
            }

            let (http_port, newly_started_http_server) = if let Some(hp) = http_plan {
                if let Some(shared_server) = existing_http_server {
                    match shared_server.add_session_async(hp.spec).await {
                        Ok(_info) => (Some(shared_server.listen_addr().port()), None),
                        Err(err) => {
                            rollback_pg_bindings_concurrent(pg_bindings).await;
                            return Err(format!("failed to register HTTP session: {err}"));
                        }
                    }
                } else {
                    let cfg = HttpBrokerConfig {
                        bind_port: Some(hp.local_port),
                        ..HttpBrokerConfig::default()
                    };
                    match HttpBrokerServer::start_with_listener(cfg, hp.prebound).await {
                        Ok(server) => match server.add_session_async(hp.spec).await {
                            Ok(_info) => {
                                let port = server.listen_addr().port();
                                (Some(port), Some(Arc::new(server)))
                            }
                            Err(err) => {
                                server.shutdown().await;
                                rollback_pg_bindings_concurrent(pg_bindings).await;
                                return Err(format!("failed to register HTTP session: {err}"));
                            }
                        },
                        Err(err) => {
                            rollback_pg_bindings_concurrent(pg_bindings).await;
                            return Err(format!("failed to start HTTP proxy listener: {err}"));
                        }
                    }
                }
            } else {
                (None, None)
            };

            Ok(StartedGrant {
                pg_bindings,
                pg_ports,
                http_port,
                newly_started_http_server,
            })
        });

        match start_result {
            Ok(started) => {
                // Commit under lock with identity-checked `Starting` slot and
                // `pending_attaches` accounting.
                let mut server_to_shutdown: Option<Arc<HttpBrokerServer>> = None;
                let mut existing_server_to_detach: Option<Arc<HttpBrokerServer>> = None;
                let pg_to_rollback: Option<Vec<ActivePgBinding>> = {
                    let mut st = h.shared.state.lock();
                    let was_cancelled = cancelled.load(Ordering::Acquire);
                    let slot_matches = matches!(
                        st.sessions.get(&input.session_id),
                        Some(SessionSlot::Starting { cancelled: c }) if Arc::ptr_eq(c, &cancelled)
                    );
                    let http_key_collision = started.newly_started_http_server.is_some()
                        && started
                            .http_port
                            .is_some_and(|p| st.http_servers.contains_key(&p));
                    let missing_attached_server =
                        attached_http_port.is_some_and(|p| !st.http_servers.contains_key(&p));
                    if was_cancelled
                        || !slot_matches
                        || http_key_collision
                        || missing_attached_server
                    {
                        if slot_matches {
                            st.sessions.remove(&input.session_id);
                        }
                        if let Some(new_srv) = started.newly_started_http_server {
                            server_to_shutdown = Some(new_srv);
                        } else if let Some(port) = attached_http_port
                            && let Some(entry) = st.http_servers.get_mut(&port)
                        {
                            entry.pending_attaches = entry.pending_attaches.saturating_sub(1);
                            let srv = Arc::clone(&entry.server);
                            if entry.sessions.is_empty() && entry.pending_attaches == 0 {
                                st.http_servers.remove(&port);
                                server_to_shutdown = Some(srv);
                            } else {
                                existing_server_to_detach = Some(srv);
                            }
                        }
                        Some(started.pg_bindings)
                    } else {
                        if let Some(port) = started.http_port {
                            if let Some(new_srv) = started.newly_started_http_server {
                                let mut set = BTreeSet::new();
                                set.insert(input.session_id.clone());
                                st.http_servers.insert(
                                    port,
                                    SharedHttpEntry {
                                        server: new_srv,
                                        sessions: set,
                                        pending_attaches: 0,
                                    },
                                );
                            } else if let Some(entry) = st.http_servers.get_mut(&port) {
                                entry.pending_attaches = entry.pending_attaches.saturating_sub(1);
                                entry.sessions.insert(input.session_id.clone());
                            }
                        }

                        // Spawn wall-clock-aware hard-lifetime backstop timer so
                        // macOS sleep cannot extend a session past wall-clock expiry.
                        // Spawn the revoke on a detached task (with `abort_timer = false`)
                        // so `detach_session` can NEVER self-abort the revoke before
                        // final telemetry and PG end-checks run.
                        let timer_shared = Arc::clone(&h.shared);
                        let timer_sid = input.session_id.clone();
                        let deadline_unix_ms =
                            now_unix_ms().saturating_add(input.lifetime_secs.saturating_mul(1_000));
                        let timer_handle = h.runtime.spawn(async move {
                            loop {
                                let now = now_unix_ms();
                                if now >= deadline_unix_ms {
                                    break;
                                }
                                let rem_ms = deadline_unix_ms.saturating_sub(now);
                                let step_ms = rem_ms.clamp(1, 30_000);
                                tokio::time::sleep(Duration::from_millis(step_ms)).await;
                            }
                            tokio::spawn(async move {
                                revoke_session_async(timer_shared, timer_sid, true, true, false)
                                    .await;
                            });
                        });

                        st.sessions.insert(
                            input.session_id.clone(),
                            SessionSlot::Active(ActiveRelaySession {
                                pg_bindings: started.pg_bindings,
                                http_port: started.http_port,
                                http_cursor: SessionLogCursor::default(),
                                expiry_abort: Some(timer_handle.abort_handle()),
                            }),
                        );
                        None
                    }
                };

                if let Some(pg_to_revoke) = pg_to_rollback {
                    h.runtime.block_on(async move {
                        let mut join = JoinSet::new();
                        for pg in pg_to_revoke {
                            join.spawn(async move {
                                let _ = pg.session.revoke().await;
                            });
                        }
                        if let Some(srv) = server_to_shutdown {
                            join.spawn(async move {
                                srv.shutdown().await;
                            });
                        } else if let Some(srv) = existing_server_to_detach {
                            let sid = sid_str;
                            join.spawn(async move {
                                let _ = srv.revoke_session(&sid).await;
                            });
                        }
                        let _ = timeout(CONCURRENT_REVOKE_BUDGET, async {
                            while join.join_next().await.is_some() {}
                        })
                        .await;
                    });
                    return refused_json(&BrokerError::default_for(BrokerErrorCode::SessionEnded));
                }

                let (scheduling_priority, relay_throttled) = current_scheduling_priority();
                ok_json(&RelayGrantResponse {
                    ok: true,
                    pg_ports: started.pg_ports,
                    http_port: started.http_port,
                    scheduling_priority,
                    relay_throttled,
                    error: None,
                })
            }
            Err(detail) => {
                let mut orphan_server_to_shutdown: Option<Arc<HttpBrokerServer>> = None;
                {
                    let mut st = h.shared.state.lock();
                    if matches!(
                        st.sessions.get(&input.session_id),
                        Some(SessionSlot::Starting { cancelled: c }) if Arc::ptr_eq(c, &cancelled)
                    ) {
                        st.sessions.remove(&input.session_id);
                    }
                    if let Some(port) = attached_http_port
                        && let Some(entry) = st.http_servers.get_mut(&port)
                    {
                        entry.pending_attaches = entry.pending_attaches.saturating_sub(1);
                        if entry.sessions.is_empty() && entry.pending_attaches == 0 {
                            orphan_server_to_shutdown =
                                st.http_servers.remove(&port).map(|e| e.server);
                        }
                    }
                }
                if let Some(srv) = orphan_server_to_shutdown {
                    h.runtime.block_on(async move {
                        let _ = timeout(CONCURRENT_REVOKE_BUDGET, srv.shutdown()).await;
                    });
                }
                refused_json(&BrokerError::new(BrokerErrorCode::RelayUnavailable, detail))
            }
        }
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

async fn rollback_pg_bindings_concurrent(pg_bindings: Vec<ActivePgBinding>) {
    if pg_bindings.is_empty() {
        return;
    }
    let mut roll = JoinSet::new();
    for pg in pg_bindings {
        roll.spawn(async move {
            let _ = pg.session.revoke().await;
        });
    }
    let _ = timeout(CONCURRENT_REVOKE_BUDGET, async {
        while roll.join_next().await.is_some() {}
    })
    .await;
}

struct DetachedSession {
    pg_bindings: Vec<ActivePgBinding>,
    http_server: Option<Arc<HttpBrokerServer>>,
    shutdown_http_server: bool,
    http_cursor: SessionLogCursor,
    _teardown_guard: InFlightTeardownGuard,
}

fn detach_session(
    shared: &Arc<RelayShared>,
    session_id: &SessionId,
    abort_expiry_timer: bool,
) -> Option<DetachedSession> {
    let mut st = shared.state.lock();
    let slot = st.sessions.remove(session_id)?;
    match slot {
        SessionSlot::Starting { cancelled } => {
            cancelled.store(true, Ordering::Release);
            None
        }
        SessionSlot::Active(mut sess) => {
            // Acquire the teardown guard while still holding `state.lock()` so
            // `lpm_relay_check_drained` cannot observe an empty session map
            // before teardown completes and end-checks are spawned.
            let teardown_guard = InFlightTeardownGuard::acquire(shared);
            if abort_expiry_timer && let Some(abort) = sess.expiry_abort.take() {
                abort.abort();
            } else {
                let _ = sess.expiry_abort.take();
            }
            let (http_server, shutdown_http_server) = match sess.http_port {
                None => (None, false),
                Some(port) => {
                    if let Some(entry) = st.http_servers.get_mut(&port) {
                        entry.sessions.remove(session_id);
                        let last = entry.sessions.is_empty() && entry.pending_attaches == 0;
                        let srv = Arc::clone(&entry.server);
                        if last {
                            st.http_servers.remove(&port);
                        }
                        (Some(srv), last)
                    } else {
                        (None, false)
                    }
                }
            };
            Some(DetachedSession {
                pg_bindings: sess.pg_bindings,
                http_server,
                shutdown_http_server,
                http_cursor: sess.http_cursor,
                _teardown_guard: teardown_guard,
            })
        }
    }
}

async fn revoke_session_async(
    shared: Arc<RelayShared>,
    session_id: SessionId,
    run_end_checks: bool,
    cancel_queries: bool,
    abort_expiry_timer: bool,
) -> (bool, u64) {
    let started = Instant::now();
    let Some(detached) = detach_session(&shared, &session_id, abort_expiry_timer) else {
        return (false, 0);
    };
    let _teardown_guard = detached._teardown_guard;

    // Fan out HTTP session revocation and ALL PG binding revocations
    // CONCURRENTLY under one shared <= 85 ms budget (strictly above PG's 65 ms
    // inner drain budget + cancellation-safe drop guard).
    let mut pg_join = JoinSet::new();
    let pg_for_checks: Vec<(String, Arc<PgBrokerSession>)> = detached
        .pg_bindings
        .iter()
        .map(|pg| (pg.binding_id.clone(), Arc::clone(&pg.session)))
        .collect();

    for mut pg in detached.pg_bindings {
        // Flush any final PG touched databases / privilege warnings before teardown.
        emit_pg_live_telemetry(
            &shared.events,
            &session_id,
            &pg.binding_id,
            &pg.session,
            &mut pg.reported_dbs,
            &mut pg.reported_privilege,
        );
        let s = pg.session;
        pg_join.spawn(async move {
            let _ = s.revoke_with_options(cancel_queries).await;
        });
    }

    let http_cursor = detached.http_cursor;
    let captured_http_delta: Mutex<Option<SessionLogDelta>> = Mutex::new(None);
    let http_fut = async {
        let Some(srv) = detached.http_server else {
            return;
        };
        let delta = srv
            .revoke_session_since(session_id.as_str(), http_cursor)
            .await;
        // Record the final HTTP log delta immediately before awaiting
        // `srv.shutdown()` so a slow shutdown or slow PG drain can never drop it.
        *captured_http_delta.lock() = delta;
        if detached.shutdown_http_server {
            srv.shutdown().await;
        }
    };

    let _ = timeout(CONCURRENT_REVOKE_BUDGET, async {
        let pg_all = async { while pg_join.join_next().await.is_some() {} };
        tokio::join!(pg_all, http_fut);
    })
    .await;

    if let Some(delta) = captured_http_delta.into_inner() {
        emit_http_delta_events(&shared.events, &session_id, &delta);
    }

    let drain_ms = started.elapsed().as_millis() as u64;

    if run_end_checks && !pg_for_checks.is_empty() {
        spawn_pg_end_checks(&shared, &session_id, pg_for_checks);
    }

    (true, drain_ms)
}

fn spawn_pg_end_checks(
    shared: &Arc<RelayShared>,
    session_id: &SessionId,
    pg_for_checks: Vec<(String, Arc<PgBrokerSession>)>,
) {
    for (binding_id, pg) in pg_for_checks {
        let shared_bg = Arc::clone(shared);
        let sid_bg = session_id.clone();
        let guard = InFlightTeardownGuard::acquire(&shared_bg);
        tokio::spawn(async move {
            let _guard = guard;
            let _permit = shared_bg.end_check_semaphore.acquire().await;
            let outcomes = pg.run_end_check().await;
            for (db, outcome) in outcomes {
                emit_end_check_events(&shared_bg.events, &sid_bg, &binding_id, &db, outcome);
            }
        });
    }
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_revoke_session(
    handle: *mut LPMRelayHandle,
    json: *const u8,
    json_len: usize,
) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        let Ok(req) = serde_json::from_slice::<RelayRevokeRequest>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let shared = Arc::clone(&h.shared);
        let (existed, drain_ms) = h.runtime.block_on(revoke_session_async(
            shared,
            req.session_id,
            req.run_end_checks,
            req.cancel_queries,
            true,
        ));
        ok_json(&RelayRevokeResponse {
            ok: true,
            existed,
            drain_ms,
            error: None,
        })
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

fn emit_http_delta_events(
    queue: &Mutex<VecDeque<RelayEvent>>,
    session_id: &SessionId,
    delta: &SessionLogDelta,
) {
    for entry in &delta.entries {
        let status_class = entry
            .status_class
            .as_deref()
            .and_then(|s| s.trim_end_matches('x').parse::<u16>().ok())
            .map(|d| d * 100);
        push_event(
            queue,
            RelayEvent::HttpRequest {
                timestamp_ms: entry.timestamp_unix_ms,
                session_id: session_id.clone(),
                binding_key: entry.binding_key.clone(),
                host: entry.host.clone(),
                method: entry.method.clone(),
                path_prefix: entry.path_prefix.clone(),
                status_class,
                bytes: entry.bytes,
                duration_ms: entry.duration_ms,
                outcome: format!("{:?}", entry.outcome).to_ascii_lowercase(),
            },
        );
    }
    for host in &delta.observed_hosts {
        push_event(
            queue,
            RelayEvent::ObservedConnectHost {
                session_id: session_id.clone(),
                host: host.clone(),
            },
        );
    }
    for ev in &delta.passthrough_failures {
        push_event(
            queue,
            RelayEvent::PassthroughFallback {
                timestamp_ms: now_unix_ms(),
                session_id: session_id.clone(),
                host: ev.host.clone(),
                binding_key: ev.affected_keys.first().cloned(),
                client_hint: Some(ev.reason.clone()),
            },
        );
    }
}

fn emit_pg_live_telemetry(
    queue: &Mutex<VecDeque<RelayEvent>>,
    session_id: &SessionId,
    binding_id: &str,
    pg: &PgBrokerSession,
    reported_dbs: &mut BTreeSet<String>,
    reported_privilege: &mut bool,
) {
    let ts = now_unix_ms();
    for db in pg.touched_databases() {
        if reported_dbs.insert(db.clone()) {
            push_event(
                queue,
                RelayEvent::PgDatabaseTouched {
                    timestamp_ms: ts,
                    session_id: session_id.clone(),
                    binding_id: binding_id.to_owned(),
                    database: db,
                },
            );
        }
    }
    if !*reported_privilege && let Some(report) = pg.privilege_report() {
        *reported_privilege = true;
        if !report.warnings.is_empty() {
            push_event(
                queue,
                RelayEvent::PgPrivilegeReport {
                    session_id: session_id.clone(),
                    binding_id: binding_id.to_owned(),
                    warnings: report.warnings,
                },
            );
        }
    }
}

fn emit_end_check_events(
    queue: &Mutex<VecDeque<RelayEvent>>,
    session_id: &SessionId,
    binding_id: &str,
    database: &str,
    outcome: EndCheckOutcome,
) {
    let ts = now_unix_ms();
    match outcome {
        EndCheckOutcome::Clean => {}
        EndCheckOutcome::PasswordRejected { sqlstate } => {
            push_event(
                queue,
                RelayEvent::PgEndCheckAlert {
                    timestamp_ms: ts,
                    session_id: session_id.clone(),
                    binding_id: binding_id.to_owned(),
                    kind: "pg_own_password_rejected".to_owned(),
                    summary: format!(
                        "brokered PostgreSQL role password was rejected at session end ({sqlstate}); binding held pending review"
                    ),
                    hold_binding: true,
                },
            );
        }
        EndCheckOutcome::Alerts {
            alerts,
            hold_binding,
        } => {
            for alert in alerts {
                push_event(
                    queue,
                    RelayEvent::PgEndCheckAlert {
                        timestamp_ms: ts,
                        session_id: session_id.clone(),
                        binding_id: binding_id.to_owned(),
                        kind: "pg_session_diff_alert".to_owned(),
                        summary: format!("{alert:?}"),
                        hold_binding,
                    },
                );
            }
        }
        EndCheckOutcome::DatabaseRemoved => {
            push_event(
                queue,
                RelayEvent::PgEndCheckAlert {
                    timestamp_ms: ts,
                    session_id: session_id.clone(),
                    binding_id: binding_id.to_owned(),
                    kind: "pg_database_removed".to_owned(),
                    summary: format!("touched database {database:?} was not found at session end"),
                    hold_binding: false,
                },
            );
        }
        EndCheckOutcome::Unverified { reason } => {
            push_event(
                queue,
                RelayEvent::PgEndCheckAlert {
                    timestamp_ms: ts,
                    session_id: session_id.clone(),
                    binding_id: binding_id.to_owned(),
                    kind: "pg_end_check_unverified".to_owned(),
                    summary: reason,
                    hold_binding: false,
                },
            );
        }
    }
}

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_relay_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_revoke_all(handle: *mut LPMRelayHandle) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        let started = Instant::now();
        let (all_sessions, all_servers, teardown_guard) = {
            let mut st = h.shared.state.lock();
            let sessions = std::mem::take(&mut st.sessions);
            let servers = std::mem::take(&mut st.http_servers);
            let guard = (!sessions.is_empty() || !servers.is_empty())
                .then(|| InFlightTeardownGuard::acquire(&h.shared));
            (sessions, servers, guard)
        };
        let revoked_count = all_sessions.len() as u32;
        let mut end_check_batches = Vec::new();
        let shared_for_revokes = Arc::clone(&h.shared);
        h.runtime.block_on(async move {
            let _teardown_guard = teardown_guard;
            let mut join_set = JoinSet::new();
            for (sid, slot) in all_sessions {
                match slot {
                    SessionSlot::Starting { cancelled } => {
                        cancelled.store(true, Ordering::Release);
                    }
                    SessionSlot::Active(mut sess) => {
                        if let Some(abort) = sess.expiry_abort.take() {
                            abort.abort();
                        }
                        if let Some(port) = sess.http_port
                            && let Some(entry) = all_servers.get(&port)
                            && let Some(delta) = entry
                                .server
                                .session_log_since(sid.as_str(), sess.http_cursor)
                        {
                            emit_http_delta_events(&shared_for_revokes.events, &sid, &delta);
                        }
                        let mut pg_checks = Vec::with_capacity(sess.pg_bindings.len());
                        for mut pg in sess.pg_bindings {
                            emit_pg_live_telemetry(
                                &shared_for_revokes.events,
                                &sid,
                                &pg.binding_id,
                                &pg.session,
                                &mut pg.reported_dbs,
                                &mut pg.reported_privilege,
                            );
                            pg_checks.push((pg.binding_id, Arc::clone(&pg.session)));
                            let s = pg.session;
                            join_set.spawn(async move {
                                let _ = s.revoke().await;
                            });
                        }
                        if !pg_checks.is_empty() {
                            end_check_batches.push((sid, pg_checks));
                        }
                    }
                }
            }
            for (_, entry) in all_servers {
                let srv = entry.server;
                join_set.spawn(async move {
                    srv.shutdown().await;
                });
            }
            let _ = timeout(CONCURRENT_REVOKE_BUDGET, async {
                while join_set.join_next().await.is_some() {}
            })
            .await;

            for (sid, pg_checks) in end_check_batches {
                spawn_pg_end_checks(&shared_for_revokes, &sid, pg_checks);
            }
        });
        let drain_ms = started.elapsed().as_millis() as u64;
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "revokedCount": revoked_count,
            "drainMs": drain_ms,
        }))
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CancelQueriesInput {
    session_id: SessionId,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_cancel_queries(
    handle: *mut LPMRelayHandle,
    json: *const u8,
    json_len: usize,
) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        let Ok(input) = serde_json::from_slice::<CancelQueriesInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        // Snapshot Arc<PgBrokerSession> handles under the lock and DROP the
        // lock BEFORE awaiting any network cancel I/O.
        let pg_handles: Vec<Arc<PgBrokerSession>> = {
            let guard = h.shared.state.lock();
            match guard.sessions.get(&input.session_id) {
                Some(SessionSlot::Active(sess)) => sess
                    .pg_bindings
                    .iter()
                    .map(|b| Arc::clone(&b.session))
                    .collect(),
                _ => Vec::new(),
            }
        };
        let cancelled: u32 = if pg_handles.is_empty() {
            0
        } else {
            h.runtime.block_on(async move {
                let mut join_set = JoinSet::new();
                for pg in pg_handles {
                    join_set.spawn(async move { pg.cancel_active_queries().await as u32 });
                }
                let mut total = 0u32;
                let _ = timeout(CONCURRENT_REVOKE_BUDGET, async {
                    while let Some(res) = join_set.join_next().await {
                        if let Ok(n) = res {
                            total = total.saturating_add(n);
                        }
                    }
                })
                .await;
                total
            })
        };
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "ok": true,
            "cancelledConnections": cancelled,
        }))
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_relay_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_health(handle: *mut LPMRelayHandle) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        let (active_sessions, pg_sessions, http_sessions) = {
            let guard = h.shared.state.lock();
            let mut active = 0u32;
            let mut pg = 0u32;
            let mut http = 0u32;
            for slot in guard.sessions.values() {
                if let SessionSlot::Active(s) = slot {
                    active += 1;
                    pg += s.pg_bindings.len() as u32;
                    if s.http_port.is_some() {
                        http += 1;
                    }
                }
            }
            (active, pg, http)
        };
        let (scheduling_priority, relay_throttled) = current_scheduling_priority();
        ok_json(&RelayHealthResponse {
            active_sessions,
            scheduling_priority,
            relay_throttled,
            pg_sessions,
            http_sessions,
        })
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_relay_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_poll_events(
    handle: *mut LPMRelayHandle,
    max_events: u32,
) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        let (scheduling_priority, relay_throttled) = current_scheduling_priority();

        // Snapshot session handles & cursors briefly under `state.lock()`, then
        // collect incremental HTTP & PG telemetry OUTSIDE `state.lock()` so
        // concurrent grants/revokes never stall behind log collection.
        struct PollHttpItem {
            session_id: SessionId,
            server: Arc<HttpBrokerServer>,
            cursor: SessionLogCursor,
        }
        struct PollPgItem {
            session_id: SessionId,
            binding_id: String,
            session: Arc<PgBrokerSession>,
        }
        let mut http_items = Vec::new();
        let mut pg_items = Vec::new();
        let mut health_event = None;
        {
            let mut st = h.shared.state.lock();
            if let Some(prio) = scheduling_priority
                && st.last_reported_throttled != Some(relay_throttled)
            {
                st.last_reported_throttled = Some(relay_throttled);
                health_event = Some(RelayEvent::HealthSample {
                    scheduling_priority: prio,
                    relay_throttled,
                });
            }
            for (sid, slot) in &st.sessions {
                let SessionSlot::Active(sess) = slot else {
                    continue;
                };
                for pg in &sess.pg_bindings {
                    pg_items.push(PollPgItem {
                        session_id: sid.clone(),
                        binding_id: pg.binding_id.clone(),
                        session: Arc::clone(&pg.session),
                    });
                }
                if let Some(port) = sess.http_port
                    && let Some(entry) = st.http_servers.get(&port)
                {
                    http_items.push(PollHttpItem {
                        session_id: sid.clone(),
                        server: Arc::clone(&entry.server),
                        cursor: sess.http_cursor,
                    });
                }
            }
        }
        if let Some(ev) = health_event {
            push_event(&h.shared.events, ev);
        }

        // Collect incremental HTTP log deltas outside `state.lock()`.
        let mut http_updates: Vec<(SessionId, SessionLogCursor, SessionLogDelta)> = Vec::new();
        for item in http_items {
            if let Some(delta) = item
                .server
                .session_log_since(item.session_id.as_str(), item.cursor)
                && (!delta.entries.is_empty()
                    || !delta.observed_hosts.is_empty()
                    || !delta.passthrough_failures.is_empty())
            {
                http_updates.push((item.session_id, item.cursor, delta));
            }
        }

        // Collect live PG touched DBs & privilege warnings outside `state.lock()`.
        let mut pg_snapshots: Vec<(SessionId, String, Vec<String>, Vec<String>)> = Vec::new();
        for item in pg_items {
            let dbs = item.session.touched_databases();
            let warnings = item
                .session
                .privilege_report()
                .map(|r| r.warnings)
                .unwrap_or_default();
            if !dbs.is_empty() || !warnings.is_empty() {
                pg_snapshots.push((item.session_id, item.binding_id, dbs, warnings));
            }
        }

        // Commit advanced cursors & deduplicated PG telemetry under brief lock
        // (only advancing when `sess.http_cursor == base_cursor` so overlapping
        // polls never duplicate events or regress counters), then enqueue events
        // AFTER dropping `state.lock()`.
        let mut accepted_http_deltas: Vec<(SessionId, SessionLogDelta)> = Vec::new();
        let mut pending_pg_events: Vec<RelayEvent> = Vec::new();
        if !http_updates.is_empty() || !pg_snapshots.is_empty() {
            let ts = now_unix_ms();
            let mut st = h.shared.state.lock();
            for (sid, base_cursor, delta) in http_updates {
                if let Some(SessionSlot::Active(sess)) = st.sessions.get_mut(&sid)
                    && sess.http_cursor == base_cursor
                    && delta.next_cursor != base_cursor
                {
                    sess.http_cursor = delta.next_cursor;
                    accepted_http_deltas.push((sid, delta));
                }
            }
            for (sid, bid, dbs, warnings) in pg_snapshots {
                if let Some(SessionSlot::Active(sess)) = st.sessions.get_mut(&sid)
                    && let Some(pg) = sess.pg_bindings.iter_mut().find(|b| b.binding_id == bid)
                {
                    for db in dbs {
                        if pg.reported_dbs.insert(db.clone()) {
                            pending_pg_events.push(RelayEvent::PgDatabaseTouched {
                                timestamp_ms: ts,
                                session_id: sid.clone(),
                                binding_id: bid.clone(),
                                database: db,
                            });
                        }
                    }
                    if !pg.reported_privilege && !warnings.is_empty() {
                        pg.reported_privilege = true;
                        pending_pg_events.push(RelayEvent::PgPrivilegeReport {
                            session_id: sid.clone(),
                            binding_id: bid.clone(),
                            warnings,
                        });
                    }
                }
            }
        }

        for (sid, delta) in accepted_http_deltas {
            emit_http_delta_events(&h.shared.events, &sid, &delta);
        }
        for ev in pending_pg_events {
            push_event(&h.shared.events, ev);
        }

        let cap = (max_events as usize).min(MAX_QUEUED_EVENTS);
        let events: Vec<RelayEvent> = {
            let mut q = h.shared.events.lock();
            let count = cap.min(q.len());
            q.drain(..count).collect()
        };
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "events": events,
        }))
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_check_drained(
    handle: *mut LPMRelayHandle,
    json: *const u8,
    json_len: usize,
) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_relay_create`.
        let h = unsafe { &*handle };
        let Ok(req) = serde_json::from_slice::<RelayLeaseRequest>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let (active_sessions, in_flight_teardowns) = {
            let st = h.shared.state.lock();
            (
                st.sessions.len() as u32,
                h.shared.in_flight_teardowns.load(Ordering::Acquire),
            )
        };
        ok_json(&RelayLeaseResponse {
            lease_id: req.lease_id,
            drained: active_sessions == 0 && in_flight_teardowns == 0,
            active_sessions,
        })
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_broker_core::BrokerCore;
    use lpm_broker_core::sessions::{
        ResolvedHttpBinding, SessionApprovalMode, SessionOpenMetadata,
    };
    use lpm_broker_protocol::{HomeScope, OpenSessionRequest, RequestMode};
    use lpm_env_companion::brokered::{
        HttpPathPolicy, HttpPlaceholderKind, HttpPlacement, HttpUpstreamTrust, PlaceholderCharset,
    };

    fn encode_test_lpmf(header: &impl Serialize, blobs: &[&[u8]]) -> Vec<u8> {
        let json = serde_json::to_vec(header).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(b"LPMF");
        out.push(1);
        out.extend_from_slice(&((blobs.len() + 1) as u32).to_be_bytes());
        out.extend_from_slice(&(json.len() as u32).to_be_bytes());
        out.extend_from_slice(&json);
        for b in blobs {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }
        out
    }

    fn allocate_disjoint_test_port() -> (std::net::TcpListener, u16) {
        use std::sync::atomic::AtomicUsize;
        static STEP: AtomicUsize = AtomicUsize::new(0);
        let span = usize::from(
            lpm_broker_protocol::PORT_BLOCK_END - lpm_broker_protocol::PORT_BLOCK_START + 1,
        );
        // Spread starting offsets across parallel nextest processes by PID.
        let pid_offset = (std::process::id() as usize).wrapping_mul(17) % span;
        for _ in 0..span {
            let step = STEP.fetch_add(1, Ordering::Relaxed);
            let idx = (pid_offset + step) % span;
            let candidate = lpm_broker_protocol::PORT_BLOCK_START + idx as u16;
            if let Ok(listener) =
                std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, candidate))
            {
                return (listener, candidate);
            }
        }
        panic!("exhausted broker test port block");
    }

    fn encode_base64_for_test(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn make_http_binding(id: &str, env_key: &str, host: &str) -> ResolvedHttpBinding {
        ResolvedHttpBinding {
            binding_id: id.to_owned(),
            env_key: env_key.to_owned(),
            binding: HttpBinding {
                hosts: vec![host.to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer {}],
                path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                preset_id: None,
                placeholder: HttpPlaceholderKind::Prefixed {
                    prefix: "tok_".to_owned(),
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: vec![],
                is_admin_class: false,
            },
            real_secret: Zeroizing::new(b"real-upstream-test-secret-0123456789".to_vec()),
            lifetime_secs: None,
        }
    }

    #[test]
    fn shared_http_listener_accepts_prebound_fd_serves_multiple_sessions_and_revokes_within_100ms()
    {
        assert_eq!(lpm_relay_abi_version(), ABI_VERSION);
        let now_ms = now_unix_ms();

        // Bind a real loopback listener inside 23552..=23615 (simulating Agent xpc_fd_create).
        let (prebound_listener, free_http_port) = allocate_disjoint_test_port();

        let mut core = BrokerCore::new();
        let req = OpenSessionRequest {
            home: HomeScope {
                home_digest: "b".repeat(64),
                credential_scope: None,
            },
            vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
            environment: "development".to_owned(),
            project_root: None,
            command_label: Some("lpm dev".to_owned()),
            binding_ids: None,
            requested_lifetime_secs: Some(3600),
            resume_ports: BTreeMap::new(),
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: None,
            approval_mode: SessionApprovalMode::ApprovalOff,
            bindings_generation: 1,
            sensitive_environments: Default::default(),
            preload_enabled: true,
        };
        let p1 = core
            .open_session(
                &req,
                &meta,
                &[],
                &[make_http_binding(
                    "openai-1",
                    "OPENAI_API_KEY",
                    "api.openai.com",
                )],
                None,
                now_ms,
            )
            .expect("session 1");
        let p2 = core
            .open_session(
                &req,
                &meta,
                &[],
                &[make_http_binding(
                    "stripe-1",
                    "STRIPE_API_KEY",
                    "api.stripe.com",
                )],
                None,
                now_ms + 100,
            )
            .expect("session 2");
        // Both sessions share ONE HTTP port in BrokerCore.
        assert_eq!(
            p1.opened.http_proxy.as_ref().unwrap().local_port,
            p2.opened.http_proxy.as_ref().unwrap().local_port
        );

        let relay = lpm_relay_create();
        assert!(!relay.is_null());

        // Grant session 1 using the Agent's pre-bound listener fd.
        #[cfg(unix)]
        let passed_fds = {
            use std::os::fd::AsRawFd as _;
            vec![prebound_listener.as_raw_fd()]
        };
        #[cfg(not(unix))]
        let passed_fds: Vec<i32> = Vec::new();
        #[cfg(not(unix))]
        drop(prebound_listener);

        let h1 = p1.relay_grant.http_session.as_ref().unwrap();
        let f1_header = serde_json::json!({
            "sessionId": p1.relay_grant.session_id,
            "vaultId": p1.relay_grant.vault_id,
            "environment": p1.relay_grant.environment,
            "lifetimeSecs": p1.relay_grant.lifetime_secs,
            "pgBindings": [],
            "httpSession": {
                "localPort": free_http_port,
                "proxyTokenBlob": 1,
                "rootCertPem": h1.ca_material.root_cert_pem,
                "intermediateCertPem": h1.ca_material.intermediate_cert_pem,
                "intermediateKeyDerBlob": 2,
                "listenerFdIndex": if cfg!(unix) { Some(0usize) } else { None },
                "bindings": [{
                    "bindingId": h1.bindings[0].binding_id,
                    "envKey": h1.bindings[0].env_key,
                    "binding": h1.bindings[0].binding,
                    "realSecretBlob": 3,
                    "standin": h1.bindings[0].standin
                }]
            }
        });
        let f1_bytes = encode_test_lpmf(
            &f1_header,
            &[
                h1.proxy_token.as_bytes(),
                h1.ca_material.intermediate_key_der.as_slice(),
                h1.bindings[0].real_secret.as_slice(),
            ],
        );
        let r1 = unsafe {
            lpm_relay_apply_grant(
                relay,
                f1_bytes.as_ptr(),
                f1_bytes.len(),
                passed_fds.as_ptr(),
                passed_fds.len(),
            )
        };
        let r1_slice = unsafe { slice::from_raw_parts(r1.data, r1.data_len) };
        let r1_body = String::from_utf8_lossy(r1_slice).into_owned();
        assert_eq!(r1.status, STATUS_OK, "grant 1 failed: {r1_body}");
        let r1_reply: RelayGrantResponse = serde_json::from_slice(r1_slice).unwrap();
        assert_eq!(r1_reply.http_port, Some(free_http_port));
        unsafe { lpm_relay_release(r1) };

        // Grant session 2 (WITH a corporate chained proxy) onto the SAME shared
        // HTTP port — must attach to the single existing HttpBrokerServer with
        // no second bind and no doubled listener.
        let h2 = p2.relay_grant.http_session.as_ref().unwrap();
        let f2_header = serde_json::json!({
            "sessionId": p2.relay_grant.session_id,
            "vaultId": p2.relay_grant.vault_id,
            "environment": p2.relay_grant.environment,
            "lifetimeSecs": p2.relay_grant.lifetime_secs,
            "pgBindings": [],
            "httpSession": {
                "localPort": free_http_port,
                "proxyTokenBlob": 1,
                "rootCertPem": h2.ca_material.root_cert_pem,
                "intermediateCertPem": h2.ca_material.intermediate_cert_pem,
                "intermediateKeyDerBlob": 2,
                "chainedProxy": {
                    "host": "proxy.corp.example",
                    "port": 3128,
                    "proxyAuthorizationBlob": 4
                },
                "bindings": [{
                    "bindingId": h2.bindings[0].binding_id,
                    "envKey": h2.bindings[0].env_key,
                    "binding": h2.bindings[0].binding,
                    "realSecretBlob": 3,
                    "standin": h2.bindings[0].standin
                }]
            }
        });
        let f2_bytes = encode_test_lpmf(
            &f2_header,
            &[
                h2.proxy_token.as_bytes(),
                h2.ca_material.intermediate_key_der.as_slice(),
                h2.bindings[0].real_secret.as_slice(),
                b"Basic dXNlcjpwYXNz",
            ],
        );
        let r2 = unsafe {
            lpm_relay_apply_grant(relay, f2_bytes.as_ptr(), f2_bytes.len(), ptr::null(), 0)
        };
        assert_eq!(r2.status, STATUS_OK);
        unsafe { lpm_relay_release(r2) };
        let server_count = unsafe { (&*relay).shared.state.lock().http_servers.len() };
        assert_eq!(server_count, 1);

        // Health reports 2 active HTTP sessions.
        let health_res = unsafe { lpm_relay_health(relay) };
        assert_eq!(health_res.status, STATUS_OK);
        let health: RelayHealthResponse = serde_json::from_slice(unsafe {
            slice::from_raw_parts(health_res.data, health_res.data_len)
        })
        .unwrap();
        assert_eq!(health.active_sessions, 2);
        assert_eq!(health.http_sessions, 2);
        unsafe { lpm_relay_release(health_res) };

        // Revoke session 1 within 100 ms; session 2 remains live.
        let rev1_json = serde_json::to_vec(&RelayRevokeRequest {
            session_id: p1.relay_grant.session_id,
            run_end_checks: false,
            cancel_queries: true,
        })
        .unwrap();
        let rev1 = unsafe { lpm_relay_revoke_session(relay, rev1_json.as_ptr(), rev1_json.len()) };
        assert_eq!(rev1.status, STATUS_OK);
        let rev1_reply: RelayRevokeResponse =
            serde_json::from_slice(unsafe { slice::from_raw_parts(rev1.data, rev1.data_len) })
                .unwrap();
        assert!(rev1_reply.existed);
        assert!(rev1_reply.drain_ms <= 100);
        unsafe { lpm_relay_release(rev1) };

        // Revoke remaining session 2 and confirm drained.
        let rev_all = unsafe { lpm_relay_revoke_all(relay) };
        assert_eq!(rev_all.status, STATUS_OK);
        unsafe { lpm_relay_release(rev_all) };

        let lease_json = serde_json::to_vec(&RelayLeaseRequest {
            lease_id: "lease-1".to_owned(),
        })
        .unwrap();
        let lease_res =
            unsafe { lpm_relay_check_drained(relay, lease_json.as_ptr(), lease_json.len()) };
        assert_eq!(lease_res.status, STATUS_OK);
        let lease: RelayLeaseResponse = serde_json::from_slice(unsafe {
            slice::from_raw_parts(lease_res.data, lease_res.data_len)
        })
        .unwrap();
        assert!(lease.drained);
        assert_eq!(lease.active_sessions, 0);
        unsafe { lpm_relay_release(lease_res) };

        #[cfg(unix)]
        drop(prebound_listener);
        unsafe { lpm_relay_destroy(relay) };
    }

    #[cfg(unix)]
    #[test]
    fn relay_matches_verbatim_grant_frame_fds_by_bound_port_and_rejects_mismatched_port() {
        use std::os::fd::AsRawFd as _;
        let relay = lpm_relay_create();
        assert!(!relay.is_null());

        let (prebound, http_port) = allocate_disjoint_test_port();
        let wrong_port = if http_port > 23552 {
            http_port - 1
        } else {
            http_port + 1
        };

        let now_ms = now_unix_ms();
        let hosts = vec!["api.example.com".to_owned()];
        let ca = lpm_broker_core::ca::generate_session_ca(&hosts, 3600, now_ms).unwrap();

        let sample_binding = make_http_binding("b-http-fd", "API_KEY", "api.example.com").binding;
        let make_verbatim_frame = |sid: &str, port: u16, explicit_idx: Option<usize>| {
            let mut header = serde_json::json!({
                "sessionId": sid,
                "vaultId": "v-fd-test",
                "environment": "development",
                "lifetimeSecs": 300,
                "pgBindings": [],
                "httpSession": {
                    "localPort": port,
                    "proxyTokenBlob": 1,
                    "rootCertPem": ca.root_cert_pem,
                    "intermediateCertPem": ca.intermediate_cert_pem,
                    "intermediateKeyDerBlob": 2,
                    "bindings": [{
                        "bindingId": "b-http-fd",
                        "envKey": "API_KEY",
                        "binding": sample_binding,
                        "realSecretBlob": 3,
                        "standin": "lpm_proxy_fd_test_standin_0001"
                    }]
                }
            });
            if let Some(idx) = explicit_idx {
                header["httpSession"]["listenerFdIndex"] = serde_json::json!(idx);
            }
            let token = "b".repeat(64);
            encode_test_lpmf(
                &header,
                &[
                    token.as_bytes(),
                    ca.intermediate_key_der.as_slice(),
                    b"secret_value",
                ],
            )
        };

        let fds = [prebound.as_raw_fd()];

        // 1. Explicit listenerFdIndex pointing at an FD bound to a different port is refused.
        let bad_frame = make_verbatim_frame("s_fd_bad_0001", wrong_port, Some(0));
        let bad_res = unsafe {
            lpm_relay_apply_grant(relay, bad_frame.as_ptr(), bad_frame.len(), fds.as_ptr(), 1)
        };
        assert_eq!(bad_res.status, STATUS_REFUSED);
        unsafe { lpm_relay_release(bad_res) };

        // 2. Verbatim LPMAgentCore frame (no listenerFdIndex) pairs automatically by bound port.
        let ok_frame = make_verbatim_frame("s_fd_auto_0001", http_port, None);
        let ok_res = unsafe {
            lpm_relay_apply_grant(relay, ok_frame.as_ptr(), ok_frame.len(), fds.as_ptr(), 1)
        };
        assert_eq!(ok_res.status, STATUS_OK);
        unsafe { lpm_relay_release(ok_res) };

        // 3. Duplicate active session_id is refused without disturbing the active session.
        let dup_res = unsafe {
            lpm_relay_apply_grant(relay, ok_frame.as_ptr(), ok_frame.len(), ptr::null(), 0)
        };
        assert_eq!(dup_res.status, STATUS_REFUSED);
        unsafe { lpm_relay_release(dup_res) };

        let rev = unsafe { lpm_relay_revoke_all(relay) };
        assert_eq!(rev.status, STATUS_OK);
        unsafe { lpm_relay_release(rev) };
        drop(prebound);
        unsafe { lpm_relay_destroy(relay) };
    }

    #[test]
    fn pure_rust_ca_material_passes_http_broker_verification_across_64_random_keys() {
        let now_ms = now_unix_ms();
        let hosts = vec!["api.openai.com".to_owned(), "api.stripe.com".to_owned()];
        for _ in 0..64 {
            let mat = lpm_broker_core::ca::generate_session_ca(&hosts, 3600, now_ms)
                .expect("generate pure-Rust CA");
            let inter_der = decode_cert_pem_to_der(&mat.intermediate_cert_pem).expect("decode PEM");
            let (not_before_unix, not_after_unix) = {
                let (_, x509) = x509_parser::prelude::X509Certificate::from_der(&inter_der)
                    .expect("parse intermediate X509");
                (
                    x509.validity().not_before.timestamp(),
                    x509.validity().not_after.timestamp(),
                )
            };
            let http_mat = SessionCaMaterial {
                root_cert_pem: mat.root_cert_pem,
                intermediate_cert_der: inter_der,
                intermediate_key_der: mat.intermediate_key_der,
                permitted_hosts: hosts.clone(),
                not_before_unix,
                not_after_unix,
            };
            lpm_http_broker::SessionCa::from_material(http_mat)
                .expect("lpm-http-broker must accept every generated pure-Rust session CA");
        }
    }

    #[test]
    fn expiry_timer_revokes_session_without_self_abort_and_schedules_end_checks() {
        use std::io::{Read as _, Write as _};

        let relay = lpm_relay_create();
        assert!(!relay.is_null());

        let (pg_probe, free_pg_port) = allocate_disjoint_test_port();
        let (http_probe, free_http_port) = allocate_disjoint_test_port();
        #[cfg(unix)]
        let passed_fds = {
            use std::os::fd::AsRawFd as _;
            vec![pg_probe.as_raw_fd(), http_probe.as_raw_fd()]
        };
        #[cfg(not(unix))]
        let passed_fds: Vec<i32> = Vec::new();
        #[cfg(not(unix))]
        {
            drop(pg_probe);
            drop(http_probe);
        }

        let now_ms = now_unix_ms();
        let hosts = vec!["api.example.com".to_owned()];
        let ca = lpm_broker_core::ca::generate_session_ca(&hosts, 3600, now_ms).unwrap();
        let http_binding = make_http_binding("b-http-timer", "API_KEY", "api.example.com").binding;
        let proxy_token = "c".repeat(64);

        let pg_binding = lpm_env_companion::brokered::PostgresqlBinding {
            host: "127.0.0.1".to_owned(),
            port: 1,
            unix_socket_path: None,
            database: "app".to_owned(),
            user: "app_user".to_owned(),
            provider: lpm_env_companion::brokered::PgProvider::Generic,
            mode: lpm_env_companion::brokered::PgConnectionMode::Direct,
            url_syntax: lpm_env_companion::brokered::PgUrlSyntax::Uri,
            kept_params: BTreeMap::new(),
            upstream_auth: lpm_env_companion::brokered::PgUpstreamAuth::Scram,
            require_channel_binding: false,
            require_auth: None,
            plaintext_loopback: true,
            allow_local_vm_bridge_plaintext: false,
            trust: lpm_env_companion::brokered::PgUpstreamTrust::BundledRoots {},
            server_version_major: None,
            readability: None,
            credential_mode: lpm_env_companion::brokered::PgCredentialMode::Static,
            routing_options: None,
            discrete_keys: None,
        };
        let header = serde_json::json!({
            "sessionId": "s_timer_exp_0001",
            "vaultId": "v-timer-test",
            "environment": "development",
            "lifetimeSecs": 1,
            "pgBindings": [{
                "bindingId": "pg-timer-1",
                "envKey": "DATABASE_URL",
                "binding": pg_binding,
                "upstreamPasswordBlob": 1,
                "localPort": free_pg_port,
                "sessionTokenBlob": 2,
                "maxConnections": 4,
                "initialScramPlusPin": false,
                "credentialGroupKey": "grp-timer"
            }],
            "httpSession": {
                "localPort": free_http_port,
                "proxyTokenBlob": 3,
                "rootCertPem": ca.root_cert_pem,
                "intermediateCertPem": ca.intermediate_cert_pem,
                "intermediateKeyDerBlob": 4,
                "bindings": [{
                    "bindingId": "b-http-timer",
                    "envKey": "API_KEY",
                    "binding": http_binding,
                    "realSecretBlob": 5,
                    "standin": "lpm_proxy_timer_test_standin_001"
                }]
            }
        });
        let frame = encode_test_lpmf(
            &header,
            &[
                b"real-pg-pw",
                b"lpm_pg_timer_session_token_0001",
                proxy_token.as_bytes(),
                ca.intermediate_key_der.as_slice(),
                b"real-http-secret",
            ],
        );
        let grant_res = unsafe {
            lpm_relay_apply_grant(
                relay,
                frame.as_ptr(),
                frame.len(),
                passed_fds.as_ptr(),
                passed_fds.len(),
            )
        };
        assert_eq!(grant_res.status, STATUS_OK);
        unsafe { lpm_relay_release(grant_res) };
        #[cfg(unix)]
        {
            drop(pg_probe);
            drop(http_probe);
        }

        // Record an authenticated HTTP CONNECT on the session without calling
        // `lpm_relay_poll_events` beforehand; its final delta event is ONLY
        // emitted after `revoke_session_async` finishes its teardown `.await`.
        let mut conn =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, free_http_port))
                .expect("connect to timer HTTP listener");
        let auth = encode_base64_for_test(format!("lpm:{proxy_token}").as_bytes());
        write!(
            conn,
            "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        )
        .expect("send CONNECT");
        let mut resp = [0u8; 64];
        let n = conn.read(&mut resp).expect("read CONNECT status");
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap_or("")
                .starts_with("HTTP/1.1 200"),
            "expected 200 Connection Established"
        );
        drop(conn);

        // Wait for the 1 s wall-clock backstop timer to fire and complete
        // revocation + post-await HTTP delta emission + detached end-checks.
        let mut drained = false;
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(100));
            let lease_json = serde_json::to_vec(&RelayLeaseRequest {
                lease_id: "lease-timer".to_owned(),
            })
            .unwrap();
            let lease_res =
                unsafe { lpm_relay_check_drained(relay, lease_json.as_ptr(), lease_json.len()) };
            assert_eq!(lease_res.status, STATUS_OK);
            let lease: RelayLeaseResponse = serde_json::from_slice(unsafe {
                slice::from_raw_parts(lease_res.data, lease_res.data_len)
            })
            .unwrap();
            unsafe { lpm_relay_release(lease_res) };
            if lease.drained && lease.active_sessions == 0 {
                drained = true;
                break;
            }
        }
        assert!(
            drained,
            "1 s session must expire and drain via backstop timer"
        );

        // Verify post-await revocation work actually ran by polling the final
        // HTTP delta event emitted after the teardown await.
        let poll_res = unsafe { lpm_relay_poll_events(relay, 64) };
        assert_eq!(poll_res.status, STATUS_OK);
        let polled: serde_json::Value = serde_json::from_slice(unsafe {
            slice::from_raw_parts(poll_res.data, poll_res.data_len)
        })
        .unwrap();
        unsafe { lpm_relay_release(poll_res) };
        let events: Vec<RelayEvent> =
            serde_json::from_value(polled["events"].clone()).expect("decode RelayEvent list");
        assert!(
            events.iter().any(|ev| matches!(
                ev,
                RelayEvent::ObservedConnectHost { session_id, host }
                    if session_id.as_str() == "s_timer_exp_0001" && host == "api.example.com"
            )),
            "expiry timer must complete post-await final HTTP delta emission without self-aborting; got {events:?}"
        );

        // Confirm both listeners were closed and are bindable again.
        assert!(std::net::TcpListener::bind(("127.0.0.1", free_pg_port)).is_ok());
        assert!(std::net::TcpListener::bind(("127.0.0.1", free_http_port)).is_ok());

        unsafe { lpm_relay_destroy(relay) };
    }

    #[test]
    fn check_drained_reports_not_drained_while_detached_session_teardown_is_in_flight() {
        let relay = lpm_relay_create();
        assert!(!relay.is_null());

        let (http_probe, free_http_port) = allocate_disjoint_test_port();
        #[cfg(unix)]
        let passed_fds = {
            use std::os::fd::AsRawFd as _;
            vec![http_probe.as_raw_fd()]
        };
        #[cfg(not(unix))]
        let passed_fds: Vec<i32> = Vec::new();
        #[cfg(not(unix))]
        drop(http_probe);

        let now_ms = now_unix_ms();
        let hosts = vec!["api.example.com".to_owned()];
        let ca = lpm_broker_core::ca::generate_session_ca(&hosts, 3600, now_ms).unwrap();
        let http_binding = make_http_binding("b-http-drain", "API_KEY", "api.example.com").binding;
        let proxy_token = "d".repeat(64);
        let header = serde_json::json!({
            "sessionId": "s_drain_race_0001",
            "vaultId": "v-drain-test",
            "environment": "development",
            "lifetimeSecs": 300,
            "pgBindings": [],
            "httpSession": {
                "localPort": free_http_port,
                "proxyTokenBlob": 1,
                "rootCertPem": ca.root_cert_pem,
                "intermediateCertPem": ca.intermediate_cert_pem,
                "intermediateKeyDerBlob": 2,
                "bindings": [{
                    "bindingId": "b-http-drain",
                    "envKey": "API_KEY",
                    "binding": http_binding,
                    "realSecretBlob": 3,
                    "standin": "lpm_proxy_drain_test_standin_001"
                }]
            }
        });
        let frame = encode_test_lpmf(
            &header,
            &[
                proxy_token.as_bytes(),
                ca.intermediate_key_der.as_slice(),
                b"real-drain-secret",
            ],
        );
        let grant_res = unsafe {
            lpm_relay_apply_grant(
                relay,
                frame.as_ptr(),
                frame.len(),
                passed_fds.as_ptr(),
                passed_fds.len(),
            )
        };
        assert_eq!(grant_res.status, STATUS_OK);
        unsafe { lpm_relay_release(grant_res) };
        #[cfg(unix)]
        drop(http_probe);

        let sid = SessionId::new("s_drain_race_0001").unwrap();
        let shared = Arc::clone(unsafe { &(&*relay).shared });
        let detached = detach_session(&shared, &sid, true).expect("detach active session");

        let check_drained = || -> RelayLeaseResponse {
            let lease_json = serde_json::to_vec(&RelayLeaseRequest {
                lease_id: "lease-mid-teardown".to_owned(),
            })
            .unwrap();
            let lease_res =
                unsafe { lpm_relay_check_drained(relay, lease_json.as_ptr(), lease_json.len()) };
            assert_eq!(lease_res.status, STATUS_OK);
            let lease: RelayLeaseResponse = serde_json::from_slice(unsafe {
                slice::from_raw_parts(lease_res.data, lease_res.data_len)
            })
            .unwrap();
            unsafe { lpm_relay_release(lease_res) };
            lease
        };

        // While the detached session is still mid-teardown, `sessions` is empty
        // yet `check_drained` MUST report `drained == false`.
        let mid = check_drained();
        assert_eq!(mid.active_sessions, 0);
        assert!(
            !mid.drained,
            "lpm_relay_check_drained must not report drained while a detached session teardown is still in flight"
        );

        // Once teardown finishes and drops the guard, `check_drained` reports `drained == true`.
        if let Some(srv) = detached.http_server.as_ref() {
            unsafe { (&*relay).runtime.block_on(srv.shutdown()) };
        }
        drop(detached);
        let after = check_drained();
        assert_eq!(after.active_sessions, 0);
        assert!(after.drained);

        unsafe { lpm_relay_destroy(relay) };
    }
}
