//! Static C ABI for LPM Vault Relay (`LPMRelayCore`).
//!
//! Owns the bounded Tokio runtime and live `lpm-pg-broker` / `lpm-http-broker`
//! session listeners. Contains zero Keychain access and zero `lpm-broker-core`
//! dependency. Uses the system allocator + `Zeroizing` + explicit volatile
//! wiping in [`lpm_relay_release`].

mod frame;

use std::collections::{BTreeMap, VecDeque};
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_broker_protocol::{
    BrokerError, BrokerErrorCode, MAX_BINDINGS_PER_SESSION, RelayEvent, RelayGrantResponse,
    RelayHealthResponse, RelayLeaseRequest, RelayLeaseResponse, RelayRevokeRequest,
    RelayRevokeResponse, SessionId, is_in_port_block,
};
use lpm_env_companion::brokered::{
    HttpBinding, MAX_BINDING_LIFETIME_SECS, MIN_BINDING_LIFETIME_SECS, PostgresqlBinding,
};
use lpm_http_broker::{
    ChainedUpstreamProxy, HttpBindingGrant, HttpBrokerConfig, HttpBrokerServer, HttpSessionSpec,
    SessionCaMaterial,
};
use lpm_pg_broker::{EndCheckCircuitBreaker, EndCheckOutcome, PgBrokerSession, PgSessionConfig};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use x509_parser::prelude::FromDer as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::frame::{decode_frame, get_blob};

pub const ABI_VERSION: u32 = 1;
const MAX_JSON_INPUT_BYTES: usize = 512 * 1024;
const MAX_FRAME_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_BLOBS: usize = 256;
const MAX_QUEUED_EVENTS: usize = 2_048;
/// macOS normal Mach/POSIX thread scheduling priority; values below 31 indicate
/// launchd / App Nap / QoS throttling (`relay_throttled = true`).
const MACOS_NORMAL_SCHEDULING_PRIORITY: i32 = 31;

const STATUS_OK: u32 = 0;
const STATUS_INTERNAL: u32 = 1;
const STATUS_INVALID_INPUT: u32 = 2;
const STATUS_SERIALIZATION: u32 = 3;
const STATUS_REFUSED: u32 = 5;

struct StartedRelaySession {
    active: ActiveRelaySession,
    pg_ports: BTreeMap<String, u16>,
    http_port: Option<u16>,
}

struct ActiveRelaySession {
    pg_sessions: Vec<(String, String, PgBrokerSession)>,
    http_server: Option<HttpBrokerServer>,
}

struct RelayState {
    sessions: BTreeMap<SessionId, ActiveRelaySession>,
    circuit_breakers: BTreeMap<String, Arc<Mutex<EndCheckCircuitBreaker>>>,
    events: Arc<Mutex<VecDeque<RelayEvent>>>,
}

impl RelayState {
    fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            circuit_breakers: BTreeMap::new(),
            events: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn circuit_breaker_for(&mut self, group_key: &str) -> Arc<Mutex<EndCheckCircuitBreaker>> {
        Arc::clone(
            self.circuit_breakers
                .entry(group_key.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(EndCheckCircuitBreaker::new()))),
        )
    }
}

/// Opaque handle owning the bounded Tokio runtime and live Relay listeners.
pub struct LPMRelayHandle {
    runtime: tokio::runtime::Runtime,
    state: Mutex<RelayState>,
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

fn push_event(queue: &Mutex<VecDeque<RelayEvent>>, event: RelayEvent) {
    let mut guard = queue.lock();
    if guard.len() >= MAX_QUEUED_EVENTS {
        guard.pop_front();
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
        // SAFETY: POSIX `getpriority` for the current process.
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let _ = MACOS_NORMAL_SCHEDULING_PRIORITY;
        (Some(nice), nice > 0)
    }
    #[cfg(not(unix))]
    {
        let _ = MACOS_NORMAL_SCHEDULING_PRIORITY;
        (None, false)
    }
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
            .thread_name("lpm-relay-worker")
            .enable_all()
            .build()
            .ok()?;
        Some(Box::into_raw(Box::new(LPMRelayHandle {
            runtime,
            state: Mutex::new(RelayState::new()),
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
        let drained = {
            let mut st = boxed.state.lock();
            std::mem::take(&mut st.sessions)
        };
        boxed.runtime.block_on(async move {
            for (_, mut sess) in drained {
                for (_, _, mut pg) in sess.pg_sessions {
                    let _ = pg.revoke().await;
                }
                if let Some(http) = sess.http_server.take() {
                    http.shutdown().await;
                }
            }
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

// ---------------------------------------------------------------------------
// Framed RelayGrant input matching `LPMAgentCore` output schema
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
    let (_, x509) = x509_parser::prelude::X509Certificate::from_der(&intermediate_cert_der)
        .map_err(|e| format!("invalid intermediate certificate DER: {e}"))?;
    let not_before_unix = x509.validity().not_before.timestamp();
    let not_after_unix = x509.validity().not_after.timestamp();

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

/// # Safety
/// `handle` must be valid and `frame` must point to `frame_len` readable bytes
/// formatted as an `"LPMF"` v1 frame carrying a framed Relay grant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_relay_apply_grant(
    handle: *mut LPMRelayHandle,
    frame: *const u8,
    frame_len: usize,
) -> LPMRelayResult {
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(frame, frame_len, MAX_FRAME_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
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
        if !(MIN_BINDING_LIFETIME_SECS..=MAX_BINDING_LIFETIME_SECS).contains(&input.lifetime_secs) {
            return failure(STATUS_INVALID_INPUT, "invalid_lifetime");
        }

        // Reject duplicate session IDs before binding any sockets.
        if h.state.lock().sessions.contains_key(&input.session_id) {
            return refused_json(&BrokerError::new(
                BrokerErrorCode::OperationForbidden,
                format!("session {} is already active in Relay", input.session_id),
            ));
        }

        // Resolve all secret blobs up front before starting any listeners.
        let mut pg_configs = Vec::with_capacity(input.pg_bindings.len());
        for pg in input.pg_bindings {
            if !is_in_port_block(pg.local_port) {
                return failure(STATUS_INVALID_INPUT, "port_out_of_block");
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
            let breaker = h.state.lock().circuit_breaker_for(&pg.credential_group_key);
            let mut cfg =
                PgSessionConfig::new(pg.env_key.clone(), pg.binding, Zeroizing::new(pw.to_vec()));
            cfg.listen_port = Some(pg.local_port);
            cfg.session_token = Some(Zeroizing::new(tok_str.to_owned()));
            cfg.max_connections = pg.max_connections.clamp(1, 256);
            cfg.initial_scram_plus_pin = pg.initial_scram_plus_pin;
            cfg.circuit_breaker = Some(breaker);
            pg_configs.push((pg.binding_id, pg.credential_group_key, cfg));
        }

        let http_plan = match input.http_session {
            None => None,
            Some(http) => {
                if !is_in_port_block(http.local_port)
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
                    if b.binding_id.is_empty() {
                        return failure(STATUS_INVALID_INPUT, "empty_binding_id");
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
                Some((
                    http.local_port,
                    chained_proxy,
                    HttpSessionSpec {
                        session_id: input.session_id.as_str().to_owned(),
                        bindings: grants,
                        lifetime: Duration::from_secs(input.lifetime_secs),
                        proxy_token: Some(Zeroizing::new(tok_str.to_owned())),
                        ca_material: Some(ca_material),
                    },
                ))
            }
        };

        // Start PG sessions and HTTP broker server inside the Relay Tokio runtime,
        // rolling back any already-bound listeners on error.
        let start_result: Result<StartedRelaySession, String> = h.runtime.block_on(async move {
            let mut pg_sessions: Vec<(String, String, PgBrokerSession)> = Vec::new();
            let mut pg_ports = BTreeMap::new();

            for (binding_id, group_key, cfg) in pg_configs {
                match PgBrokerSession::start(cfg).await {
                    Ok(sess) => {
                        pg_ports.insert(binding_id.clone(), sess.port());
                        pg_sessions.push((binding_id, group_key, sess));
                    }
                    Err(err) => {
                        for (_, _, mut started) in pg_sessions {
                            let _ = started.revoke().await;
                        }
                        return Err(format!(
                            "failed to start PG listener for {binding_id}: {err}"
                        ));
                    }
                }
            }

            let (http_server, http_port) = if let Some((port, chained_proxy, spec)) = http_plan {
                let cfg = HttpBrokerConfig {
                    bind_port: Some(port),
                    chained_proxy,
                    ..HttpBrokerConfig::default()
                };
                match HttpBrokerServer::start(cfg).await {
                    Ok(server) => match server.add_session_async(spec).await {
                        Ok(_info) => {
                            let bound = server.listen_addr().port();
                            (Some(server), Some(bound))
                        }
                        Err(err) => {
                            server.shutdown().await;
                            for (_, _, mut started) in pg_sessions {
                                let _ = started.revoke().await;
                            }
                            return Err(format!("failed to register HTTP session: {err}"));
                        }
                    },
                    Err(err) => {
                        for (_, _, mut started) in pg_sessions {
                            let _ = started.revoke().await;
                        }
                        return Err(format!("failed to start HTTP proxy listener: {err}"));
                    }
                }
            } else {
                (None, None)
            };

            Ok(StartedRelaySession {
                active: ActiveRelaySession {
                    pg_sessions,
                    http_server,
                },
                pg_ports,
                http_port,
            })
        });

        match start_result {
            Ok(started) => {
                h.state
                    .lock()
                    .sessions
                    .insert(input.session_id, started.active);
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
                refused_json(&BrokerError::new(BrokerErrorCode::RelayUnavailable, detail))
            }
        }
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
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
        let started = Instant::now();
        let (removed, events_queue) = {
            let mut st = h.state.lock();
            (st.sessions.remove(&req.session_id), Arc::clone(&st.events))
        };
        let Some(mut sess) = removed else {
            return ok_json(&RelayRevokeResponse {
                ok: true,
                existed: false,
                drain_ms: 0,
                error: None,
            });
        };

        let sid = req.session_id.clone();
        let run_end_checks = req.run_end_checks;
        let pg_sessions = std::mem::take(&mut sess.pg_sessions);
        let http_server = sess.http_server.take();

        let revoked_pgs = h.runtime.block_on(async move {
            if let Some(http) = http_server {
                let _ = http.revoke_session(sid.as_str()).await;
                http.shutdown().await;
            }
            let mut after = Vec::with_capacity(pg_sessions.len());
            for (bid, group, mut pg) in pg_sessions {
                let _ = pg.revoke().await;
                after.push((bid, group, pg));
            }
            after
        });
        let drain_ms = started.elapsed().as_millis() as u64;

        // Run PG end-checks asynchronously off the revoke/CLI exit path and
        // push any security alerts into the Relay event queue.
        if run_end_checks && !revoked_pgs.is_empty() {
            let sid_for_checks = req.session_id;
            h.runtime.spawn(async move {
                for (binding_id, _group, pg) in revoked_pgs {
                    let outcomes = pg.run_end_check().await;
                    for (db, outcome) in outcomes {
                        emit_end_check_events(
                            &events_queue,
                            &sid_for_checks,
                            &binding_id,
                            &db,
                            outcome,
                        );
                    }
                }
            });
        }

        ok_json(&RelayRevokeResponse {
            ok: true,
            existed: true,
            drain_ms,
            error: None,
        })
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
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
        let all = {
            let mut st = h.state.lock();
            std::mem::take(&mut st.sessions)
        };
        let revoked_count = all.len() as u32;
        h.runtime.block_on(async move {
            for (sid, mut sess) in all {
                if let Some(http) = sess.http_server.take() {
                    let _ = http.revoke_session(sid.as_str()).await;
                    http.shutdown().await;
                }
                for (_, _, mut pg) in sess.pg_sessions {
                    let _ = pg.revoke().await;
                }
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
        let cancelled: u32 = {
            let guard = h.state.lock();
            let Some(sess) = guard.sessions.get(&input.session_id) else {
                return ok_json(&serde_json::json!({
                    "abiVersion": ABI_VERSION,
                    "ok": true,
                    "cancelledConnections": 0,
                }));
            };
            h.runtime.block_on(async {
                let mut total = 0u32;
                for (_, _, pg) in &sess.pg_sessions {
                    total = total.saturating_add(pg.cancel_active_queries().await as u32);
                }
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
        let guard = h.state.lock();
        let active_sessions = guard.sessions.len() as u32;
        let pg_sessions = guard
            .sessions
            .values()
            .map(|s| s.pg_sessions.len() as u32)
            .sum();
        let http_sessions = guard
            .sessions
            .values()
            .filter(|s| s.http_server.is_some())
            .count() as u32;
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
        let cap = (max_events as usize).min(MAX_QUEUED_EVENTS);
        let events_arc = Arc::clone(&h.state.lock().events);
        let mut q = events_arc.lock();
        let count = cap.min(q.len());
        let events: Vec<RelayEvent> = q.drain(..count).collect();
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
        let active_sessions = h.state.lock().sessions.len() as u32;
        ok_json(&RelayLeaseResponse {
            lease_id: req.lease_id,
            drained: active_sessions == 0,
            active_sessions,
        })
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_broker_core::BrokerCore;
    use lpm_broker_core::sessions::{ResolvedHttpBinding, SessionOpenMetadata};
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

    #[test]
    fn pure_rust_agent_session_ca_material_activates_real_http_broker_in_relay_and_revokes_within_100ms()
     {
        assert_eq!(lpm_relay_abi_version(), ABI_VERSION);
        let now_ms = now_unix_ms();

        // 1. Generate a real session + two-level pure-Rust P-256 CA in lpm-broker-core.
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
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };
        let meta = SessionOpenMetadata {
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: None,
            bindings_generation: 1,
            sensitive_environments: Default::default(),
            preload_enabled: true,
        };
        let http_binding = ResolvedHttpBinding {
            binding_id: "openai-1".to_owned(),
            env_key: "OPENAI_API_KEY".to_owned(),
            binding: HttpBinding {
                hosts: vec!["api.openai.com".to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer {}],
                path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                preset_id: Some("openai".to_owned()),
                placeholder: HttpPlaceholderKind::Prefixed {
                    prefix: "tok_".to_owned(),
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: vec![],
                is_admin_class: false,
            },
            real_secret: Zeroizing::new(b"real-openai-test-secret-0123456789".to_vec()),
            lifetime_secs: None,
        };
        let prepared = core
            .sessions
            .open_session(&req, &meta, &[], &[http_binding], None, now_ms)
            .expect("Agent core open_session");
        let grant = prepared.relay_grant;
        let http = grant.http_session.as_ref().unwrap();

        // Pick a free port inside the frozen block from the top down so earlier
        // test suites in the same workspace run cannot leave port 23552 in TIME_WAIT.
        let free_http_port = (lpm_broker_protocol::PORT_BLOCK_START
            ..=lpm_broker_protocol::PORT_BLOCK_END)
            .rev()
            .find(|&p| std::net::TcpListener::bind(("127.0.0.1", p)).is_ok())
            .expect("at least one free port in 23552..=23615");

        // 2. Pack into LPMF v1 frame and hand across the C ABI into LPMRelayCore.
        let frame_header = serde_json::json!({
            "sessionId": grant.session_id,
            "vaultId": grant.vault_id,
            "environment": grant.environment,
            "lifetimeSecs": grant.lifetime_secs,
            "pgBindings": [],
            "httpSession": {
                "localPort": free_http_port,
                "proxyTokenBlob": 1,
                "rootCertPem": http.ca_material.root_cert_pem,
                "intermediateCertPem": http.ca_material.intermediate_cert_pem,
                "intermediateKeyDerBlob": 2,
                "bindings": [{
                    "bindingId": http.bindings[0].binding_id,
                    "envKey": http.bindings[0].env_key,
                    "binding": http.bindings[0].binding,
                    "realSecretBlob": 3,
                    "standin": http.bindings[0].standin
                }]
            }
        });
        let frame_bytes = encode_test_lpmf(
            &frame_header,
            &[
                http.proxy_token.as_bytes(),
                http.ca_material.intermediate_key_der.as_slice(),
                http.bindings[0].real_secret.as_slice(),
            ],
        );

        let relay = lpm_relay_create();
        assert!(!relay.is_null());

        // SAFETY: `relay` and `frame_bytes` are valid.
        let grant_res =
            unsafe { lpm_relay_apply_grant(relay, frame_bytes.as_ptr(), frame_bytes.len()) };
        let grant_slice = unsafe { slice::from_raw_parts(grant_res.data, grant_res.data_len) };
        let grant_body = String::from_utf8_lossy(grant_slice).into_owned();
        assert_eq!(
            grant_res.status, STATUS_OK,
            "Relay must accept pure-Rust Agent CA material and bind HTTP listener: {grant_body}"
        );
        let grant_reply: RelayGrantResponse = serde_json::from_slice(grant_slice).unwrap();
        assert!(grant_reply.ok);
        assert_eq!(grant_reply.http_port, Some(free_http_port));
        unsafe { lpm_relay_release(grant_res) };

        // 3. Check health reports 1 active HTTP session and non-null scheduling priority on Unix.
        let health_res = unsafe { lpm_relay_health(relay) };
        assert_eq!(health_res.status, STATUS_OK);
        let health_slice = unsafe { slice::from_raw_parts(health_res.data, health_res.data_len) };
        let health: RelayHealthResponse = serde_json::from_slice(health_slice).unwrap();
        assert_eq!(health.active_sessions, 1);
        assert_eq!(health.http_sessions, 1);
        #[cfg(unix)]
        assert!(health.scheduling_priority.is_some());
        unsafe { lpm_relay_release(health_res) };

        // 4. Revoke session within the <= 100 ms budget and verify drained lease.
        let revoke_json = serde_json::to_vec(&RelayRevokeRequest {
            session_id: grant.session_id.clone(),
            run_end_checks: false,
        })
        .unwrap();
        let rev_res =
            unsafe { lpm_relay_revoke_session(relay, revoke_json.as_ptr(), revoke_json.len()) };
        assert_eq!(rev_res.status, STATUS_OK);
        let rev_slice = unsafe { slice::from_raw_parts(rev_res.data, rev_res.data_len) };
        let rev_reply: RelayRevokeResponse = serde_json::from_slice(rev_slice).unwrap();
        assert!(rev_reply.ok);
        assert!(rev_reply.existed);
        assert!(
            rev_reply.drain_ms <= 100,
            "revoke drain took {} ms (budget 100 ms)",
            rev_reply.drain_ms
        );
        unsafe { lpm_relay_release(rev_res) };

        let lease_json = serde_json::to_vec(&RelayLeaseRequest {
            lease_id: "lease-1".to_owned(),
        })
        .unwrap();
        let lease_res =
            unsafe { lpm_relay_check_drained(relay, lease_json.as_ptr(), lease_json.len()) };
        assert_eq!(lease_res.status, STATUS_OK);
        let lease_slice = unsafe { slice::from_raw_parts(lease_res.data, lease_res.data_len) };
        let lease: RelayLeaseResponse = serde_json::from_slice(lease_slice).unwrap();
        assert!(lease.drained);
        assert_eq!(lease.active_sessions, 0);
        unsafe { lpm_relay_release(lease_res) };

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
}
