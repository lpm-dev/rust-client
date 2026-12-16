//! Pure-Rust static C ABI for LPM Vault Agent (`LPMAgentCore`).
//!
//! Uses the system allocator + `Zeroizing` + explicit volatile wiping in
//! [`lpm_agent_release`]. Contains zero C dependencies so `LPMAgentCore` stays
//! byte-for-byte reproducible across machines and never collides with `LPMEnv`
//! or `LPMRelayCore`.

mod frame;

use std::collections::BTreeMap;
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::Mutex;

use lpm_broker_core::BrokerCore;
use lpm_broker_core::locked_cache::{CacheApprovalMode, LockedCacheKey};
use lpm_broker_core::sessions::{ResolvedHttpBinding, ResolvedPgBinding, SessionOpenMetadata};
use lpm_broker_core::windows::WindowKey;
use lpm_broker_protocol::{
    AccountScopeContext, BrokerError, CloseSessionRequest, EnvironmentClass, KeychainBatchRequest,
    ManageRequest, OpenSessionRequest, OperationId, RelayChainedProxy, RelayEvent,
    RelayGrantRequest, RenewSessionRequest, SessionId, SessionLogQuery, SessionLogResponse,
    SessionStatusRequest, SystemLifecycleEvent, TypedKeychainResult, validate_batch_request,
};
use lpm_env_companion::brokered::{HttpBinding, PgConnectionMode, PostgresqlBinding};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::frame::{OutputFrame, decode_frame, get_blob};

pub const ABI_VERSION: u32 = 1;
const MAX_JSON_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_FRAME_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_BLOBS: usize = 256;

const STATUS_OK: u32 = 0;
const STATUS_INTERNAL: u32 = 1;
const STATUS_INVALID_INPUT: u32 = 2;
const STATUS_SERIALIZATION: u32 = 3;
const STATUS_REFUSED: u32 = 5;

/// Opaque thread-safe handle to the Agent policy/session state machine.
pub struct LPMAgentHandle {
    core: Mutex<BrokerCore>,
}

/// C ABI return envelope. Caller MUST pass every returned value to
/// [`lpm_agent_release`] to wipe and free its buffers.
#[repr(C)]
pub struct LPMAgentResult {
    pub status: u32,
    pub data: *mut u8,
    pub data_len: usize,
    pub error_code: *mut c_char,
}

fn make_result(status: u32, payload: Vec<u8>, error_code: Option<&str>) -> LPMAgentResult {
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
    LPMAgentResult {
        status,
        data,
        data_len,
        error_code,
    }
}

fn ok_json(value: &impl Serialize) -> LPMAgentResult {
    match serde_json::to_vec(value) {
        Ok(bytes) => make_result(STATUS_OK, bytes, None),
        Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
    }
}

fn refused_json(err: &BrokerError) -> LPMAgentResult {
    match serde_json::to_vec(err) {
        Ok(bytes) => make_result(STATUS_REFUSED, bytes, None),
        Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
    }
}

fn failure(status: u32, code: &str) -> LPMAgentResult {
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
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes for the duration of the FFI call.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

fn with_handle<F>(handle: *mut LPMAgentHandle, f: F) -> LPMAgentResult
where
    F: FnOnce(&mut BrokerCore) -> LPMAgentResult,
{
    if handle.is_null() {
        return failure(STATUS_INVALID_INPUT, "null_handle");
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Non-null handle created by `lpm_agent_create` and not yet destroyed.
        let h = unsafe { &*handle };
        let Ok(mut guard) = h.core.lock() else {
            return failure(STATUS_INTERNAL, "state_poisoned");
        };
        f(&mut guard)
    }))
    .unwrap_or_else(|_| failure(STATUS_INTERNAL, "panic"))
}

#[unsafe(no_mangle)]
pub extern "C" fn lpm_agent_abi_version() -> u32 {
    ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn lpm_agent_create() -> *mut LPMAgentHandle {
    let boxed = Box::new(LPMAgentHandle {
        core: Mutex::new(BrokerCore::new()),
    });
    Box::into_raw(boxed)
}

/// # Safety
/// `handle` must be either null or a pointer returned by [`lpm_agent_create`]
/// that has not already been destroyed, with no concurrent calls in flight.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_destroy(handle: *mut LPMAgentHandle) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Ownership transfers back to Rust for drop.
            let _ = unsafe { Box::from_raw(handle) };
        }));
    }
}

/// # Safety
/// `result` must be an envelope previously returned by an `lpm_agent_*` call
/// and not yet released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_release(result: LPMAgentResult) {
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TickResponse {
    abi_version: u32,
    relay_revokes: Vec<lpm_broker_protocol::RelayRevokeRequest>,
}

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_agent_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_tick(
    handle: *mut LPMAgentHandle,
    now_ms: u64,
) -> LPMAgentResult {
    with_handle(handle, |core| {
        let relay_revokes = core.tick(now_ms);
        ok_json(&TickResponse {
            abi_version: ABI_VERSION,
            relay_revokes,
        })
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_agent_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_state_snapshot(
    handle: *mut LPMAgentHandle,
    now_ms: u64,
) -> LPMAgentResult {
    with_handle(handle, |core| ok_json(&core.state_snapshot(now_ms)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ManageEffectsJson {
    abi_version: u32,
    response: Option<lpm_broker_protocol::ManageResponse>,
    relay_revokes: Vec<lpm_broker_protocol::RelayRevokeRequest>,
    dismissed_prompt_ids: Vec<String>,
    woke_waiter_ids: Vec<String>,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_handle_manage(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(req) = serde_json::from_slice::<ManageRequest>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let eff = core.handle_manage(req, now_ms);
        ok_json(&ManageEffectsJson {
            abi_version: ABI_VERSION,
            response: eff.response,
            relay_revokes: eff.relay_revokes,
            dismissed_prompt_ids: eff.dismissed_prompt_ids,
            woke_waiter_ids: eff.woke_waiter_ids,
        })
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SystemEventInput {
    event: SystemLifecycleEvent,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_handle_system_event(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<SystemEventInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let eff = core.handle_system_event(input.event, now_ms);
        ok_json(&ManageEffectsJson {
            abi_version: ABI_VERSION,
            response: None,
            relay_revokes: eff.relay_revokes,
            dismissed_prompt_ids: eff.dismissed_prompt_ids,
            woke_waiter_ids: eff.woke_waiter_ids,
        })
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestWindowInput {
    key: WindowKey,
    waiter_id: String,
    current_generation: u64,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_request_window(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<RequestWindowInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        if input.key.home.validate().is_err() || input.waiter_id.is_empty() {
            return failure(STATUS_INVALID_INPUT, "invalid_window_key");
        }
        let decision = core.windows.request_access(
            input.key,
            input.waiter_id,
            input.current_generation,
            now_ms,
        );
        ok_json(&decision)
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResolvePromptInput {
    prompt_id: String,
    approved: bool,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_resolve_prompt(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<ResolvePromptInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let resolved = if input.approved {
            core.windows
                .resolve_prompt_approved(&input.prompt_id, now_ms)
        } else {
            core.windows
                .resolve_prompt_declined(&input.prompt_id, now_ms)
        };
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "resolved": resolved,
        }))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CancelWaiterInput {
    waiter_id: String,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_cancel_waiter(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<CancelWaiterInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let dismissed = core.windows.cancel_waiter(&input.waiter_id);
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "dismissedPromptId": dismissed,
        }))
    })
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_renew_session(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(req) = serde_json::from_slice::<RenewSessionRequest>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        ok_json(&core.sessions.renew_session(&req.session_id, now_ms))
    })
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_close_session(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(req) = serde_json::from_slice::<CloseSessionRequest>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let (response, relay_revoke) = core.sessions.close_session(&req.session_id, true, now_ms);
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "response": response,
            "relayRevoke": relay_revoke,
        }))
    })
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_session_status(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(req) = serde_json::from_slice::<SessionStatusRequest>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        ok_json(&core.sessions.session_status(&req.session_id, now_ms))
    })
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_query_session_log(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(query) = serde_json::from_slice::<SessionLogQuery>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let entries = core.sessions.query_logs(&query);
        ok_json(&SessionLogResponse {
            ok: true,
            entries,
            error: None,
        })
    })
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_record_relay_event(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(event) = serde_json::from_slice::<RelayEvent>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let accepted = core.sessions.record_relay_event(event, now_ms);
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "accepted": accepted,
        }))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AbortSessionInput {
    session_id: SessionId,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_abort_failed_open(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<AbortSessionInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let existed = core.sessions.abort_failed_open(&input.session_id);
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "existed": existed,
        }))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ValidateBatchInput {
    request: KeychainBatchRequest,
    scope: AccountScopeContext,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_validate_batch(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<ValidateBatchInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        if let Err(violation) = validate_batch_request(&input.request, &input.scope) {
            return ok_json(&serde_json::json!({
                "abiVersion": ABI_VERSION,
                "valid": false,
                "violation": violation.to_string(),
            }));
        }
        let mut cached_replays = BTreeMap::new();
        for (idx, op) in input.request.operations.iter().enumerate() {
            if let Some(op_id) = op.operation_id()
                && let Some(prev) = core.replay_cache.lookup(
                    &input.request.home.home_digest,
                    &input.request.vault_id,
                    op_id,
                    now_ms,
                )
            {
                cached_replays.insert(idx, prev);
            }
        }
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "valid": true,
            "cachedReplays": cached_replays,
        }))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordReplayInput {
    home_digest: String,
    vault_id: String,
    operation_id: OperationId,
    result: TypedKeychainResult,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_record_replay(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<RecordReplayInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        core.replay_cache.record(
            &input.home_digest,
            &input.vault_id,
            input.operation_id,
            input.result,
            now_ms,
        );
        ok_json(&serde_json::json!({ "abiVersion": ABI_VERSION, "ok": true }))
    })
}

// ---------------------------------------------------------------------------
// Secret-bearing "LPMF" v1 framed endpoints
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedPgBindingInput {
    binding_id: String,
    env_key: String,
    binding: PostgresqlBinding,
    password_blob: usize,
    #[serde(default)]
    max_connections: Option<u32>,
    #[serde(default)]
    lifetime_secs: Option<u64>,
    #[serde(default)]
    initial_scram_plus_pin: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedHttpBindingInput {
    binding_id: String,
    env_key: String,
    binding: HttpBinding,
    secret_blob: usize,
    #[serde(default)]
    lifetime_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FramedChainedProxyInput {
    host: String,
    port: u16,
    #[serde(default)]
    proxy_authorization_blob: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OpenSessionFrameInput {
    request: OpenSessionRequest,
    metadata: SessionOpenMetadata,
    #[serde(default)]
    pg_bindings: Vec<FramedPgBindingInput>,
    #[serde(default)]
    http_bindings: Vec<FramedHttpBindingInput>,
    #[serde(default)]
    chained_proxy: Option<FramedChainedProxyInput>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedPgStandinOutput {
    binding_id: String,
    env_key: String,
    local_port: u16,
    session_token_blob: usize,
    standin_env_blobs: BTreeMap<String, usize>,
    connection_mode: PgConnectionMode,
    target_label: String,
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedHttpProxyOutput {
    local_port: u16,
    proxy_url_blob: usize,
    proxy_token_blob: usize,
    root_cert_pem: String,
    bound_hosts: Vec<String>,
    standins: BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedOpenedSessionOutput {
    session_id: SessionId,
    vault_id: String,
    environment: String,
    environment_class: EnvironmentClass,
    bindings_generation: u64,
    expires_at_ms: u64,
    pg_grants: Vec<FramedPgStandinOutput>,
    http_proxy: Option<FramedHttpProxyOutput>,
    preload_enabled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedRelayPgGrantOutput {
    binding_id: String,
    env_key: String,
    binding: PostgresqlBinding,
    upstream_password_blob: usize,
    local_port: u16,
    session_token_blob: usize,
    max_connections: u32,
    initial_scram_plus_pin: bool,
    credential_group_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedRelayHttpBindingOutput {
    binding_id: String,
    env_key: String,
    binding: HttpBinding,
    real_secret_blob: usize,
    standin: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedRelayChainedProxyOutput {
    host: String,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy_authorization_blob: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedRelayHttpSessionOutput {
    local_port: u16,
    proxy_token_blob: usize,
    root_cert_pem: String,
    intermediate_cert_pem: String,
    intermediate_key_der_blob: usize,
    bindings: Vec<FramedRelayHttpBindingOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chained_proxy: Option<FramedRelayChainedProxyOutput>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FramedRelayGrantOutput {
    session_id: SessionId,
    vault_id: String,
    environment: String,
    lifetime_secs: u64,
    pg_bindings: Vec<FramedRelayPgGrantOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_session: Option<FramedRelayHttpSessionOutput>,
}

fn pack_relay_grant(grant: RelayGrantRequest, out: &mut OutputFrame) -> FramedRelayGrantOutput {
    let mut pg_bindings = Vec::with_capacity(grant.pg_bindings.len());
    for pg in grant.pg_bindings {
        let upstream_password_blob = out.push_zeroizing_bytes(pg.upstream_password);
        let session_token_blob = out.push_zeroizing_str(pg.session_token);
        pg_bindings.push(FramedRelayPgGrantOutput {
            binding_id: pg.binding_id,
            env_key: pg.env_key,
            binding: pg.binding,
            upstream_password_blob,
            local_port: pg.local_port,
            session_token_blob,
            max_connections: pg.max_connections,
            initial_scram_plus_pin: pg.initial_scram_plus_pin,
            credential_group_key: pg.credential_group_key,
        });
    }
    let http_session = grant.http_session.map(|http| {
        let proxy_token_blob = out.push_zeroizing_str(http.proxy_token);
        let intermediate_key_der_blob =
            out.push_zeroizing_bytes(http.ca_material.intermediate_key_der);
        let mut bindings = Vec::with_capacity(http.bindings.len());
        for b in http.bindings {
            let real_secret_blob = out.push_zeroizing_bytes(b.real_secret);
            bindings.push(FramedRelayHttpBindingOutput {
                binding_id: b.binding_id,
                env_key: b.env_key,
                binding: b.binding,
                real_secret_blob,
                standin: b.standin,
            });
        }
        let chained_proxy = http.chained_proxy.map(|cp| FramedRelayChainedProxyOutput {
            host: cp.host,
            port: cp.port,
            proxy_authorization_blob: cp
                .proxy_authorization
                .map(|auth| out.push_zeroizing_str(auth)),
        });
        FramedRelayHttpSessionOutput {
            local_port: http.local_port,
            proxy_token_blob,
            root_cert_pem: http.ca_material.root_cert_pem,
            intermediate_cert_pem: http.ca_material.intermediate_cert_pem,
            intermediate_key_der_blob,
            bindings,
            chained_proxy,
        }
    });
    FramedRelayGrantOutput {
        session_id: grant.session_id,
        vault_id: grant.vault_id,
        environment: grant.environment,
        lifetime_secs: grant.lifetime_secs,
        pg_bindings,
        http_session,
    }
}

/// # Safety
/// `handle` must be valid and `frame` must point to `frame_len` readable bytes
/// formatted as an `"LPMF"` v1 frame.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_open_session(
    handle: *mut LPMAgentHandle,
    frame: *const u8,
    frame_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(frame, frame_len, MAX_FRAME_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Some(decoded) = decode_frame(raw, MAX_FRAME_BLOBS) else {
            return failure(STATUS_INVALID_INPUT, "invalid_frame");
        };
        let Ok(input) = serde_json::from_slice::<OpenSessionFrameInput>(decoded.json) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };

        let mut pg_bindings = Vec::with_capacity(input.pg_bindings.len());
        for pg in input.pg_bindings {
            let Some(pw) = get_blob(&decoded.blobs, pg.password_blob) else {
                return failure(STATUS_INVALID_INPUT, "missing_blob");
            };
            pg_bindings.push(ResolvedPgBinding {
                binding_id: pg.binding_id,
                env_key: pg.env_key,
                binding: pg.binding,
                upstream_password: Zeroizing::new(pw.to_vec()),
                max_connections: pg.max_connections,
                lifetime_secs: pg.lifetime_secs,
                initial_scram_plus_pin: pg.initial_scram_plus_pin,
            });
        }

        let mut http_bindings = Vec::with_capacity(input.http_bindings.len());
        for http in input.http_bindings {
            let Some(sec) = get_blob(&decoded.blobs, http.secret_blob) else {
                return failure(STATUS_INVALID_INPUT, "missing_blob");
            };
            http_bindings.push(ResolvedHttpBinding {
                binding_id: http.binding_id,
                env_key: http.env_key,
                binding: http.binding,
                real_secret: Zeroizing::new(sec.to_vec()),
                lifetime_secs: http.lifetime_secs,
            });
        }

        let chained_proxy = match input.chained_proxy {
            None => None,
            Some(cp) => {
                let auth = match cp.proxy_authorization_blob {
                    None => None,
                    Some(idx) => {
                        let Some(bytes) = get_blob(&decoded.blobs, idx) else {
                            return failure(STATUS_INVALID_INPUT, "missing_blob");
                        };
                        let Ok(s) = std::str::from_utf8(bytes) else {
                            return failure(STATUS_INVALID_INPUT, "invalid_utf8_blob");
                        };
                        Some(Zeroizing::new(s.to_owned()))
                    }
                };
                Some(RelayChainedProxy {
                    host: cp.host,
                    port: cp.port,
                    proxy_authorization: auth,
                })
            }
        };

        let prepared = match core.sessions.open_session(
            &input.request,
            &input.metadata,
            &pg_bindings,
            &http_bindings,
            chained_proxy,
            now_ms,
        ) {
            Ok(p) => p,
            Err(err) => return refused_json(&err),
        };

        let mut out = OutputFrame::new();
        let mut pg_grants = Vec::with_capacity(prepared.opened.pg_grants.len());
        for pg in prepared.opened.pg_grants {
            let session_token_blob = out.push_zeroizing_str(pg.session_token);
            let mut standin_env_blobs = BTreeMap::new();
            for (k, v) in pg.standin_env {
                let idx = out.push_zeroizing_str(v);
                standin_env_blobs.insert(k, idx);
            }
            pg_grants.push(FramedPgStandinOutput {
                binding_id: pg.binding_id,
                env_key: pg.env_key,
                local_port: pg.local_port,
                session_token_blob,
                standin_env_blobs,
                connection_mode: pg.connection_mode,
                target_label: pg.target_label,
                warnings: pg.warnings,
            });
        }
        let http_proxy = prepared.opened.http_proxy.map(|hp| FramedHttpProxyOutput {
            local_port: hp.local_port,
            proxy_url_blob: out.push_zeroizing_str(hp.proxy_url),
            proxy_token_blob: out.push_zeroizing_str(hp.proxy_token),
            root_cert_pem: hp.root_cert_pem,
            bound_hosts: hp.bound_hosts,
            standins: hp.standins,
        });
        let opened = FramedOpenedSessionOutput {
            session_id: prepared.opened.session_id,
            vault_id: prepared.opened.vault_id,
            environment: prepared.opened.environment,
            environment_class: prepared.opened.environment_class,
            bindings_generation: prepared.opened.bindings_generation,
            expires_at_ms: prepared.opened.expires_at_ms,
            pg_grants,
            http_proxy,
            preload_enabled: prepared.opened.preload_enabled,
        };
        let relay_grant = pack_relay_grant(prepared.relay_grant, &mut out);

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct OpenSessionFrameOutput {
            abi_version: u32,
            opened: FramedOpenedSessionOutput,
            relay_grant: FramedRelayGrantOutput,
        }

        match out.encode(&OpenSessionFrameOutput {
            abi_version: ABI_VERSION,
            opened,
            relay_grant,
        }) {
            Ok(bytes) => make_result(STATUS_OK, bytes, None),
            Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
        }
    })
}

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_agent_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_synthesize_relay_regrants(
    handle: *mut LPMAgentHandle,
    now_ms: u64,
) -> LPMAgentResult {
    with_handle(handle, |core| {
        let grants = core.handle_relay_restarted(now_ms);
        let mut out = OutputFrame::new();
        let framed_grants: Vec<FramedRelayGrantOutput> = grants
            .into_iter()
            .map(|g| pack_relay_grant(g, &mut out))
            .collect();

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RegrantsOutput {
            abi_version: u32,
            grants: Vec<FramedRelayGrantOutput>,
        }

        match out.encode(&RegrantsOutput {
            abi_version: ABI_VERSION,
            grants: framed_grants,
        }) {
            Ok(bytes) => make_result(STATUS_OK, bytes, None),
            Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
        }
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LockedCachePutInput {
    home_digest: String,
    vault_id: String,
    environment_class: EnvironmentClass,
    account: String,
    #[serde(default)]
    window_id: Option<String>,
    #[serde(default)]
    window_expires_at_ms: Option<u64>,
    payload_blob: usize,
}

/// # Safety
/// `handle` must be valid and `frame` must point to `frame_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_locked_cache_put(
    handle: *mut LPMAgentHandle,
    frame: *const u8,
    frame_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(frame, frame_len, MAX_FRAME_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Some(decoded) = decode_frame(raw, 4) else {
            return failure(STATUS_INVALID_INPUT, "invalid_frame");
        };
        let Ok(input) = serde_json::from_slice::<LockedCachePutInput>(decoded.json) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let Some(payload) = get_blob(&decoded.blobs, input.payload_blob) else {
            return failure(STATUS_INVALID_INPUT, "missing_blob");
        };
        let mode = match (input.window_id, input.window_expires_at_ms) {
            (Some(window_id), Some(expires_at_ms)) => CacheApprovalMode::WindowBound {
                window_id,
                expires_at_ms,
            },
            (None, None) => CacheApprovalMode::ApprovalOff,
            _ => return failure(STATUS_INVALID_INPUT, "invalid_cache_mode"),
        };
        let stored = core.locked_cache.put(
            LockedCacheKey {
                home_digest: input.home_digest,
                vault_id: input.vault_id,
                environment_class: input.environment_class,
                account: input.account,
            },
            Zeroizing::new(payload.to_vec()),
            mode,
            now_ms,
        );
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "stored": stored,
        }))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LockedCacheGetInput {
    home_digest: String,
    vault_id: String,
    environment_class: EnvironmentClass,
    account: String,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_locked_cache_get(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<LockedCacheGetInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let key = LockedCacheKey {
            home_digest: input.home_digest,
            vault_id: input.vault_id,
            environment_class: input.environment_class,
            account: input.account,
        };
        let mut out = OutputFrame::new();
        let payload_blob = core
            .locked_cache
            .get(&key, now_ms)
            .map(|bytes| out.push_zeroizing_bytes(bytes));
        match out.encode(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "hit": payload_blob.is_some(),
            "payloadBlob": payload_blob,
        })) {
            Ok(bytes) => make_result(STATUS_OK, bytes, None),
            Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
        }
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WindowCopyPutInput {
    window_id: String,
    account: String,
    mdat_fingerprint: String,
    payload_blob: usize,
}

/// # Safety
/// `handle` must be valid and `frame` must point to `frame_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_window_copy_put(
    handle: *mut LPMAgentHandle,
    frame: *const u8,
    frame_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(frame, frame_len, MAX_FRAME_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Some(decoded) = decode_frame(raw, 4) else {
            return failure(STATUS_INVALID_INPUT, "invalid_frame");
        };
        let Ok(input) = serde_json::from_slice::<WindowCopyPutInput>(decoded.json) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let Some(payload) = get_blob(&decoded.blobs, input.payload_blob) else {
            return failure(STATUS_INVALID_INPUT, "missing_blob");
        };
        let stored = core.windows.put_window_copy(
            &input.window_id,
            &input.account,
            input.mdat_fingerprint,
            Zeroizing::new(payload.to_vec()),
            now_ms,
        );
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "stored": stored,
        }))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WindowCopyGetInput {
    window_id: String,
    account: String,
    mdat_fingerprint: String,
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_window_copy_get(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
    now_ms: u64,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(input) = serde_json::from_slice::<WindowCopyGetInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let mut out = OutputFrame::new();
        let payload_blob = core
            .windows
            .get_window_copy(
                &input.window_id,
                &input.account,
                &input.mdat_fingerprint,
                now_ms,
            )
            .map(|bytes| out.push_zeroizing_bytes(bytes));
        match out.encode(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "hit": payload_blob.is_some(),
            "payloadBlob": payload_blob,
        })) {
            Ok(bytes) => make_result(STATUS_OK, bytes, None),
            Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_broker_protocol::{HomeScope, RequestMode};
    use lpm_env_companion::brokered::{
        HttpPathPolicy, HttpPlaceholderKind, HttpPlacement, HttpUpstreamTrust, PlaceholderCharset,
    };

    #[test]
    fn c_abi_framed_session_open_keeps_secrets_strictly_out_of_json_and_synthesizes_regrants() {
        assert_eq!(lpm_agent_abi_version(), ABI_VERSION);
        let handle = lpm_agent_create();
        assert!(!handle.is_null());

        let mut req_frame = OutputFrame::new();
        let secret_blob = req_frame.push_blob(b"real-upstream-secret-value-9876543210".to_vec());
        let binding = HttpBinding {
            hosts: vec!["api.stripe.com".to_owned()],
            placements: vec![HttpPlacement::AuthorizationBearer {}],
            path_policy: HttpPathPolicy::DenyList { denied: vec![] },
            preset_id: Some("stripe".to_owned()),
            placeholder: HttpPlaceholderKind::Prefixed {
                prefix: "tok_".to_owned(),
                charset: PlaceholderCharset::Alphanumeric,
                length: 32,
            },
            upstream_trust: HttpUpstreamTrust::BundledRoots {},
            redact_response_fields: vec![],
            is_admin_class: false,
        };
        let header = serde_json::json!({
            "request": {
                "home": { "homeDigest": "a".repeat(64) },
                "vaultId": "0123456789abcdef0123456789abcdef",
                "environment": "development",
                "requestedLifetimeSecs": 3600,
                "mode": "normal"
            },
            "metadata": {
                "appLabel": "Terminal",
                "bindingsGeneration": 1,
                "sensitiveEnvironments": [],
                "preloadEnabled": true
            },
            "pgBindings": [],
            "httpBindings": [{
                "bindingId": "stripe-1",
                "envKey": "STRIPE_SECRET_KEY",
                "binding": binding,
                "secretBlob": secret_blob
            }]
        });
        let encoded = req_frame.encode(&header).unwrap();

        let now_ms = 1_800_000_000_000u64;
        // SAFETY: `handle` and `encoded` are valid for the duration of the call.
        let res =
            unsafe { lpm_agent_open_session(handle, encoded.as_ptr(), encoded.len(), now_ms) };
        assert_eq!(res.status, STATUS_OK);
        assert!(!res.data.is_null());

        // SAFETY: `res.data` has exact length `res.data_len`.
        let out_slice = unsafe { slice::from_raw_parts(res.data, res.data_len) };
        let decoded = decode_frame(out_slice, MAX_FRAME_BLOBS).expect("valid LPMF output frame");
        let json_str = std::str::from_utf8(decoded.json).unwrap();
        assert!(!json_str.contains("real-upstream-secret-value-9876543210"));
        let json_val: serde_json::Value = serde_json::from_slice(decoded.json).unwrap();
        let key_blob_idx = json_val["relayGrant"]["httpSession"]["intermediateKeyDerBlob"]
            .as_u64()
            .unwrap() as usize;
        assert!(!get_blob(&decoded.blobs, key_blob_idx).unwrap().is_empty());

        // SAFETY: Release output buffer once.
        unsafe { lpm_agent_release(res) };

        // Re-grant synthesis after Relay restart must also emit a valid LPMF frame.
        let regrants = unsafe { lpm_agent_synthesize_relay_regrants(handle, now_ms + 5_000) };
        assert_eq!(regrants.status, STATUS_OK);
        let re_slice = unsafe { slice::from_raw_parts(regrants.data, regrants.data_len) };
        let re_dec = decode_frame(re_slice, MAX_FRAME_BLOBS).expect("valid LPMF regrant frame");
        let re_json: serde_json::Value = serde_json::from_slice(re_dec.json).unwrap();
        assert_eq!(re_json["grants"].as_array().unwrap().len(), 1);
        unsafe { lpm_agent_release(regrants) };

        // Null handle and malformed frame fail closed with STATUS_INVALID_INPUT.
        let bad_null = unsafe { lpm_agent_tick(ptr::null_mut(), now_ms) };
        assert_eq!(bad_null.status, STATUS_INVALID_INPUT);
        unsafe { lpm_agent_release(bad_null) };

        let bad_frame = unsafe { lpm_agent_open_session(handle, b"NOPE".as_ptr(), 4, now_ms) };
        assert_eq!(bad_frame.status, STATUS_INVALID_INPUT);
        unsafe { lpm_agent_release(bad_frame) };

        // Suppress unused-import warnings for test helper types.
        let _ = (
            HomeScope {
                home_digest: "a".repeat(64),
                credential_scope: None,
            },
            RequestMode::Normal,
            HttpPathPolicy::DenyList { denied: vec![] },
            HttpPlacement::AuthorizationBearer {},
            HttpPlaceholderKind::SameClassRandom {
                charset: PlaceholderCharset::HexLower,
                length: 32,
            },
            HttpUpstreamTrust::BundledRoots {},
        );

        unsafe { lpm_agent_destroy(handle) };
    }
}
