//! Pure-Rust static C ABI for LPM Vault Agent (`LPMAgentCore`).
//!
//! Uses the system allocator + `Zeroizing` + `mlock` + explicit volatile wiping
//! in [`lpm_agent_release`]. Contains zero C dependencies so `LPMAgentCore`
//! stays byte-for-byte reproducible across machines and never collides with
//! `LPMEnv` or `LPMRelayCore`.

mod frame;

use std::collections::BTreeMap;
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::Mutex;

use lpm_broker_core::sessions::{
    PersistentBrokerState, ResolvedHttpBinding, ResolvedPgBinding, SessionApprovalMode,
    SessionOpenMetadata,
};
use lpm_broker_core::windows::WindowKey;
use lpm_broker_core::{BrokerCore, LockedCacheCallerScope};
use lpm_broker_protocol::{
    AccountScopeContext, BrokerError, CloseSessionRequest, EnvironmentClass, HomeScope,
    KeychainBatchRequest, ManageRequest, OpenSessionRequest, OperationId, RelayChainedProxy,
    RelayEvent, RelayGrantRequest, RenewSessionRequest, SessionEndReason, SessionId,
    SessionLogQuery, SessionLogResponse, SessionStatusRequest, SystemLifecycleEvent,
    TypedKeychainResult, validate_batch_request,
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
        // Recover from poison by revoking/tombstoning live sessions for the
        // next tick, clearing windows/locked cache, preserving update_draining
        // & pending revokes/dismissals, and clearing the mutex poison flag so
        // subsequent calls operate normally.
        let mut guard = match h.core.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let mut g = poisoned.into_inner();
                g.reset_volatile_state_after_panic();
                h.core.clear_poison();
                g
            }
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
    dismissed_prompt_ids: Vec<String>,
}

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_agent_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_tick(
    handle: *mut LPMAgentHandle,
    now_ms: u64,
) -> LPMAgentResult {
    with_handle(handle, |core| {
        let ticked = core.tick(now_ms);
        ok_json(&TickResponse {
            abi_version: ABI_VERSION,
            relay_revokes: ticked.relay_revokes,
            dismissed_prompt_ids: ticked.dismissed_prompt_ids,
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

/// # Safety
/// `handle` must be a valid pointer returned by [`lpm_agent_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_export_persistent_state(
    handle: *mut LPMAgentHandle,
) -> LPMAgentResult {
    with_handle(handle, |core| {
        ok_json(&core.sessions.export_persistent_state())
    })
}

/// # Safety
/// `handle` must be valid and `json` must point to `json_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_agent_import_persistent_state(
    handle: *mut LPMAgentHandle,
    json: *const u8,
    json_len: usize,
) -> LPMAgentResult {
    // SAFETY: Caller contract guarantees readable input slice.
    let Some(raw) = (unsafe { slice_input(json, json_len, MAX_JSON_INPUT_BYTES) }) else {
        return failure(STATUS_INVALID_INPUT, "invalid_input");
    };
    with_handle(handle, |core| {
        let Ok(state) = serde_json::from_slice::<PersistentBrokerState>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        core.sessions.import_persistent_state(state);
        ok_json(&serde_json::json!({ "abiVersion": ABI_VERSION, "ok": true }))
    })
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
        if input.key.home.validate().is_err()
            || input.waiter_id.is_empty()
            || input.key.desktop_session_id.is_empty()
            || input.key.worktree_scope.as_deref().is_some_and(|scope| {
                scope.len() > 512
                    || scope
                        .chars()
                        .any(lpm_broker_protocol::session::is_disallowed_ui_char)
                    || !lpm_broker_core::windows::is_valid_worktree_scope(scope)
            })
            || input.key.allowed_binding_ids.as_ref().is_some_and(|ids| {
                ids.len() > lpm_broker_protocol::session::MAX_BINDINGS_PER_SESSION
                    || ids.iter().any(|id| {
                        id.is_empty()
                            || id.len() > 256
                            || id
                                .chars()
                                .any(lpm_broker_protocol::session::is_disallowed_ui_char)
                    })
            })
        {
            return failure(STATUS_INVALID_INPUT, "invalid_window_key");
        }
        let (decision, dismissed_prompt_ids) =
            core.request_window(input.key, input.waiter_id, input.current_generation, now_ms);
        ok_json(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "decision": decision,
            "dismissedPromptIds": dismissed_prompt_ids,
        }))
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
            core.resolve_prompt_approved(&input.prompt_id, now_ms)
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
            "dismissedPromptIds": dismissed,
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
        let (response, relay_revoke) = core.sessions.close_session(
            &req.session_id,
            true,
            req.cancel_queries,
            SessionEndReason::Closed,
            now_ms,
        );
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QuerySessionLogInput {
    /// Host-verified peer `homeDigest` (REQUIRED — never optional).
    home_digest: String,
    #[serde(default)]
    vault_id: Option<String>,
    #[serde(default)]
    session_id: Option<SessionId>,
    #[serde(default)]
    limit: Option<u32>,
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
        let Ok(input) = serde_json::from_slice::<QuerySessionLogInput>(raw) else {
            return failure(STATUS_INVALID_INPUT, "invalid_json");
        };
        let scope = HomeScope {
            home_digest: input.home_digest.clone(),
            credential_scope: None,
        };
        if scope.validate().is_err() {
            return failure(STATUS_INVALID_INPUT, "invalid_home_digest");
        }
        let query = SessionLogQuery {
            home_digest: Some(input.home_digest.clone()),
            vault_id: input.vault_id,
            session_id: input.session_id,
            limit: input.limit,
        };
        let entries = core.sessions.query_logs(&input.home_digest, &query);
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
        if !core.replay_cache.record(
            &input.home_digest,
            &input.vault_id,
            input.operation_id,
            input.result,
            now_ms,
        ) {
            return failure(STATUS_INVALID_INPUT, "secret_result_forbidden");
        }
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

/// Encodes one [`RelayGrantRequest`] into a standalone `"LPMF"` v1 frame ready
/// to forward verbatim to `lpm_relay_apply_grant` without blob renumbering.
fn encode_standalone_relay_grant_frame(
    grant: RelayGrantRequest,
) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    let mut out = OutputFrame::new();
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
    let header = FramedRelayGrantOutput {
        session_id: grant.session_id,
        vault_id: grant.vault_id,
        environment: grant.environment,
        lifetime_secs: grant.lifetime_secs,
        pg_bindings,
        http_session,
    };
    out.encode(&header).map(Zeroizing::new)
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

        let prepared = match core.open_session(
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

        let opened_session_id = prepared.opened.session_id.clone();
        let Ok(relay_frame) = encode_standalone_relay_grant_frame(prepared.relay_grant) else {
            core.sessions.abort_failed_open(&opened_session_id);
            return failure(STATUS_SERIALIZATION, "serialization_failed");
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
        let relay_grant_frame_blob = out.push_zeroizing_bytes(relay_frame);

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct OpenSessionFrameOutput {
            abi_version: u32,
            opened: FramedOpenedSessionOutput,
            relay_grant_frame_blob: usize,
        }

        match out.encode(&OpenSessionFrameOutput {
            abi_version: ABI_VERSION,
            opened,
            relay_grant_frame_blob,
        }) {
            Ok(bytes) => make_result(STATUS_OK, bytes, None),
            Err(_) => {
                core.sessions.abort_failed_open(&opened_session_id);
                failure(STATUS_SERIALIZATION, "serialization_failed")
            }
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
        let mut grant_frame_blobs = Vec::with_capacity(grants.len());
        for g in grants {
            let sid = g.session_id.clone();
            let Ok(encoded) = encode_standalone_relay_grant_frame(g) else {
                return failure(STATUS_SERIALIZATION, "serialization_failed");
            };
            let blob_idx = out.push_zeroizing_bytes(encoded);
            grant_frame_blobs.push(serde_json::json!({
                "sessionId": sid,
                "relayGrantFrameBlob": blob_idx,
            }));
        }

        match out.encode(&serde_json::json!({
            "abiVersion": ABI_VERSION,
            "grants": grant_frame_blobs,
        })) {
            Ok(bytes) => make_result(STATUS_OK, bytes, None),
            Err(_) => failure(STATUS_SERIALIZATION, "serialization_failed"),
        }
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LockedCachePutInput {
    home: HomeScope,
    vault_id: String,
    #[serde(default)]
    desktop_session_id: String,
    environment_class: EnvironmentClass,
    #[serde(default)]
    app_label: String,
    #[serde(default)]
    agent_qualifier: Option<String>,
    #[serde(default)]
    generation: u64,
    account: String,
    #[serde(default)]
    window_id: Option<String>,
    /// Explicit approval mode; defaults fail-closed to `require_window`.
    #[serde(default)]
    approval_mode: SessionApprovalMode,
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
        if input.home.validate().is_err() {
            return failure(STATUS_INVALID_INPUT, "invalid_home_scope");
        }
        let Some(payload) = get_blob(&decoded.blobs, input.payload_blob) else {
            return failure(STATUS_INVALID_INPUT, "missing_blob");
        };
        let scope = LockedCacheCallerScope {
            home: &input.home,
            vault_id: &input.vault_id,
            desktop_session_id: &input.desktop_session_id,
            environment_class: input.environment_class,
            app_label: &input.app_label,
            agent_qualifier: input.agent_qualifier.as_deref(),
            generation: input.generation,
        };
        let stored = core.locked_cache_put(
            &scope,
            input.account,
            input.window_id,
            input.approval_mode,
            payload,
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
    home: HomeScope,
    vault_id: String,
    #[serde(default)]
    desktop_session_id: String,
    environment_class: EnvironmentClass,
    #[serde(default)]
    app_label: String,
    #[serde(default)]
    agent_qualifier: Option<String>,
    #[serde(default)]
    generation: u64,
    account: String,
    #[serde(default)]
    window_id: Option<String>,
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
        if input.home.validate().is_err() {
            return failure(STATUS_INVALID_INPUT, "invalid_home_scope");
        }
        let scope = LockedCacheCallerScope {
            home: &input.home,
            vault_id: &input.vault_id,
            desktop_session_id: &input.desktop_session_id,
            environment_class: input.environment_class,
            app_label: &input.app_label,
            agent_qualifier: input.agent_qualifier.as_deref(),
            generation: input.generation,
        };
        let mut out = OutputFrame::new();
        let payload_blob = core
            .locked_cache_get(&scope, &input.account, input.window_id.as_deref(), now_ms)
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
    home: HomeScope,
    vault_id: String,
    #[serde(default)]
    desktop_session_id: String,
    environment_class: EnvironmentClass,
    #[serde(default)]
    app_label: String,
    #[serde(default)]
    agent_qualifier: Option<String>,
    #[serde(default)]
    generation: u64,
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
        if input.home.validate().is_err() {
            return failure(STATUS_INVALID_INPUT, "invalid_home_scope");
        }
        let Some(payload) = get_blob(&decoded.blobs, input.payload_blob) else {
            return failure(STATUS_INVALID_INPUT, "missing_blob");
        };
        let scope = LockedCacheCallerScope {
            home: &input.home,
            vault_id: &input.vault_id,
            desktop_session_id: &input.desktop_session_id,
            environment_class: input.environment_class,
            app_label: &input.app_label,
            agent_qualifier: input.agent_qualifier.as_deref(),
            generation: input.generation,
        };
        let stored = core.window_copy_put(
            &scope,
            &input.window_id,
            &input.account,
            input.mdat_fingerprint,
            payload,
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
    home: HomeScope,
    vault_id: String,
    #[serde(default)]
    desktop_session_id: String,
    environment_class: EnvironmentClass,
    #[serde(default)]
    app_label: String,
    #[serde(default)]
    agent_qualifier: Option<String>,
    #[serde(default)]
    generation: u64,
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
        if input.home.validate().is_err() {
            return failure(STATUS_INVALID_INPUT, "invalid_home_scope");
        }
        let scope = LockedCacheCallerScope {
            home: &input.home,
            vault_id: &input.vault_id,
            desktop_session_id: &input.desktop_session_id,
            environment_class: input.environment_class,
            app_label: &input.app_label,
            agent_qualifier: input.agent_qualifier.as_deref(),
            generation: input.generation,
        };
        let found = core.window_copy_get(
            &scope,
            &input.window_id,
            &input.account,
            &input.mdat_fingerprint,
            now_ms,
        );
        let mut out = OutputFrame::new();
        let payload_blob = found.map(|bytes| out.push_zeroizing_bytes(bytes));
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
    use lpm_env_companion::brokered::{
        HttpPathPolicy, HttpPlaceholderKind, HttpPlacement, HttpUpstreamTrust, PlaceholderCharset,
    };

    #[test]
    fn c_abi_framed_session_open_emits_standalone_relay_grant_frame_and_keeps_secrets_out_of_json()
    {
        assert_eq!(lpm_agent_abi_version(), ABI_VERSION);
        let handle = lpm_agent_create();
        assert!(!handle.is_null());

        let now_ms = 1_800_000_000_000u64;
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
        let mut req_frame = OutputFrame::new();
        let secret_blob = req_frame.push_blob(b"real-upstream-secret-value-9876543210".to_vec());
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
                "approvalMode": "approval_off",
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

        let res =
            unsafe { lpm_agent_open_session(handle, encoded.as_ptr(), encoded.len(), now_ms) };
        assert_eq!(res.status, STATUS_OK);
        let out_slice = unsafe { slice::from_raw_parts(res.data, res.data_len) };
        let decoded = decode_frame(out_slice, MAX_FRAME_BLOBS).expect("valid LPMF output frame");
        let json_str = std::str::from_utf8(decoded.json).unwrap();
        assert!(!json_str.contains("real-upstream-secret-value-9876543210"));

        let json_val: serde_json::Value = serde_json::from_slice(decoded.json).unwrap();
        let relay_frame_idx = json_val["relayGrantFrameBlob"].as_u64().unwrap() as usize;
        let relay_frame_bytes = get_blob(&decoded.blobs, relay_frame_idx).unwrap();
        let inner = decode_frame(relay_frame_bytes, MAX_FRAME_BLOBS)
            .expect("standalone relay grant frame must be valid LPMF v1");
        let inner_json: serde_json::Value = serde_json::from_slice(inner.json).unwrap();
        let key_idx = inner_json["httpSession"]["intermediateKeyDerBlob"]
            .as_u64()
            .unwrap() as usize;
        assert!(!get_blob(&inner.blobs, key_idx).unwrap().is_empty());
        unsafe { lpm_agent_release(res) };

        // Re-grant synthesis returns standalone LPMF blobs per live session.
        let regrants = unsafe { lpm_agent_synthesize_relay_regrants(handle, now_ms + 5_000) };
        assert_eq!(regrants.status, STATUS_OK);
        let re_slice = unsafe { slice::from_raw_parts(regrants.data, regrants.data_len) };
        let re_dec = decode_frame(re_slice, MAX_FRAME_BLOBS).expect("valid LPMF regrant frame");
        let re_json: serde_json::Value = serde_json::from_slice(re_dec.json).unwrap();
        assert_eq!(re_json["grants"].as_array().unwrap().len(), 1);
        let re_blob_idx = re_json["grants"][0]["relayGrantFrameBlob"]
            .as_u64()
            .unwrap() as usize;
        assert!(
            decode_frame(
                get_blob(&re_dec.blobs, re_blob_idx).unwrap(),
                MAX_FRAME_BLOBS
            )
            .is_some()
        );
        unsafe { lpm_agent_release(regrants) };

        // Replay cache MUST reject secret-bearing Data results.
        let bad_replay = serde_json::to_vec(&serde_json::json!({
            "homeDigest": "a".repeat(64),
            "vaultId": "0123456789abcdef0123456789abcdef",
            "operationId": "op-1",
            "result": {
                "kind": "data",
                "data": "c2VjcmV0"
            }
        }))
        .unwrap();
        let rep_res = unsafe {
            lpm_agent_record_replay(handle, bad_replay.as_ptr(), bad_replay.len(), now_ms)
        };
        assert_eq!(rep_res.status, STATUS_INVALID_INPUT);
        unsafe { lpm_agent_release(rep_res) };

        // Querying session log without host-verified homeDigest is rejected.
        let bad_log_q = serde_json::to_vec(&serde_json::json!({ "limit": 10 })).unwrap();
        let bad_log_res =
            unsafe { lpm_agent_query_session_log(handle, bad_log_q.as_ptr(), bad_log_q.len()) };
        assert_eq!(bad_log_res.status, STATUS_INVALID_INPUT);
        unsafe { lpm_agent_release(bad_log_res) };

        // Locked cache put omitting windowId & approvalMode fails closed (stored=false).
        let mut cache_frame = OutputFrame::new();
        let cache_blob = cache_frame.push_blob(b"prod-secret".to_vec());
        let cache_req = cache_frame
            .encode(&serde_json::json!({
                "home": { "homeDigest": "a".repeat(64) },
                "vaultId": "0123456789abcdef0123456789abcdef",
                "desktopSessionId": "501-aqua",
                "environmentClass": "production",
                "appLabel": "Terminal",
                "generation": 1,
                "account": "values",
                "payloadBlob": cache_blob
            }))
            .unwrap();
        let cache_res = unsafe {
            lpm_agent_locked_cache_put(handle, cache_req.as_ptr(), cache_req.len(), now_ms)
        };
        assert_eq!(cache_res.status, STATUS_OK);
        let cache_val: serde_json::Value = serde_json::from_slice(unsafe {
            slice::from_raw_parts(cache_res.data, cache_res.data_len)
        })
        .unwrap();
        assert_eq!(cache_val["stored"], serde_json::json!(false));
        unsafe { lpm_agent_release(cache_res) };

        // Poison the mutex while a session is live & update_draining is active:
        // recovery MUST clear_poison, queue the live session's Relay revoke for
        // tick, preserve update_draining, and allow normal subsequent calls.
        let opened_sid = json_val["opened"]["sessionId"].as_str().unwrap().to_owned();
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let h = unsafe { &*handle };
            let mut g = h.core.lock().unwrap();
            g.sessions.begin_update_drain();
            panic!("simulated internal panic");
        }));
        let tick_res = unsafe { lpm_agent_tick(handle, now_ms + 10_000) };
        assert_eq!(tick_res.status, STATUS_OK);
        let tick_val: serde_json::Value = serde_json::from_slice(unsafe {
            slice::from_raw_parts(tick_res.data, tick_res.data_len)
        })
        .unwrap();
        let revokes = tick_val["relayRevokes"].as_array().unwrap();
        assert_eq!(revokes.len(), 1);
        assert_eq!(revokes[0]["sessionId"].as_str(), Some(opened_sid.as_str()));
        unsafe { lpm_agent_release(tick_res) };

        // Mutex is no longer poisoned and update_draining was preserved.
        let snap_res = unsafe { lpm_agent_state_snapshot(handle, now_ms + 11_000) };
        assert_eq!(snap_res.status, STATUS_OK);
        let snap_val: serde_json::Value = serde_json::from_slice(unsafe {
            slice::from_raw_parts(snap_res.data, snap_res.data_len)
        })
        .unwrap();
        assert_eq!(snap_val["updateDraining"], serde_json::json!(true));
        assert!(unsafe { !(&*handle).core.is_poisoned() });
        unsafe { lpm_agent_release(snap_res) };

        unsafe { lpm_agent_destroy(handle) };
    }
}
