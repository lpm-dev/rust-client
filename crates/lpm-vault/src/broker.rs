//! Typed Keychain broker client integration for `lpm-vault`.
//!
//! Coordinates explicit per-operation [`EnvironmentScope`] tracking, batched
//! typed Keychain operations forwarded to LPM Vault Agent when a direct
//! non-interactive Keychain call needs approval or encounters a locked screen,
//! lock release around prompts, and fire-and-forget `ProjectInUse` /
//! `ProjectChanged` notices for protected projects.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::sync::{Mutex, OnceLock};

use lpm_broker_client::BrokerClient;
pub use lpm_broker_protocol::{
    AccountScopeContext, BrokerError, BrokerErrorCode, EnvironmentClass, EnvironmentScope,
    ExistingMarkerState, HomeScope, KeychainAccessClass, KeychainBatchRequest,
    KeychainBatchResponse, NoticeRequest, OperationId, RequestMode, TypedKeychainOp,
    TypedKeychainResult, WriteAccessIntent,
};
use rand::Rng as _;
use sha2::Digest as _;

const ENV_BROKER_ERROR_PREFIX: &str = "LPM_ENV_BROKER_ERROR:";

/// Parsed structured `env_broker.*` refusal propagated from `lpm-vault` to
/// `lpm-runner` / `lpm-cli`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvBrokerRefusal {
    pub code: &'static str,
    pub message: String,
    pub retry_after_secs: Option<u64>,
}

/// Formats a [`BrokerError`] with an internal marker so `lpm-runner` /
/// `lpm-cli` recover its exact `env_broker.*` error code and retry-after hint.
pub(crate) fn format_env_broker_error(err: &BrokerError) -> String {
    let retry = err.retry_after_secs.unwrap_or(0);
    format!(
        "{ENV_BROKER_ERROR_PREFIX}{}:{retry}:{}",
        err.code.as_code(),
        err.message
    )
}

/// Parses a structured `env_broker.*` refusal formatted by
/// [`format_env_broker_error`], even when wrapped in outer context text.
pub fn parse_env_broker_error(message: &str) -> Option<EnvBrokerRefusal> {
    let idx = message.find(ENV_BROKER_ERROR_PREFIX)?;
    let rest = &message[idx + ENV_BROKER_ERROR_PREFIX.len()..];
    let (code_str, rest) = rest.split_once(':')?;
    let (retry_str, msg) = rest.split_once(':')?;
    let code = static_broker_error_code(code_str)?;
    let retry_after_secs = retry_str.parse::<u64>().ok().filter(|&secs| secs > 0);
    Some(EnvBrokerRefusal {
        code,
        message: msg.to_owned(),
        retry_after_secs,
    })
}

fn static_broker_error_code(raw: &str) -> Option<&'static str> {
    match raw {
        lpm_common::ENV_BROKER_HELPER_OFF => Some(lpm_common::ENV_BROKER_HELPER_OFF),
        lpm_common::ENV_BROKER_HELPER_INCOMPATIBLE => {
            Some(lpm_common::ENV_BROKER_HELPER_INCOMPATIBLE)
        }
        lpm_common::ENV_BROKER_HELPER_UNRESPONSIVE => {
            Some(lpm_common::ENV_BROKER_HELPER_UNRESPONSIVE)
        }
        lpm_common::ENV_BROKER_HELPER_IMPOSTOR => Some(lpm_common::ENV_BROKER_HELPER_IMPOSTOR),
        lpm_common::ENV_BROKER_CLIENT_UNSUPPORTED => {
            Some(lpm_common::ENV_BROKER_CLIENT_UNSUPPORTED)
        }
        lpm_common::ENV_BROKER_SANDBOX_DETECTED => Some(lpm_common::ENV_BROKER_SANDBOX_DETECTED),
        lpm_common::ENV_BROKER_SESSION_REFUSED => Some(lpm_common::ENV_BROKER_SESSION_REFUSED),
        lpm_common::ENV_BROKER_APPROVAL_UNAVAILABLE => {
            Some(lpm_common::ENV_BROKER_APPROVAL_UNAVAILABLE)
        }
        lpm_common::ENV_BROKER_APPROVAL_DECLINED => Some(lpm_common::ENV_BROKER_APPROVAL_DECLINED),
        lpm_common::ENV_BROKER_APPROVAL_CANCELLED => {
            Some(lpm_common::ENV_BROKER_APPROVAL_CANCELLED)
        }
        lpm_common::ENV_BROKER_MAC_LOCKED => Some(lpm_common::ENV_BROKER_MAC_LOCKED),
        lpm_common::ENV_BROKER_SCOPE_DENIED => Some(lpm_common::ENV_BROKER_SCOPE_DENIED),
        lpm_common::ENV_BROKER_OPERATION_FORBIDDEN => {
            Some(lpm_common::ENV_BROKER_OPERATION_FORBIDDEN)
        }
        lpm_common::ENV_BROKER_PORTS_EXHAUSTED => Some(lpm_common::ENV_BROKER_PORTS_EXHAUSTED),
        lpm_common::ENV_BROKER_CREDENTIAL_HELD => Some(lpm_common::ENV_BROKER_CREDENTIAL_HELD),
        lpm_common::ENV_BROKER_LOCAL_NETWORK_DENIED => {
            Some(lpm_common::ENV_BROKER_LOCAL_NETWORK_DENIED)
        }
        lpm_common::ENV_BROKER_RELAY_THROTTLED => Some(lpm_common::ENV_BROKER_RELAY_THROTTLED),
        lpm_common::ENV_BROKER_SESSION_ENDED => Some(lpm_common::ENV_BROKER_SESSION_ENDED),
        lpm_common::ENV_BROKER_RESTART_REQUIRED => Some(lpm_common::ENV_BROKER_RESTART_REQUIRED),
        lpm_common::ENV_BROKER_SESSION_NOT_FOUND => Some(lpm_common::ENV_BROKER_SESSION_NOT_FOUND),
        lpm_common::ENV_BROKER_RELAY_UNAVAILABLE => Some(lpm_common::ENV_BROKER_RELAY_UNAVAILABLE),
        _ => None,
    }
}

/// Active vault & environment scope attached to a Keychain backend operation.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct OperationScope {
    pub(crate) vault_id: String,
    pub(crate) environments: EnvironmentScope,
    pub(crate) is_protected: bool,
    pub(crate) locked_screen_active: bool,
    pub(crate) allowed_stage_accounts: Vec<String>,
    pub(crate) existing_marker: ExistingMarkerState,
    pub(crate) values_require_approval: Option<bool>,
    pub(crate) last_values_projected: bool,
    pub(crate) last_overrides_projected: bool,
    pub(crate) last_cross_class_tainted_keys: BTreeSet<(String, String)>,
}

thread_local! {
    static CURRENT_SCOPE: RefCell<Option<OperationScope>> = const { RefCell::new(None) };
    static BROKER_CLIENT: RefCell<Option<BrokerClient>> = const { RefCell::new(None) };
    static PENDING_POST_LOCK_NOTICES: RefCell<Vec<NoticeRequest>> = const { RefCell::new(Vec::new()) };
    static PROTECTED_VAULTS_IN_SCOPE: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
}

/// RAII guard restoring the previous [`OperationScope`] on drop.
pub(crate) struct OperationScopeGuard {
    previous: Option<OperationScope>,
}

impl Drop for OperationScopeGuard {
    fn drop(&mut self) {
        let current = CURRENT_SCOPE.with_borrow_mut(|slot| slot.take());
        let mut restored = self.previous.take();
        // Propagate learned sticky state back to an enclosing scope for the
        // same vault_id so nested reads don't lose locked-screen or projection
        // state.
        if let (Some(inner), Some(outer)) = (current, restored.as_mut())
            && inner.vault_id == outer.vault_id
        {
            outer.is_protected |= inner.is_protected;
            outer.locked_screen_active |= inner.locked_screen_active;
            if !matches!(inner.existing_marker, ExistingMarkerState::Unknown) {
                outer.existing_marker = inner.existing_marker;
            }
            if inner.values_require_approval.is_some() {
                outer.values_require_approval = inner.values_require_approval;
            }
            outer.last_values_projected |= inner.last_values_projected;
            outer.last_overrides_projected |= inner.last_overrides_projected;
            outer
                .last_cross_class_tainted_keys
                .extend(inner.last_cross_class_tainted_keys);
        }
        CURRENT_SCOPE.with_borrow_mut(|slot| {
            *slot = restored;
        });
    }
}

/// Enters an explicit [`OperationScope`] naming the `vault_id` and
/// [`EnvironmentScope`] for all Keychain backend calls in its dynamic extent.
pub(crate) fn enter_operation_scope(
    vault_id: impl Into<String>,
    environments: EnvironmentScope,
) -> OperationScopeGuard {
    let vault_id = vault_id.into();
    let previous = CURRENT_SCOPE.with_borrow_mut(|slot| {
        let same_vault = slot
            .as_ref()
            .filter(|existing| existing.vault_id == vault_id);
        let next = OperationScope {
            is_protected: same_vault.is_some_and(|s| s.is_protected)
                || was_vault_protected_in_scope(&vault_id),
            locked_screen_active: same_vault.is_some_and(|s| s.locked_screen_active),
            allowed_stage_accounts: same_vault
                .map(|s| s.allowed_stage_accounts.clone())
                .unwrap_or_default(),
            existing_marker: same_vault
                .map_or(ExistingMarkerState::Unknown, |s| s.existing_marker.clone()),
            values_require_approval: same_vault.and_then(|s| s.values_require_approval),
            last_values_projected: false,
            last_overrides_projected: false,
            last_cross_class_tainted_keys: BTreeSet::new(),
            vault_id,
            environments,
        };
        slot.replace(next)
    });
    OperationScopeGuard { previous }
}

/// Runs `work` with an explicit [`OperationScope`].
pub(crate) fn with_operation_scope<T>(
    vault_id: impl Into<String>,
    environments: EnvironmentScope,
    work: impl FnOnce() -> T,
) -> T {
    let _guard = enter_operation_scope(vault_id, environments);
    work()
}

/// Remembers that `vault_id` is protected for the duration of the current
/// outermost vault lock scope (survives `companion::forget_all()`).
pub(crate) fn note_vault_protected(vault_id: &str) {
    PROTECTED_VAULTS_IN_SCOPE.with_borrow_mut(|set| {
        set.insert(vault_id.to_owned());
    });
}

/// Returns whether `vault_id` was observed as protected in this lock scope.
pub(crate) fn was_vault_protected_in_scope(vault_id: &str) -> bool {
    PROTECTED_VAULTS_IN_SCOPE.with_borrow(|set| set.contains(vault_id))
}

/// Clears remembered protected vaults when the outermost vault lock releases.
pub(crate) fn clear_protected_vaults_in_scope() {
    PROTECTED_VAULTS_IN_SCOPE.with_borrow_mut(BTreeSet::clear);
}

/// Marks the active [`OperationScope`] as protected once the project's marker
/// or protection record indicates secret hiding is active.
pub(crate) fn mark_current_scope_protected(vault_id: &str) {
    note_vault_protected(vault_id);
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut()
            && scope.vault_id == vault_id
        {
            scope.is_protected = true;
        }
    });
}

/// Records the parsed or absent marker bytes on the active [`OperationScope`]
/// so pre-flight policy checks enforce marker invariants accurately.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn note_current_scope_marker(vault_id: &str, state: ExistingMarkerState) {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut()
            && scope.vault_id == vault_id
        {
            scope.existing_marker = state;
        }
    });
}

/// Records whether the project's values item requires approval on the active
/// [`OperationScope`].
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn note_current_scope_values_approval(vault_id: &str, requires_approval: bool) {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut()
            && scope.vault_id == vault_id
        {
            scope.values_require_approval = Some(requires_approval);
        }
    });
}

/// Marks the active [`OperationScope`] as currently served from the Agent's
/// locked-screen cache so subsequent reads route directly to cache mode.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn mark_current_scope_locked_screen_active() {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut() {
            scope.locked_screen_active = true;
        }
    });
}

/// Records whether the most recent brokered values read was projected and any
/// cross-class tainted `(env, key)` pairs returned by the Agent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn note_current_scope_values_projection(
    projected: bool,
    cross_class_tainted_keys: Vec<(String, String)>,
) {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut() {
            scope.last_values_projected = projected;
            scope
                .last_cross_class_tainted_keys
                .extend(cross_class_tainted_keys);
        }
    });
}

/// Records whether the most recent brokered personal-overrides read was
/// projected and any cross-class tainted `(env, key)` pairs returned by the
/// Agent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn note_current_scope_overrides_projection(
    projected: bool,
    cross_class_tainted_keys: Vec<(String, String)>,
) {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut() {
            scope.last_overrides_projected = projected;
            scope
                .last_cross_class_tainted_keys
                .extend(cross_class_tainted_keys);
        }
    });
}

/// Takes and clears the projection status recorded by the latest values read
/// in the active [`OperationScope`].
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn take_current_scope_values_projection() -> (bool, BTreeSet<(String, String)>) {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut() {
            let projected = std::mem::take(&mut scope.last_values_projected);
            let tainted = std::mem::take(&mut scope.last_cross_class_tainted_keys);
            (projected, tainted)
        } else {
            (false, BTreeSet::new())
        }
    })
}

/// Takes and clears whether the latest personal-overrides read in the active
/// [`OperationScope`] was projected.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn take_current_scope_overrides_projection() -> bool {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        slot.as_mut()
            .is_some_and(|scope| std::mem::take(&mut scope.last_overrides_projected))
    })
}

/// RAII guard restoring the active [`OperationScope`]'s allowed stage accounts
/// when a Keychain transaction finishes.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct AllowedStageAccountsGuard {
    previous: Vec<String>,
}

impl Drop for AllowedStageAccountsGuard {
    fn drop(&mut self) {
        let previous = std::mem::take(&mut self.previous);
        CURRENT_SCOPE.with_borrow_mut(|slot| {
            if let Some(scope) = slot.as_mut() {
                scope.allowed_stage_accounts = previous;
            }
        });
    }
}

/// Registers staged transaction accounts authorized by an open journal on the
/// active [`OperationScope`] until the returned guard is dropped.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn enter_allowed_stage_accounts(accounts: Vec<String>) -> AllowedStageAccountsGuard {
    let previous = CURRENT_SCOPE.with_borrow_mut(|slot| {
        slot.as_mut()
            .map(|scope| std::mem::replace(&mut scope.allowed_stage_accounts, accounts))
            .unwrap_or_default()
    });
    AllowedStageAccountsGuard { previous }
}

/// Borrows the active [`OperationScope`] without cloning.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn with_current_operation_scope<R>(f: impl FnOnce(&OperationScope) -> R) -> Option<R> {
    CURRENT_SCOPE.with_borrow(|slot| slot.as_ref().map(f))
}

/// Returns a snapshot of the active [`OperationScope`], if any.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn current_operation_scope() -> Option<OperationScope> {
    CURRENT_SCOPE.with_borrow(Clone::clone)
}

type HomeEnvKey = (Option<OsString>, Option<OsString>, Option<OsString>);
static HOME_SCOPE_CACHE: OnceLock<Mutex<Option<(HomeEnvKey, HomeScope)>>> = OnceLock::new();

fn current_home_env_key() -> HomeEnvKey {
    (
        std::env::var_os("LPM_HOME"),
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

/// Computes (and caches by home env tuple) the secret-free [`HomeScope`] for
/// the current LPM root without exposing any raw Keychain service name.
pub fn home_scope_for_current_process() -> Result<HomeScope, String> {
    let key = current_home_env_key();
    let cache = HOME_SCOPE_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((cached_key, cached_scope)) = guard.as_ref()
        && *cached_key == key
    {
        return Ok(cached_scope.clone());
    }
    let root = lpm_common::paths::LpmRoot::from_env()
        .map_err(|err| format!("failed to resolve LPM home for broker scope: {err}"))?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(root.identity().as_os_str().as_encoded_bytes());
    let home_digest = hex::encode(hasher.finalize());
    let scope = HomeScope {
        home_digest,
        credential_scope: root.credential_scope(),
    };
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((key, scope.clone()));
    }
    Ok(scope)
}

#[inline]
fn notices_active_in_this_build() -> bool {
    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(all(
        not(target_os = "macos"),
        unix,
        any(test, feature = "acceptance-test-hooks")
    ))]
    {
        std::env::var_os(lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV)
            .is_some_and(|v| !v.is_empty())
    }
    #[cfg(not(any(
        target_os = "macos",
        all(unix, any(test, feature = "acceptance-test-hooks"))
    )))]
    {
        false
    }
}

/// Generates a fresh replay-safe [`OperationId`] for a mutating typed Keychain
/// operation.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn generate_operation_id() -> OperationId {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    OperationId::new(format!("op_{}", hex::encode(bytes))).expect("valid generated operation id")
}

/// Drops any cached thread-local [`BrokerClient`] (used in tests when switching
/// fake sockets).
#[cfg(any(test, feature = "acceptance-test-hooks"))]
pub fn reset_broker_client_for_tests() {
    BROKER_CLIENT.with_borrow_mut(|slot| {
        *slot = None;
    });
}

fn with_broker_client<T>(f: impl FnOnce(&mut BrokerClient) -> T) -> T {
    BROKER_CLIENT.with_borrow_mut(|slot| {
        let client =
            slot.get_or_insert_with(|| BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION")));
        f(client)
    })
}

/// Outcome of attempting to forward a Keychain operation (or batch) from
/// `approving_once` to LPM Vault Agent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug)]
pub(crate) enum ForwardOutcome<T> {
    /// Agent served the operation cleanly.
    Served(T),
    /// Agent is absent, turned off, or older; caller should fall back to
    /// direct once-per-process Keychain prompting (releasing `.vault-keychain.lock`)
    /// or existing locked-Mac reporting.
    FallbackDirect,
    /// Agent or transport returned a terminal `env_broker.*` error that must
    /// surface directly without falling back to a duplicate prompt.
    TerminalError(BrokerError),
    /// Reacquiring or revalidating `.vault-keychain.lock` after the wait failed.
    LockError(String),
}

/// Executes a batched list of [`TypedKeychainOp`] operations against LPM Vault
/// Agent while temporarily releasing `.vault-keychain.lock` around the wait
/// (unless the lock is pinned, e.g. during an active transaction journal).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn execute_typed_batch(
    request: &KeychainBatchRequest,
    scope_ctx: &AccountScopeContext,
    has_mutation: bool,
) -> Result<Result<KeychainBatchResponse, BrokerError>, String> {
    // Release the home-wide `.vault-keychain.lock` while waiting for the Agent
    // (which may display an approval prompt), then reacquire and revalidate.
    match crate::storage_transaction::with_vault_lock_released(|| {
        with_broker_client(|client| client.execute_batch(request, scope_ctx))
    }) {
        Ok(res) => Ok(res),
        Err(lock_err) => {
            if has_mutation {
                Err(format!(
                    "{lock_err} (a brokered write may have already been applied by LPM Vault Agent)"
                ))
            } else {
                Err(lock_err)
            }
        }
    }
}

/// Attempts to forward a batch of typed Keychain operations to LPM Vault Agent.
///
/// For read-only batches requested in [`RequestMode::Normal`]:
/// - If the active scope already observed a locked screen, routes directly to
///   [`RequestMode::LockedScreenCacheOnly`].
/// - If `Normal` returns [`BrokerErrorCode::MacLocked`], retries once in
///   [`RequestMode::LockedScreenCacheOnly`] so protected projects continue
///   running while the screen is locked.
/// - In [`RequestMode::LockedScreenCacheOnly`], `HelperOff` returns
///   [`ForwardOutcome::FallbackDirect`] so hosts without the Agent still
///   surface the existing locked-Keychain diagnostic rather than `helper_off`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn try_forward_typed_batch(
    operations: Vec<TypedKeychainOp>,
    requested_mode: RequestMode,
) -> ForwardOutcome<Vec<TypedKeychainResult>> {
    let Some(scope) = current_operation_scope() else {
        return ForwardOutcome::FallbackDirect;
    };
    let all_read_only = operations.iter().all(|op| !op.is_mutating());
    let has_mutation = !all_read_only;
    let effective_mode =
        if requested_mode == RequestMode::Normal && all_read_only && scope.locked_screen_active {
            RequestMode::LockedScreenCacheOnly
        } else {
            requested_mode
        };

    let values_require_approval = scope.values_require_approval.unwrap_or_else(|| {
        operations.iter().any(|op| {
            if !op.is_mutating() {
                return false;
            }
            if matches!(
                op,
                TypedKeychainOp::Update {
                    access: WriteAccessIntent::RequireApproval,
                    ..
                } | TypedKeychainOp::Add {
                    access: WriteAccessIntent::RequireApproval,
                    ..
                }
            ) {
                return true;
            }
            // Fail closed when approval state is unknown for mutating ops on
            // values, transaction stages, or follows-values companion records.
            op.account().is_some_and(|acct| {
                matches!(
                    lpm_broker_protocol::validate_account_for_vault(
                        &scope.vault_id,
                        acct,
                        &scope.allowed_stage_accounts,
                    ),
                    Ok(lpm_broker_protocol::AccountKind::Values
                        | lpm_broker_protocol::AccountKind::TransactionStage
                        | lpm_broker_protocol::AccountKind::CompanionRecord {
                            follows_values: true,
                            ..
                        })
                )
            })
        })
    });

    let home = match home_scope_for_current_process() {
        Ok(h) => h,
        Err(msg) => {
            return ForwardOutcome::TerminalError(BrokerError::new(
                BrokerErrorCode::ScopeDenied,
                msg,
            ));
        }
    };
    let mut request = KeychainBatchRequest {
        home,
        vault_id: scope.vault_id.clone(),
        mode: effective_mode,
        allowed_stage_accounts: scope.allowed_stage_accounts.clone(),
        operations,
    };
    let scope_ctx = AccountScopeContext {
        vault_id: scope.vault_id,
        values_require_approval,
        allowed_stage_accounts: scope.allowed_stage_accounts,
        existing_marker: scope.existing_marker,
    };

    match execute_typed_batch(&request, &scope_ctx, has_mutation) {
        Err(lock_err) => ForwardOutcome::LockError(lock_err),
        Ok(Ok(resp)) => {
            if effective_mode == RequestMode::LockedScreenCacheOnly {
                mark_current_scope_locked_screen_active();
            }
            ForwardOutcome::Served(resp.results)
        }
        Ok(Err(err))
            if effective_mode == RequestMode::Normal
                && err.code == BrokerErrorCode::MacLocked
                && all_read_only =>
        {
            request.mode = RequestMode::LockedScreenCacheOnly;
            match execute_typed_batch(&request, &scope_ctx, false) {
                Err(lock_err) => ForwardOutcome::LockError(lock_err),
                Ok(Ok(resp)) => {
                    mark_current_scope_locked_screen_active();
                    ForwardOutcome::Served(resp.results)
                }
                Ok(Err(retry_err))
                    if retry_err.code == BrokerErrorCode::HelperOff
                        || (!scope.is_protected
                            && retry_err.code == BrokerErrorCode::MacLocked) =>
                {
                    ForwardOutcome::FallbackDirect
                }
                Ok(Err(retry_err)) => ForwardOutcome::TerminalError(retry_err),
            }
        }
        Ok(Err(err)) if effective_mode == RequestMode::Normal && err.allows_direct_fallback() => {
            ForwardOutcome::FallbackDirect
        }
        Ok(Err(err))
            if effective_mode == RequestMode::LockedScreenCacheOnly
                && (err.code == BrokerErrorCode::HelperOff
                    || (!scope.is_protected && err.code == BrokerErrorCode::MacLocked)) =>
        {
            ForwardOutcome::FallbackDirect
        }
        Ok(Err(err)) => ForwardOutcome::TerminalError(err),
    }
}

/// Attempts to forward a single typed Keychain operation from `approving_once`
/// (or locked-screen routing) to LPM Vault Agent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn try_forward_typed_op<T>(
    op: TypedKeychainOp,
    mode: RequestMode,
    map_result: impl FnOnce(TypedKeychainResult) -> Result<T, BrokerError>,
) -> ForwardOutcome<T> {
    match try_forward_typed_batch(vec![op], mode) {
        ForwardOutcome::Served(mut results) => {
            if let Some(first) = results.pop() {
                match map_result(first) {
                    Ok(value) => ForwardOutcome::Served(value),
                    Err(err) => ForwardOutcome::TerminalError(err),
                }
            } else {
                ForwardOutcome::TerminalError(BrokerError::new(
                    BrokerErrorCode::HelperIncompatible,
                    "LPM Vault helper returned an empty batch result",
                ))
            }
        }
        ForwardOutcome::FallbackDirect => ForwardOutcome::FallbackDirect,
        ForwardOutcome::TerminalError(err) => ForwardOutcome::TerminalError(err),
        ForwardOutcome::LockError(err) => ForwardOutcome::LockError(err),
    }
}

fn enqueue_or_send_notice(notice: NoticeRequest) {
    if crate::storage_transaction::is_vault_lock_held() {
        PENDING_POST_LOCK_NOTICES.with_borrow_mut(|queue| {
            if !queue.contains(&notice) {
                queue.push(notice);
            }
        });
        return;
    }
    with_broker_client(|client| client.send_notice_nonblocking(&notice));
}

/// Discards any queued post-lock notices (used on panic unwind so failed or
/// aborted scopes never leak stale notices into a later transaction).
pub(crate) fn discard_deferred_notices() {
    PENDING_POST_LOCK_NOTICES.with_borrow_mut(Vec::clear);
}

/// Flushes any notices queued while `.vault-keychain.lock` was held, right
/// after the outermost vault lock is released.
pub(crate) fn flush_deferred_notices() {
    let queued = PENDING_POST_LOCK_NOTICES.with_borrow_mut(std::mem::take);
    if queued.is_empty() {
        return;
    }
    with_broker_client(|client| client.send_notices_nonblocking(&queued));
}

/// Emits a `ProjectChanged` notice for `vault_id` if the current lock scope
/// observed secret protection on it (must be called inside the vault
/// transaction before `LockScope` and `PROTECTED_VAULTS_IN_SCOPE` are cleared).
pub(crate) fn notify_project_changed_if_protected_in_scope(vault_id: &str) {
    let is_protected = was_vault_protected_in_scope(vault_id)
        || crate::companion::known_gate(vault_id)
            .is_some_and(|gate| crate::companion::protection::is_protected_marker(gate.marker()));
    notify_project_changed(
        vault_id,
        EnvironmentScope::AllProjectEnvironments,
        is_protected,
    );
}

/// Sends a secret-free, non-blocking `ProjectInUse` notice after a direct read
/// of a protected project so the Agent can maintain its locked-screen copy.
///
/// Strict no-op on unprotected projects (zero IPC / XPC calls). Deferred until
/// `.vault-keychain.lock` is released if called while holding the lock.
pub(crate) fn notify_project_in_use(
    vault_id: &str,
    environments: EnvironmentScope,
    is_protected: bool,
) {
    if !is_protected || !notices_active_in_this_build() {
        return;
    }
    let Ok(home) = home_scope_for_current_process() else {
        return;
    };
    let notice = NoticeRequest::ProjectInUse {
        home,
        vault_id: vault_id.to_owned(),
        environments,
    };
    enqueue_or_send_notice(notice);
}

/// Sends a secret-free, non-blocking `ProjectChanged` notice after a direct
/// write to a protected project so the Agent refreshes its locked-screen copy.
///
/// Strict no-op on unprotected projects (zero IPC / XPC calls). Deferred until
/// `.vault-keychain.lock` is released if called while holding the lock.
pub(crate) fn notify_project_changed(
    vault_id: &str,
    environments: EnvironmentScope,
    is_protected: bool,
) {
    if !is_protected || !notices_active_in_this_build() {
        return;
    }
    let Ok(home) = home_scope_for_current_process() else {
        return;
    };
    let notice = NoticeRequest::ProjectChanged {
        home,
        vault_id: vault_id.to_owned(),
        environments,
    };
    enqueue_or_send_notice(notice);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_error_round_trips_code_message_and_retry_after() {
        let err = BrokerError::default_for(BrokerErrorCode::ApprovalDeclined).with_retry_after(60);
        let formatted = format_env_broker_error(&err);
        let parsed = parse_env_broker_error(&formatted).expect("parsed");
        assert_eq!(parsed.code, lpm_common::ENV_BROKER_APPROVAL_DECLINED);
        assert_eq!(parsed.retry_after_secs, Some(60));
        assert_eq!(parsed.message, err.message);

        // Wrapped error text still preserves structured code and retry-after.
        let wrapped = format!("companion repair failed: {formatted}");
        let parsed_wrapped = parse_env_broker_error(&wrapped).expect("parsed wrapped");
        assert_eq!(
            parsed_wrapped.code,
            lpm_common::ENV_BROKER_APPROVAL_DECLINED
        );
        assert_eq!(parsed_wrapped.retry_after_secs, Some(60));
        assert_eq!(parsed_wrapped.message, err.message);
    }

    #[cfg(unix)]
    mod unix_fake_agent_tests {
        use std::collections::BTreeSet;

        use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
        use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};

        use super::*;

        struct EnvVarGuard {
            key: &'static str,
            previous: Option<std::ffi::OsString>,
        }

        impl EnvVarGuard {
            fn set(key: &'static str, value: &std::ffi::OsStr) -> Self {
                let previous = std::env::var_os(key);
                // SAFETY: caller holds `with_temp_vault_home` global test lock.
                unsafe { std::env::set_var(key, value) };
                Self { key, previous }
            }
        }

        impl Drop for EnvVarGuard {
            fn drop(&mut self) {
                // SAFETY: caller holds `with_temp_vault_home` global test lock.
                unsafe {
                    match &self.previous {
                        Some(prev) => std::env::set_var(self.key, prev),
                        None => std::env::remove_var(self.key),
                    }
                }
                reset_broker_client_for_tests();
            }
        }

        #[test]
        fn notices_are_strict_noop_when_unprotected_and_sent_when_protected() {
            crate::fallback::tests::with_temp_vault_home(|home| {
                let sock = home.join("notices.sock");
                let agent =
                    FakeBrokerAgent::start(sock.clone(), FakeAgentState::default()).unwrap();
                let _env = EnvVarGuard::set(ACCEPTANCE_BROKER_SOCKET_ENV, sock.as_os_str());
                reset_broker_client_for_tests();

                // Unprotected: zero notices, zero connections.
                notify_project_in_use("proj-unprot", EnvironmentScope::single("default"), false);
                notify_project_changed(
                    "proj-unprot",
                    EnvironmentScope::AllProjectEnvironments,
                    false,
                );
                assert_eq!(agent.connection_count(), 0);
                assert!(agent.state().lock().unwrap().notices.is_empty());

                // Protected inside vault transaction: deferred until lock releases!
                crate::storage_transaction::with_vault_transaction(|_dir| {
                    notify_project_in_use("proj-prot", EnvironmentScope::single("default"), true);
                    notify_project_changed(
                        "proj-prot",
                        EnvironmentScope::AllProjectEnvironments,
                        true,
                    );
                    assert!(
                        agent.state().lock().unwrap().notices.is_empty(),
                        "notices must be deferred while .vault-keychain.lock is held"
                    );
                    Ok(())
                })
                .expect("vault transaction");

                let state_arc = agent.state();
                let st = state_arc.lock().unwrap();
                assert_eq!(st.notices.len(), 2);
                assert_eq!(
                    st.hello_count, 1,
                    "batched deferred notices must verify hello once and share one connection"
                );
                assert!(matches!(
                    &st.notices[0],
                    NoticeRequest::ProjectInUse { vault_id, .. } if vault_id == "proj-prot"
                ));
                assert!(matches!(
                    &st.notices[1],
                    NoticeRequest::ProjectChanged { vault_id, .. } if vault_id == "proj-prot"
                ));
            });
        }

        #[test]
        fn vault_lock_is_released_during_prompt_and_reacquired_and_pinned_during_journal() {
            crate::fallback::tests::with_temp_vault_home(|home| {
                let lpm_dir = home.join(".lpm");

                // Part 1: Deterministic barrier verifying lock is released during
                // prompt and held again after returning.
                let (entered_tx, entered_rx) = std::sync::mpsc::channel();
                let (checked_tx, checked_rx) = std::sync::mpsc::channel();
                let (contender_tx, contender_rx) = std::sync::mpsc::channel();

                let lpm_p1 = lpm_dir.clone();
                let contender = std::thread::spawn(move || {
                    entered_rx.recv().unwrap();
                    let acquired_during = crate::storage_transaction::try_acquire_named_lock_at(
                        &lpm_p1,
                        ".vault-keychain.lock",
                        "contender during prompt",
                    )
                    .expect("try acquire during")
                    .is_some();
                    checked_tx.send(()).unwrap();
                    contender_tx.send(acquired_during).unwrap();
                });

                let lpm_after = lpm_dir;
                crate::storage_transaction::with_vault_transaction(|_dir| {
                    let gen_before = crate::storage_transaction::vault_lock_release_generation();
                    crate::storage_transaction::with_vault_lock_released(|| {
                        entered_tx.send(()).unwrap();
                        checked_rx.recv().unwrap();
                    })
                    .expect("release and reacquire");
                    assert_eq!(
                        crate::storage_transaction::vault_lock_release_generation(),
                        gen_before + 1
                    );
                    // Lock MUST be held again now: contender cannot acquire.
                    let acquired_after = crate::storage_transaction::try_acquire_named_lock_at(
                        &lpm_after,
                        ".vault-keychain.lock",
                        "contender after reacquire",
                    )
                    .expect("try acquire after")
                    .is_some();
                    assert!(
                        !acquired_after,
                        ".vault-keychain.lock must be held again after with_vault_lock_released returns"
                    );

                    // Part 2: When pinned (as while a journal is active),
                    // with_vault_lock_released MUST NOT drop the lock.
                    let gen_pinned = crate::storage_transaction::vault_lock_release_generation();
                    crate::storage_transaction::with_vault_lock_pinned(|| {
                        crate::storage_transaction::with_vault_lock_released(|| {
                            let acquired_pinned =
                                crate::storage_transaction::try_acquire_named_lock_at(
                                    &lpm_after,
                                    ".vault-keychain.lock",
                                    "contender while pinned",
                                )
                                .expect("try acquire while pinned")
                                .is_some();
                            assert!(
                                !acquired_pinned,
                                ".vault-keychain.lock must stay held while pinned for an open journal"
                            );
                        })
                        .expect("pinned call succeeds");
                    });
                    assert_eq!(
                        crate::storage_transaction::vault_lock_release_generation(),
                        gen_pinned
                    );
                    Ok(())
                })
                .expect("vault transaction");

                let acquired_during = contender_rx.recv().unwrap();
                contender.join().unwrap();
                assert!(
                    acquired_during,
                    "another process must be able to acquire .vault-keychain.lock while a prompt waits"
                );
            });
        }

        #[test]
        fn failed_lock_reacquire_poisons_lock_fail_closed() {
            crate::fallback::tests::with_temp_vault_home(|home| {
                let lpm_dir = home.join(".lpm");
                let lock_path = lpm_dir.join(".vault-keychain.lock");
                let replaced = home.join("lock-symlink-target");
                std::fs::write(&replaced, b"swap").unwrap();

                let err = crate::storage_transaction::with_vault_transaction(|_dir| {
                    let release_err = crate::storage_transaction::with_vault_lock_released(|| {
                        // Replace the lock file with a symlink while released so
                        // `open_lock` / `validate_lock_path` rejects reacquisition.
                        std::fs::remove_file(&lock_path).unwrap();
                        std::os::unix::fs::symlink(&replaced, &lock_path).unwrap();
                    })
                    .expect_err("swapped symlink lock path must fail reacquire");
                    assert!(
                        crate::storage_transaction::ensure_vault_lock_healthy().is_err(),
                        "lock slot must be poisoned after failed reacquire"
                    );
                    Err::<(), String>(release_err)
                })
                .expect_err("transaction must fail closed");
                assert!(!err.is_empty());
            });
        }

        #[test]
        fn batched_multi_item_read_and_locked_screen_routing_work_through_broker() {
            crate::fallback::tests::with_temp_vault_home(|home| {
                let sock = home.join("batch-locked.sock");
                let mut state = FakeAgentState::default();
                state.screen_locked = true;
                state.cache_for_locked_screen(
                    "proj-locked",
                    br#"{"environments":{"default":{"DEV":"1"},"production":{"PROD":"secret"}}}"#
                        .to_vec(),
                    KeychainAccessClass::Automatic,
                );
                state.cache_for_locked_screen(
                    lpm_env_companion::account::marker_account("proj-locked"),
                    b"marker-bytes".to_vec(),
                    KeychainAccessClass::Automatic,
                );
                state.approved_classes.insert(
                    "proj-locked".to_owned(),
                    BTreeSet::from([EnvironmentClass::Development]),
                );
                let agent = FakeBrokerAgent::start(sock.clone(), state).unwrap();
                let _env = EnvVarGuard::set(ACCEPTANCE_BROKER_SOCKET_ENV, sock.as_os_str());
                reset_broker_client_for_tests();

                // Routing via Normal automatically retries LockedScreenCacheOnly
                // when Agent reports MacLocked on read-only batches.
                with_operation_scope("proj-locked", EnvironmentScope::single("default"), || {
                    let outcome = try_forward_typed_batch(
                        vec![
                            TypedKeychainOp::ReadData {
                                account: lpm_env_companion::account::marker_account("proj-locked"),
                                include_access: false,
                                environments: EnvironmentScope::single("default"),
                            },
                            TypedKeychainOp::ReadData {
                                account: "proj-locked".to_owned(),
                                include_access: true,
                                environments: EnvironmentScope::single("default"),
                            },
                        ],
                        RequestMode::Normal,
                    );
                    let ForwardOutcome::Served(results) = outcome else {
                        panic!(
                            "expected locked-screen auto-routed read to succeed, got {outcome:?}"
                        );
                    };
                    assert_eq!(results.len(), 2);
                    let TypedKeychainResult::Data {
                        data: Some(vals),
                        projected,
                        ..
                    } = &results[1]
                    else {
                        panic!("expected projected values");
                    };
                    assert!(*projected);
                    let vals_str = std::str::from_utf8(vals).unwrap();
                    assert!(vals_str.contains("DEV"));
                    assert!(!vals_str.contains("secret"));

                    // Writes while locked must fail fast with MacLocked.
                    let write_outcome = try_forward_typed_op(
                        TypedKeychainOp::Update {
                            operation_id: generate_operation_id(),
                            account: "proj-locked".to_owned(),
                            data: zeroize::Zeroizing::new(b"{}".to_vec()),
                            access: WriteAccessIntent::KeepExisting,
                            environments: EnvironmentScope::AllProjectEnvironments,
                        },
                        RequestMode::Normal,
                        Ok,
                    );
                    assert!(matches!(
                        write_outcome,
                        ForwardOutcome::TerminalError(BrokerError {
                            code: BrokerErrorCode::MacLocked,
                            ..
                        })
                    ));
                });

                drop(agent);
            });
        }

        #[test]
        fn locked_screen_without_agent_falls_back_to_existing_locked_mac_error() {
            crate::fallback::tests::with_temp_vault_home(|home| {
                let missing_sock = home.join("no-agent.sock");
                let _env = EnvVarGuard::set(ACCEPTANCE_BROKER_SOCKET_ENV, missing_sock.as_os_str());
                reset_broker_client_for_tests();

                with_operation_scope("proj-1", EnvironmentScope::single("default"), || {
                    let outcome = try_forward_typed_op(
                        TypedKeychainOp::ReadData {
                            account: "proj-1".to_owned(),
                            include_access: false,
                            environments: EnvironmentScope::single("default"),
                        },
                        RequestMode::LockedScreenCacheOnly,
                        Ok,
                    );
                    assert!(
                        matches!(outcome, ForwardOutcome::FallbackDirect),
                        "absent Agent on locked screen must fall back to existing locked-Mac error, got {outcome:?}"
                    );
                });
            });
        }

        #[test]
        fn all_protected_writes_emit_project_changed_notices_after_lock_release() {
            crate::fallback::tests::with_temp_vault_home(|home| {
                crate::fallback::tests::force_file_vault();
                let sock = home.join("write-notices.sock");
                let agent =
                    FakeBrokerAgent::start(sock.clone(), FakeAgentState::default()).unwrap();
                let _env = EnvVarGuard::set(ACCEPTANCE_BROKER_SOCKET_ENV, sock.as_os_str());
                reset_broker_client_for_tests();

                let project_dir = home.join("proj");
                std::fs::create_dir_all(&project_dir).unwrap();
                crate::set_env(
                    &project_dir,
                    "staging",
                    &[("API_KEY", "secret_val_12345")],
                    &crate::history::Source::new(crate::history::Action::Set),
                )
                .expect("seed staging");
                let vault_id = crate::vault_id::read_vault_id(&project_dir).expect("vault id");
                let record = crate::ProtectionRecord::empty(&vault_id);
                crate::test_protection::plant_protected_project(&project_dir, &record, None)
                    .expect("enable protection");
                agent.state().lock().unwrap().notices.clear();

                // 1. Direct values write (`set_env`)
                crate::set_env(
                    &project_dir,
                    "staging",
                    &[("OTHER_KEY", "other_secret_67890")],
                    &crate::history::Source::new(crate::history::Action::Set),
                )
                .expect("set on protected project");
                let after_set = agent
                .state()
                .lock()
                .unwrap()
                .notices
                .iter()
                .filter(|n| matches!(n, NoticeRequest::ProjectChanged { vault_id: v, .. } if v == &vault_id))
                .count();
                assert!(after_set >= 1, "set_env must emit ProjectChanged notice");

                // 2. Rename environment (`write_all_environments_following_unlocked`)
                agent.state().lock().unwrap().notices.clear();
                crate::storage_transaction::with_vault_transaction(|directory| {
                    let mut envs = std::collections::HashMap::new();
                    envs.insert(
                        "preview".to_owned(),
                        std::collections::HashMap::from([(
                            "API_KEY".to_owned(),
                            "secret_val_12345".to_owned(),
                        )]),
                    );
                    let recording = crate::history::scope::begin(
                        &vault_id,
                        &crate::history::Source::new(crate::history::Action::RenameEnvironment),
                    );
                    crate::write_all_environments_following_unlocked(
                        directory,
                        &vault_id,
                        "proj",
                        &project_dir.display().to_string(),
                        &envs,
                        &recording,
                        vec![("staging".to_owned(), "preview".to_owned())],
                        Vec::new(),
                    )
                })
                .expect("rename env via write_all_environments_following_unlocked");
                let after_rename = agent
                .state()
                .lock()
                .unwrap()
                .notices
                .iter()
                .filter(|n| matches!(n, NoticeRequest::ProjectChanged { vault_id: v, .. } if v == &vault_id))
                .count();
                assert!(
                    after_rename >= 1,
                    "write_all_environments_following_unlocked must emit ProjectChanged notice"
                );

                // 3. Personal override change (`overrides::change`)
                agent.state().lock().unwrap().notices.clear();
                crate::overrides::change(
                    &project_dir,
                    &[crate::overrides::Edit::Set {
                        environment: "preview".to_owned(),
                        key: "API_KEY".to_owned(),
                        value: zeroize::Zeroizing::new("override_secret_12345".to_owned()),
                    }],
                )
                .expect("override set");
                let after_override = agent
                .state()
                .lock()
                .unwrap()
                .notices
                .iter()
                .filter(|n| matches!(n, NoticeRequest::ProjectChanged { vault_id: v, .. } if v == &vault_id))
                .count();
                assert!(
                    after_override >= 1,
                    "overrides::change must emit ProjectChanged notice"
                );

                // 4. Multi-environment APIs used by `env copy`, `env diff`,
                //    `env print --all`, and `env check` emit `AllProjectEnvironments`
                //    notices after lock release.
                agent.state().lock().unwrap().notices.clear();
                let _all_with_prot = crate::try_get_all_environments_with_protection(&project_dir)
                    .expect("diff / print --all read");
                let _all_for_run =
                    crate::try_get_all_run_environments(&project_dir).expect("env check read");
                let copy_res = crate::copy_environment_with_schema_secrets(
                    &project_dir,
                    "preview",
                    "staging",
                    true,
                    &std::collections::HashSet::new(),
                    &crate::history::Source::new(crate::history::Action::CopyEnvironment),
                )
                .expect("env copy")
                .expect("copied environment");
                assert!(copy_res.copied >= 1);

                let state_arc = agent.state();
                let st = state_arc.lock().unwrap();
                assert!(
                    st.notices.iter().any(|n| matches!(
                        n,
                        NoticeRequest::ProjectInUse {
                            vault_id: v,
                            environments: EnvironmentScope::AllProjectEnvironments,
                            ..
                        } if v == &vault_id
                    )),
                    "multi-env reads must declare AllProjectEnvironments in ProjectInUse notices"
                );
                assert!(
                    st.notices.iter().any(|n| matches!(
                        n,
                        NoticeRequest::ProjectChanged {
                            vault_id: v,
                            environments: EnvironmentScope::AllProjectEnvironments,
                            ..
                        } if v == &vault_id
                    )),
                    "env copy must emit ProjectChanged with AllProjectEnvironments"
                );
                drop(st);

                // 5. With history turned OFF, direct writes still emit
                //    `ProjectChanged`, while no-op deletes emit nothing.
                crate::history::turn_off(&project_dir).expect("turn history off");
                agent.state().lock().unwrap().notices.clear();
                crate::set_env(
                    &project_dir,
                    "staging",
                    &[("AFTER_HISTORY_OFF", "secret_val_99999")],
                    &crate::history::Source::new(crate::history::Action::Set),
                )
                .expect("set_env with history off");
                let after_history_off_set = agent
                    .state()
                    .lock()
                    .unwrap()
                    .notices
                    .iter()
                    .filter(|n| matches!(n, NoticeRequest::ProjectChanged { vault_id: v, .. } if v == &vault_id))
                    .count();
                assert!(
                    after_history_off_set >= 1,
                    "set_env must emit ProjectChanged even when history is Off"
                );

                agent.state().lock().unwrap().notices.clear();
                let deleted = crate::delete_env(
                    &project_dir,
                    "staging",
                    &["NONEXISTENT_KEY_NOOP"],
                    &crate::history::Source::new(crate::history::Action::Delete),
                )
                .expect("no-op delete");
                assert!(deleted.is_empty());
                let after_noop_delete = agent
                    .state()
                    .lock()
                    .unwrap()
                    .notices
                    .iter()
                    .filter(|n| matches!(n, NoticeRequest::ProjectChanged { vault_id: v, .. } if v == &vault_id))
                    .count();
                assert_eq!(
                    after_noop_delete, 0,
                    "no-op delete must not emit ProjectChanged"
                );

                drop(agent);
            });
        }

        #[test]
        fn projected_dev_only_window_with_upgrade_on_write_still_fails_closed_without_dropping_prod()
         {
            crate::fallback::tests::with_temp_vault_home(|home| {
                let mut state = FakeAgentState::default();
                state.upgrade_window_on_write = true;
                let vault_id = "proj-upgrade-rmw";
                let orig_blob = br#"{"environments":{"default":{"DEV":"1"},"production":{"PROD":"keep-prod-secret"}}}"#.to_vec();
                state.insert_item(
                    vault_id,
                    orig_blob.clone(),
                    KeychainAccessClass::RequireApproval,
                );
                state.approved_classes.insert(
                    vault_id.to_owned(),
                    BTreeSet::from([EnvironmentClass::Development]),
                );

                let sock = home.join("upgrade-rmw.sock");
                let agent = FakeBrokerAgent::start(sock.clone(), state).unwrap();
                let _env = EnvVarGuard::set(ACCEPTANCE_BROKER_SOCKET_ENV, sock.as_os_str());
                reset_broker_client_for_tests();

                with_operation_scope(vault_id, EnvironmentScope::AllProjectEnvironments, || {
                    // Simulate a read-side call under a dev-only window.
                    let outcome = try_forward_typed_op(
                        TypedKeychainOp::ReadData {
                            account: vault_id.to_owned(),
                            include_access: true,
                            environments: EnvironmentScope::AllProjectEnvironments,
                        },
                        RequestMode::Normal,
                        |res| match res {
                            TypedKeychainResult::Data {
                                data,
                                projected,
                                cross_class_tainted_keys,
                                ..
                            } => {
                                note_current_scope_values_projection(
                                    projected,
                                    cross_class_tainted_keys,
                                );
                                Ok(data)
                            }
                            _ => Err(BrokerError::default_for(
                                BrokerErrorCode::HelperIncompatible,
                            )),
                        },
                    );
                    let ForwardOutcome::Served(Some(bytes)) = outcome else {
                        panic!("expected projected data from fake agent");
                    };
                    assert!(
                        !std::str::from_utf8(&bytes)
                            .unwrap()
                            .contains("keep-prod-secret"),
                        "dev-only window must omit production"
                    );
                    let (projected, _) = take_current_scope_values_projection();
                    assert!(
                        projected,
                        "projection flag must be recorded so read-only sync/push/copy fail closed before any upgraded write"
                    );
                });

                let state_arc = agent.state();
                let st = state_arc.lock().unwrap();
                assert_eq!(st.batch_count, 1);
                assert_eq!(
                    st.items.get(vault_id).map(|i| i.data.as_slice()),
                    Some(orig_blob.as_slice()),
                    "production environment must remain untouched on the Agent"
                );
                drop(st);
                drop(agent);
            });
        }

        #[test]
        fn mark_current_scope_protected_checks_vault_id_and_nested_scope_propagates_overrides_projection()
         {
            clear_protected_vaults_in_scope();
            with_operation_scope("vault-a", EnvironmentScope::AllProjectEnvironments, || {
                mark_current_scope_protected("vault-b");
                assert!(
                    !with_current_operation_scope(|s| s.is_protected).unwrap_or(false),
                    "marking vault-b protected must not mark vault-a's active scope protected"
                );
                assert!(was_vault_protected_in_scope("vault-b"));
                assert!(!was_vault_protected_in_scope("vault-a"));

                with_operation_scope("vault-a", EnvironmentScope::AllProjectEnvironments, || {
                    mark_current_scope_protected("vault-a");
                    note_current_scope_overrides_projection(
                        true,
                        vec![("default".to_owned(), "OVERRIDE_PUB".to_owned())],
                    );
                });

                assert!(
                    with_current_operation_scope(|s| s.is_protected).unwrap_or(false),
                    "matching vault-a protection must propagate out of nested scope"
                );
                assert!(
                    take_current_scope_overrides_projection(),
                    "nested overrides projection flag must propagate to enclosing scope"
                );
                let (vals_proj, tainted) = take_current_scope_values_projection();
                assert!(!vals_proj);
                assert!(tainted.contains(&("default".to_owned(), "OVERRIDE_PUB".to_owned())));
            });
            clear_protected_vaults_in_scope();
        }
    }
}
