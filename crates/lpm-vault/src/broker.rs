//! Typed Keychain broker client integration for `lpm-vault`.
//!
//! Coordinates explicit per-operation [`EnvironmentScope`] tracking, batched
//! typed Keychain operations forwarded to LPM Vault Agent when a direct
//! non-interactive Keychain call needs approval or encounters a locked screen,
//! lock release around prompts, and fire-and-forget `ProjectInUse` /
//! `ProjectChanged` notices for protected projects.

use std::cell::RefCell;

use lpm_broker_client::BrokerClient;
pub use lpm_broker_protocol::{
    AccountScopeContext, BrokerError, BrokerErrorCode, EnvironmentClass, EnvironmentScope,
    HomeScope, KeychainAccessClass, KeychainBatchRequest, KeychainBatchResponse, NoticeRequest,
    OperationId, RequestMode, TypedKeychainOp, TypedKeychainResult, WriteAccessIntent,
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
/// [`format_env_broker_error`].
pub fn parse_env_broker_error(message: &str) -> Option<EnvBrokerRefusal> {
    let rest = message.strip_prefix(ENV_BROKER_ERROR_PREFIX)?;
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
        _ => None,
    }
}

/// Active vault & environment scope attached to a Keychain backend operation.
#[derive(Debug, Clone)]
pub(crate) struct OperationScope {
    pub(crate) vault_id: String,
    pub(crate) environments: EnvironmentScope,
    pub(crate) is_protected: bool,
    pub(crate) allowed_stage_accounts: Vec<String>,
}

thread_local! {
    static CURRENT_SCOPE: RefCell<Option<OperationScope>> = const { RefCell::new(None) };
    static BROKER_CLIENT: RefCell<Option<BrokerClient>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previous [`OperationScope`] on drop.
pub(crate) struct OperationScopeGuard {
    previous: Option<OperationScope>,
}

impl Drop for OperationScopeGuard {
    fn drop(&mut self) {
        CURRENT_SCOPE.with_borrow_mut(|slot| {
            *slot = self.previous.take();
        });
    }
}

/// Enters an explicit [`OperationScope`] naming the `vault_id` and
/// [`EnvironmentScope`] for all Keychain backend calls in its dynamic extent.
pub(crate) fn enter_operation_scope(
    vault_id: impl Into<String>,
    environments: EnvironmentScope,
) -> OperationScopeGuard {
    let next = OperationScope {
        vault_id: vault_id.into(),
        environments,
        is_protected: false,
        allowed_stage_accounts: Vec::new(),
    };
    let previous = CURRENT_SCOPE.with_borrow_mut(|slot| slot.replace(next));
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

/// Marks the active [`OperationScope`] as protected once the project's marker
/// or protection record indicates secret hiding is active.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn mark_current_scope_protected() {
    CURRENT_SCOPE.with_borrow_mut(|slot| {
        if let Some(scope) = slot.as_mut() {
            scope.is_protected = true;
        }
    });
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

/// Returns a snapshot of the active [`OperationScope`], if any.
pub(crate) fn current_operation_scope() -> Option<OperationScope> {
    CURRENT_SCOPE.with_borrow(Clone::clone)
}

/// Computes the secret-free [`HomeScope`] for the current LPM root without
/// exposing any raw Keychain service name.
pub(crate) fn home_scope_for_current_process() -> Result<HomeScope, String> {
    let root = lpm_common::paths::LpmRoot::from_env()
        .map_err(|err| format!("failed to resolve LPM home for broker scope: {err}"))?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(root.identity().as_os_str().as_encoded_bytes());
    let home_digest = hex::encode(hasher.finalize());
    Ok(HomeScope {
        home_digest,
        credential_scope: root.credential_scope(),
    })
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

/// Outcome of attempting to forward a Keychain operation from `approving_once`
/// to LPM Vault Agent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug)]
pub(crate) enum ForwardOutcome<T> {
    /// Agent served the operation cleanly.
    Served(T),
    /// Agent is absent, turned off, or older; caller should fall back to
    /// direct once-per-process Keychain prompting (releasing `.vault-keychain.lock`).
    FallbackDirect,
    /// Agent or transport returned a terminal `env_broker.*` error that must
    /// surface directly without falling back to a duplicate prompt.
    TerminalError(BrokerError),
}

/// Executes a batched list of [`TypedKeychainOp`] operations against LPM Vault
/// Agent while temporarily releasing `.vault-keychain.lock` around the wait.
pub(crate) fn execute_typed_batch(
    scope: &OperationScope,
    mode: RequestMode,
    operations: Vec<TypedKeychainOp>,
    values_require_approval: bool,
    existing_marker_bytes: Option<Vec<u8>>,
) -> Result<KeychainBatchResponse, BrokerError> {
    let home = home_scope_for_current_process()
        .map_err(|msg| BrokerError::new(BrokerErrorCode::ScopeDenied, msg))?;
    let request = KeychainBatchRequest {
        home,
        vault_id: scope.vault_id.clone(),
        mode,
        allowed_stage_accounts: scope.allowed_stage_accounts.clone(),
        operations,
    };
    let scope_ctx = AccountScopeContext {
        vault_id: scope.vault_id.clone(),
        values_require_approval,
        allowed_stage_accounts: scope.allowed_stage_accounts.clone(),
        existing_marker_bytes,
    };

    // Release the home-wide `.vault-keychain.lock` while waiting for the Agent
    // (which may display an approval prompt), then reacquire and revalidate.
    crate::storage_transaction::with_vault_lock_released(|| {
        with_broker_client(|client| client.execute_batch(&request, &scope_ctx))
    })
    .map_err(|lock_err| BrokerError::new(BrokerErrorCode::ApprovalUnavailable, lock_err))?
}

/// Attempts to forward a single typed Keychain operation from `approving_once`
/// (or locked-screen routing) to LPM Vault Agent.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn try_forward_typed_op<T>(
    op: TypedKeychainOp,
    mode: RequestMode,
    map_result: impl FnOnce(TypedKeychainResult) -> Result<T, BrokerError>,
) -> ForwardOutcome<T> {
    let Some(scope) = current_operation_scope() else {
        return ForwardOutcome::FallbackDirect;
    };
    if mode == RequestMode::LockedScreenCacheOnly && !scope.is_protected {
        return ForwardOutcome::FallbackDirect;
    }
    let values_require_approval = matches!(
        &op,
        TypedKeychainOp::Update {
            access: WriteAccessIntent::RequireApproval,
            ..
        } | TypedKeychainOp::Add {
            access: WriteAccessIntent::RequireApproval,
            ..
        }
    );
    match execute_typed_batch(&scope, mode, vec![op], values_require_approval, None) {
        Ok(mut resp) => {
            if let Some(first) = resp.results.pop() {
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
        Err(err) if mode == RequestMode::Normal && err.code.allows_direct_fallback() => {
            ForwardOutcome::FallbackDirect
        }
        Err(err) => ForwardOutcome::TerminalError(err),
    }
}

/// Sends a secret-free, non-blocking `ProjectInUse` notice after a direct read
/// of a protected project so the Agent can maintain its locked-screen copy.
///
/// Strict no-op on unprotected projects (zero IPC / XPC calls).
pub(crate) fn notify_project_in_use(
    vault_id: &str,
    environments: EnvironmentScope,
    is_protected: bool,
) {
    if !is_protected {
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
    with_broker_client(|client| client.send_notice_nonblocking(&notice));
}

/// Sends a secret-free, non-blocking `ProjectChanged` notice after a direct
/// write to a protected project so the Agent refreshes its locked-screen copy.
///
/// Strict no-op on unprotected projects (zero IPC / XPC calls).
pub(crate) fn notify_project_changed(
    vault_id: &str,
    environments: EnvironmentScope,
    is_protected: bool,
) {
    if !is_protected {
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
    with_broker_client(|client| client.send_notice_nonblocking(&notice));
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
    }

    #[cfg(unix)]
    mod unix_fake_agent_tests {
        use std::collections::BTreeSet;
        use std::time::Duration;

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

                // Protected: both notices delivered.
                notify_project_in_use("proj-prot", EnvironmentScope::single("default"), true);
                notify_project_changed("proj-prot", EnvironmentScope::AllProjectEnvironments, true);
                let state_arc = agent.state();
                let st = state_arc.lock().unwrap();
                assert_eq!(st.notices.len(), 2);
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
        fn vault_lock_is_released_during_broker_prompt_and_reacquired_afterward() {
            crate::fallback::tests::with_temp_vault_home(|home| {
                let sock = home.join("lock-release.sock");
                let mut state = FakeAgentState::default();
                state.prompt_delay = Duration::from_millis(250);
                state.insert_item(
                    "proj-lock",
                    br#"{"default":{"KEY":"val"}}"#.to_vec(),
                    KeychainAccessClass::RequireApproval,
                );
                state.approved_classes.insert(
                    "proj-lock".to_owned(),
                    BTreeSet::from([EnvironmentClass::Development]),
                );
                let agent = FakeBrokerAgent::start(sock.clone(), state).unwrap();
                let _env = EnvVarGuard::set(ACCEPTANCE_BROKER_SOCKET_ENV, sock.as_os_str());
                reset_broker_client_for_tests();

                let (started_tx, started_rx) = std::sync::mpsc::channel();
                let (contender_tx, contender_rx) = std::sync::mpsc::channel();
                let home_for_contender = home.to_path_buf();

                let contender = std::thread::spawn(move || {
                    started_rx.recv().unwrap();
                    // Wait slightly for Thread A to enter the broker round trip.
                    std::thread::sleep(Duration::from_millis(40));
                    let acquired = crate::storage_transaction::try_acquire_named_lock_at(
                        &home_for_contender,
                        ".vault-keychain.lock",
                        "contender lock check",
                    )
                    .expect("try acquire")
                    .is_some();
                    contender_tx.send(acquired).unwrap();
                });

                crate::storage_transaction::with_vault_transaction(|_dir| {
                    with_operation_scope("proj-lock", EnvironmentScope::single("default"), || {
                        started_tx.send(()).unwrap();
                        let outcome = try_forward_typed_op(
                            TypedKeychainOp::ReadData {
                                account: "proj-lock".to_owned(),
                                include_access: true,
                                environments: EnvironmentScope::single("default"),
                            },
                            RequestMode::Normal,
                            Ok,
                        );
                        assert!(matches!(outcome, ForwardOutcome::Served(_)));
                        Ok(())
                    })
                })
                .expect("vault transaction with broker prompt");

                let contender_acquired = contender_rx.recv().unwrap();
                contender.join().unwrap();
                assert!(
                    contender_acquired,
                    "another process must be able to acquire .vault-keychain.lock while a prompt waits"
                );
                drop(agent);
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
                    br#"{"default":{"DEV":"1"},"production":{"PROD":"secret"}}"#.to_vec(),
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

                let scope = OperationScope {
                    vault_id: "proj-locked".to_owned(),
                    environments: EnvironmentScope::single("default"),
                    is_protected: true,
                    allowed_stage_accounts: Vec::new(),
                };
                let resp = execute_typed_batch(
                    &scope,
                    RequestMode::LockedScreenCacheOnly,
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
                    false,
                    None,
                )
                .expect("batched locked-screen read succeeds");
                assert_eq!(resp.results.len(), 2);
                assert_eq!(agent.state().lock().unwrap().batch_count, 1);
                let TypedKeychainResult::Data {
                    data: Some(vals), ..
                } = &resp.results[1]
                else {
                    panic!("expected projected values");
                };
                let vals_str = std::str::from_utf8(vals).unwrap();
                assert!(vals_str.contains("DEV"));
                assert!(!vals_str.contains("secret"));

                // Writes while locked must fail fast with MacLocked.
                let write_err = execute_typed_batch(
                    &scope,
                    RequestMode::LockedScreenCacheOnly,
                    vec![TypedKeychainOp::Update {
                        operation_id: generate_operation_id(),
                        account: "proj-locked".to_owned(),
                        data: zeroize::Zeroizing::new(b"{}".to_vec()),
                        access: WriteAccessIntent::KeepExisting,
                        environments: EnvironmentScope::AllProjectEnvironments,
                    }],
                    false,
                    None,
                )
                .expect_err("write while locked fails fast");
                assert_eq!(write_err.code, BrokerErrorCode::MacLocked);
            });
        }
    }
}
