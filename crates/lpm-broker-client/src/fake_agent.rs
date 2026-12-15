//! In-process fake LPM Vault Agent served over a Unix domain socket for
//! hermetic tests (`test` / `acceptance-test-hooks` only).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use lpm_broker_protocol::{
    AccountKind, AccountScopeContext, AgentCapabilities, BrokerError, BrokerErrorCode,
    BrokerWireRequest, BrokerWireResponse, EnvironmentClass, EnvironmentScope, ExistingMarkerState,
    HelloResponse, KeychainAccessClass, KeychainBatchRequest, KeychainBatchResponse, NoticeRequest,
    PROTOCOL_VERSION, RequestMode, TRANSACTION_MARKER_ACCOUNT, TypedKeychainOp,
    TypedKeychainResult, WriteAccessIntent, classes_present_in_values_blob, classify_environment,
    decode_frame, encode_frame, project_values_blob_for_classes, validate_account_for_vault,
    validate_batch_request,
};
use lpm_env_companion::account::{CompanionAccount, marker_account, record_account};
use lpm_env_companion::protection::{PROTECTION_KIND, ProtectionRecord};
use zeroize::Zeroizing;

/// Fault mode injected by [`FakeBrokerAgent`] for protocol/error testing.
#[derive(Debug, Clone, Default)]
pub enum FakeAgentFault {
    #[default]
    None,
    /// Reply to `hello` with `ok = false, error = SessionRefused`.
    SessionRefused(String),
    /// Reply to `hello` with an older protocol version.
    IncompatibleProtocol(u16),
    /// Reply to `hello` requiring a newer CLI protocol version.
    RequireNewerCli(u16),
    /// Sleep longer than the client's hello deadline without replying.
    HangHello(Duration),
    /// Drop the connection once on the first batch request (testing retry with
    /// preserved `OperationId`s).
    InterruptBatchOnce,
    /// Apply a mutating batch to state, then sleep for `Duration` before
    /// replying so the client times out with an unknown mutation outcome.
    StallAfterWrite(Duration),
    /// Refuse approval windows with `ApprovalDeclined` (60 s retry-after).
    DeclineApproval,
    /// Refuse approval windows with `ApprovalCancelled`.
    CancelApproval,
}

#[derive(Debug, Clone)]
pub struct StoredItem {
    pub data: Vec<u8>,
    pub access: KeychainAccessClass,
}

#[derive(Debug, Default)]
pub struct FakeAgentState {
    pub items: BTreeMap<String, StoredItem>,
    pub sensitive_environments: BTreeMap<String, BTreeSet<String>>,
    /// Approved classes per `vault_id`. If absent or missing a required class,
    /// normal requests either auto-approve (default in tests) or follow
    /// `require_explicit_window` / `fault`.
    pub approved_classes: BTreeMap<String, BTreeSet<EnvironmentClass>>,
    /// When true, the fake Agent refuses requests whose required classes are
    /// not already in `approved_classes` with `ScopeDenied`.
    pub require_explicit_window: bool,
    pub screen_locked: bool,
    pub locked_screen_cache: BTreeMap<String, StoredItem>,
    pub applied_operation_ids: BTreeSet<String>,
    pub notices: Vec<NoticeRequest>,
    pub hello_count: usize,
    pub batch_count: usize,
    pub prompt_delay: Duration,
    pub fault: FakeAgentFault,
    interrupted_once: bool,
}

impl FakeAgentState {
    pub fn insert_item(
        &mut self,
        account: impl Into<String>,
        data: impl Into<Vec<u8>>,
        access: KeychainAccessClass,
    ) {
        self.items.insert(
            account.into(),
            StoredItem {
                data: data.into(),
                access,
            },
        );
    }

    pub fn cache_for_locked_screen(
        &mut self,
        account: impl Into<String>,
        data: impl Into<Vec<u8>>,
        access: KeychainAccessClass,
    ) {
        self.locked_screen_cache.insert(
            account.into(),
            StoredItem {
                data: data.into(),
                access,
            },
        );
    }
}

/// Running in-process fake LPM Vault Agent listening on a Unix domain socket.
pub struct FakeBrokerAgent {
    socket_path: PathBuf,
    state: Arc<Mutex<FakeAgentState>>,
    shutdown: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl FakeBrokerAgent {
    pub fn start(socket_path: PathBuf, state: FakeAgentState) -> std::io::Result<Self> {
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        listener.set_nonblocking(true)?;
        let state = Arc::new(Mutex::new(state));
        let shutdown = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));

        let state_bg = Arc::clone(&state);
        let shutdown_bg = Arc::clone(&shutdown);
        let conns_bg = Arc::clone(&connections);
        let thread = thread::spawn(move || {
            while !shutdown_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        conns_bg.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.set_nonblocking(false);
                        let state_conn = Arc::clone(&state_bg);
                        let shutdown_conn = Arc::clone(&shutdown_bg);
                        thread::spawn(move || handle_connection(stream, state_conn, shutdown_conn));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            socket_path,
            state,
            shutdown,
            connections,
            thread: Some(thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn state(&self) -> Arc<Mutex<FakeAgentState>> {
        Arc::clone(&self.state)
    }

    pub fn connection_count(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
}

impl Drop for FakeBrokerAgent {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn handle_connection(
    mut stream: UnixStream,
    state: Arc<Mutex<FakeAgentState>>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut saw_hello = false;
    while !shutdown.load(Ordering::Relaxed) {
        let req = match decode_frame::<BrokerWireRequest>(&mut stream) {
            Ok(req) => req,
            Err(err) => {
                if err.contains("timed out") || err.contains("WouldBlock") {
                    continue;
                }
                break;
            }
        };
        match req {
            BrokerWireRequest::Hello(_hello) => {
                let (hang, reply) = {
                    let mut st = state.lock().unwrap();
                    st.hello_count += 1;
                    match &st.fault {
                        FakeAgentFault::HangHello(dur) => (Some(*dur), None),
                        FakeAgentFault::SessionRefused(detail) => (
                            None,
                            Some(HelloResponse {
                                ok: false,
                                protocol_version: PROTOCOL_VERSION,
                                agent_version: "1.4.0-test".to_owned(),
                                min_cli_protocol: 1,
                                capabilities: AgentCapabilities::default(),
                                error: Some(BrokerErrorCode::SessionRefused),
                                detail: Some(detail.clone()),
                            }),
                        ),
                        FakeAgentFault::IncompatibleProtocol(ver) => (
                            None,
                            Some(HelloResponse {
                                ok: true,
                                protocol_version: *ver,
                                agent_version: "1.0.0-old".to_owned(),
                                min_cli_protocol: 1,
                                capabilities: AgentCapabilities::default(),
                                error: None,
                                detail: None,
                            }),
                        ),
                        FakeAgentFault::RequireNewerCli(min_cli) => (
                            None,
                            Some(HelloResponse {
                                ok: true,
                                protocol_version: PROTOCOL_VERSION,
                                agent_version: "2.0.0-future".to_owned(),
                                min_cli_protocol: *min_cli,
                                capabilities: AgentCapabilities {
                                    keychain_proxy: true,
                                    locked_screen_cache: true,
                                    level3_sessions: false,
                                },
                                error: None,
                                detail: None,
                            }),
                        ),
                        _ => (
                            None,
                            Some(HelloResponse {
                                ok: true,
                                protocol_version: PROTOCOL_VERSION,
                                agent_version: "1.4.0-test".to_owned(),
                                min_cli_protocol: 1,
                                capabilities: AgentCapabilities {
                                    keychain_proxy: true,
                                    locked_screen_cache: true,
                                    level3_sessions: false,
                                },
                                error: None,
                                detail: None,
                            }),
                        ),
                    }
                };
                if let Some(dur) = hang {
                    thread::sleep(dur);
                    break;
                }
                if let Some(reply) = reply {
                    saw_hello = reply.ok;
                    if encode_frame(&mut stream, &BrokerWireResponse::Hello(reply)).is_err() {
                        break;
                    }
                }
            }
            BrokerWireRequest::Notice(notice) => {
                if !saw_hello {
                    break;
                }
                let mut st = state.lock().unwrap();
                st.notices.push(notice);
                let _ = encode_frame(&mut stream, &BrokerWireResponse::NoticeAck);
            }
            BrokerWireRequest::KeychainBatch(batch) => {
                if !saw_hello {
                    let resp = KeychainBatchResponse {
                        ok: false,
                        results: Vec::new(),
                        error: Some(BrokerError::new(
                            BrokerErrorCode::OperationForbidden,
                            "hello handshake required before keychain batch",
                        )),
                    };
                    let _ = encode_frame(&mut stream, &BrokerWireResponse::KeychainBatch(resp));
                    break;
                }

                // Check for simulated disconnect-once or prompt delay without
                // holding the mutex across sleep.
                let (interrupt_now, delay, stall_after_write) = {
                    let mut st = state.lock().unwrap();
                    let interrupt = matches!(st.fault, FakeAgentFault::InterruptBatchOnce)
                        && !st.interrupted_once;
                    if interrupt {
                        st.interrupted_once = true;
                    }
                    let stall = match &st.fault {
                        FakeAgentFault::StallAfterWrite(d) => Some(*d),
                        _ => None,
                    };
                    (interrupt, st.prompt_delay, stall)
                };
                if interrupt_now {
                    break;
                }
                if !delay.is_zero() {
                    thread::sleep(delay);
                }

                let has_mutation = batch.operations.iter().any(TypedKeychainOp::is_mutating);
                let resp = {
                    let mut st = state.lock().unwrap();
                    execute_batch_in_fake(&mut st, &batch)
                };
                if has_mutation
                    && resp.ok
                    && let Some(stall) = stall_after_write
                {
                    thread::sleep(stall);
                }
                if encode_frame(&mut stream, &BrokerWireResponse::KeychainBatch(resp)).is_err() {
                    break;
                }
            }
        }
    }
}

fn journal_stage_accounts_for_vault(
    journal_bytes: &[u8],
    vault_id: &str,
) -> Result<Vec<String>, BrokerError> {
    let val: serde_json::Value = serde_json::from_slice(journal_bytes).map_err(|_| {
        BrokerError::new(
            BrokerErrorCode::OperationForbidden,
            "stored transaction journal is unreadable",
        )
    })?;
    let ops = val
        .get("operations")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            BrokerError::new(
                BrokerErrorCode::OperationForbidden,
                "stored transaction journal is missing operations",
            )
        })?;
    let mut stages = Vec::new();
    for op in ops {
        let target = op
            .get("target_account")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let belongs_to_vault = target == vault_id
            || CompanionAccount::parse(target).is_some_and(|c| c.vault_id() == vault_id);
        if !belongs_to_vault {
            return Err(BrokerError::new(
                BrokerErrorCode::ScopeDenied,
                "open transaction journal belongs to a different vault",
            ));
        }
        if let Some(stage) = op.get("staged_account").and_then(|v| v.as_str()) {
            stages.push(stage.to_owned());
        }
    }
    Ok(stages)
}

fn compute_cross_class_tainted_keys(
    vault_id: &str,
    raw_values_json: &[u8],
    protection_bytes: Option<&[u8]>,
    sensitive_environments: &BTreeSet<String>,
    allowed_classes: &BTreeSet<EnvironmentClass>,
) -> Vec<(String, String)> {
    let Ok(mut top) = serde_json::from_slice::<
        BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
    >(raw_values_json) else {
        return Vec::new();
    };
    let Some(all_envs) = top.remove("environments") else {
        return Vec::new();
    };
    let protection_record =
        protection_bytes.and_then(|bytes| ProtectionRecord::parse(vault_id, bytes).ok());

    let mut excluded_inputs: Vec<lpm_common::secret_mask::SecretInput> = Vec::new();
    for (env_name, vars) in &all_envs {
        let class = classify_environment(env_name, sensitive_environments);
        if allowed_classes.contains(&class) {
            continue;
        }
        for (key, value) in vars {
            let is_public = protection_record
                .as_ref()
                .is_some_and(|rec| rec.is_explicitly_public(env_name, key));
            if !is_public {
                excluded_inputs.push(lpm_common::secret_mask::SecretInput::value(
                    key.as_str(),
                    value.as_str(),
                ));
            }
        }
    }
    if excluded_inputs.is_empty() {
        return Vec::new();
    }
    let ps = lpm_common::secret_mask::PatternSet::build(&excluded_inputs);
    let mut tainted = Vec::new();
    for (env_name, vars) in &all_envs {
        let class = classify_environment(env_name, sensitive_environments);
        if !allowed_classes.contains(&class) {
            continue;
        }
        for (key, value) in vars {
            if ps.contains_secret(value.as_bytes()) {
                tainted.push((env_name.clone(), key.clone()));
            }
        }
    }
    tainted
}

fn execute_batch_in_fake(
    st: &mut FakeAgentState,
    batch: &KeychainBatchRequest,
) -> KeychainBatchResponse {
    st.batch_count += 1;

    if st.screen_locked && batch.mode == RequestMode::Normal {
        return batch_err(BrokerError::default_for(BrokerErrorCode::MacLocked));
    }

    if batch.mode == RequestMode::LockedScreenCacheOnly {
        let has_cached_project = st.locked_screen_cache.contains_key(&batch.vault_id)
            || st
                .locked_screen_cache
                .contains_key(&marker_account(&batch.vault_id));
        if !has_cached_project {
            return batch_err(BrokerError::default_for(BrokerErrorCode::MacLocked));
        }
    }

    let values_require_approval = st
        .items
        .get(&batch.vault_id)
        .is_some_and(|item| item.access == KeychainAccessClass::RequireApproval);
    let existing_marker = match st.items.get(&marker_account(&batch.vault_id)) {
        Some(item) => ExistingMarkerState::Present(item.data.clone()),
        None => ExistingMarkerState::Absent,
    };

    // Derive authorized stage accounts from the Agent's own stored journal
    // rather than blindly trusting request `allowed_stage_accounts`.
    let allowed_stage_accounts = if let Some(stored_journal) =
        st.items.get(TRANSACTION_MARKER_ACCOUNT)
    {
        match journal_stage_accounts_for_vault(&stored_journal.data, &batch.vault_id) {
            Ok(stages) => stages,
            Err(err) => {
                // Only refuse if the batch touches a stage or the journal itself.
                let touches_tx = batch.operations.iter().any(|op| {
                    op.account().is_some_and(|acct| {
                        acct == TRANSACTION_MARKER_ACCOUNT
                            || acct.starts_with(lpm_broker_protocol::TRANSACTION_STAGE_PREFIX)
                    })
                });
                if touches_tx {
                    return batch_err(err);
                }
                Vec::new()
            }
        }
    } else {
        // When no journal exists yet, allow stage accounts declared by a
        // journal being written in the same batch (if validated for this vault).
        let mut stages = Vec::new();
        for op in &batch.operations {
            if op.account() == Some(TRANSACTION_MARKER_ACCOUNT)
                && let TypedKeychainOp::Add { data, .. } | TypedKeychainOp::Update { data, .. } = op
            {
                match journal_stage_accounts_for_vault(data, &batch.vault_id) {
                    Ok(s) => stages.extend(s),
                    Err(err) => return batch_err(err),
                }
            }
        }
        stages
    };

    let ctx = AccountScopeContext {
        vault_id: batch.vault_id.clone(),
        values_require_approval,
        allowed_stage_accounts,
        existing_marker,
    };

    let kinds = match validate_batch_request(batch, &ctx) {
        Ok(kinds) => kinds,
        Err(violation) => {
            let code = match violation {
                lpm_broker_protocol::OperationPolicyViolation::WriteWhileLocked => {
                    BrokerErrorCode::MacLocked
                }
                lpm_broker_protocol::OperationPolicyViolation::AccountOutOfScope { .. }
                | lpm_broker_protocol::OperationPolicyViolation::ValuesWriteRequiresAllEnvironments => {
                    BrokerErrorCode::ScopeDenied
                }
                _ => BrokerErrorCode::OperationForbidden,
            };
            return batch_err(BrokerError::new(code, violation.to_string()));
        }
    };

    match &st.fault {
        FakeAgentFault::DeclineApproval => {
            return batch_err(
                BrokerError::default_for(BrokerErrorCode::ApprovalDeclined).with_retry_after(60),
            );
        }
        FakeAgentFault::CancelApproval => {
            return batch_err(BrokerError::default_for(BrokerErrorCode::ApprovalCancelled));
        }
        _ => {}
    }

    let sensitive = st
        .sensitive_environments
        .get(&batch.vault_id)
        .cloned()
        .unwrap_or_default();

    // Determine window classes available for this vault.
    let window_classes: BTreeSet<EnvironmentClass> =
        if let Some(explicit) = st.approved_classes.get(&batch.vault_id) {
            explicit.clone()
        } else if st.require_explicit_window {
            BTreeSet::new()
        } else {
            // Default test window approves only the classes actually needed by
            // the batch (for AllProjectEnvironments, the classes present in the
            // stored/incoming values blob rather than unconditionally requiring
            // production when no production environment exists).
            let mut all = BTreeSet::new();
            for op in &batch.operations {
                match op.environments() {
                    EnvironmentScope::Named(_) => {
                        all.extend(op.environments().required_classes(&sensitive));
                    }
                    EnvironmentScope::AllProjectEnvironments => {
                        if let Some(existing) = st.items.get(&batch.vault_id)
                            && let Ok(classes) =
                                classes_present_in_values_blob(&existing.data, &sensitive)
                        {
                            all.extend(classes);
                        }
                        if let TypedKeychainOp::Update { data, .. }
                        | TypedKeychainOp::Add { data, .. } = op
                            && op.account() == Some(batch.vault_id.as_str())
                            && let Ok(classes) = classes_present_in_values_blob(data, &sensitive)
                        {
                            all.extend(classes);
                        }
                        if all.is_empty() {
                            all.insert(EnvironmentClass::Development);
                        }
                    }
                }
            }
            all
        };

    let mut results = Vec::with_capacity(batch.operations.len());
    for (op, kind) in batch.operations.iter().zip(kinds.iter()) {
        // Verify values writes cover every class present in BOTH the stored
        // blob AND the incoming new blob.
        if matches!(kind, Some(AccountKind::Values)) && op.is_mutating() {
            let mut required = BTreeSet::new();
            if let Some(existing) = st.items.get(&batch.vault_id) {
                match classes_present_in_values_blob(&existing.data, &sensitive) {
                    Ok(classes) => required.extend(classes),
                    Err(_) => {
                        return batch_err(BrokerError::new(
                            BrokerErrorCode::OperationForbidden,
                            "stored values blob is unreadable for environment-class validation",
                        ));
                    }
                }
            }
            if let TypedKeychainOp::Update { data, .. } | TypedKeychainOp::Add { data, .. } = op {
                match classes_present_in_values_blob(data, &sensitive) {
                    Ok(classes) => required.extend(classes),
                    Err(_) => {
                        return batch_err(BrokerError::new(
                            BrokerErrorCode::OperationForbidden,
                            "incoming values blob is unreadable for environment-class validation",
                        ));
                    }
                }
            }
            if !required.is_subset(&window_classes) {
                return batch_err(BrokerError::new(
                    BrokerErrorCode::ScopeDenied,
                    "writing values requires an approval window covering every environment class present in the vault",
                ));
            }
        }

        // Verify journal mutations only target this vault.
        if matches!(kind, Some(AccountKind::TransactionJournal))
            && let TypedKeychainOp::Update { data, .. } | TypedKeychainOp::Add { data, .. } = op
            && let Err(err) = journal_stage_accounts_for_vault(data, &batch.vault_id)
        {
            return batch_err(err);
        }

        let res = match op {
            TypedKeychainOp::ReadData {
                account,
                include_access,
                ..
            } => {
                let source_map = if batch.mode == RequestMode::LockedScreenCacheOnly {
                    &st.locked_screen_cache
                } else {
                    &st.items
                };
                match source_map.get(account) {
                    None => TypedKeychainResult::Data {
                        data: None,
                        access: None,
                        projected: false,
                        cross_class_tainted_keys: Vec::new(),
                    },
                    Some(item) => {
                        if matches!(kind, Some(AccountKind::Values)) {
                            let (data, projected) = match project_values_blob_for_classes(
                                &item.data,
                                &sensitive,
                                &window_classes,
                            ) {
                                Ok(pair) => pair,
                                Err(err) => {
                                    return batch_err(BrokerError::new(
                                        BrokerErrorCode::OperationForbidden,
                                        err,
                                    ));
                                }
                            };
                            let cross_class_tainted_keys = if projected {
                                let prot_bytes = source_map
                                    .get(&record_account(PROTECTION_KIND, &batch.vault_id, None))
                                    .map(|p| p.data.as_slice());
                                compute_cross_class_tainted_keys(
                                    &batch.vault_id,
                                    &item.data,
                                    prot_bytes,
                                    &sensitive,
                                    &window_classes,
                                )
                            } else {
                                Vec::new()
                            };
                            TypedKeychainResult::Data {
                                data: Some(data),
                                access: include_access.then_some(item.access),
                                projected,
                                cross_class_tainted_keys,
                            }
                        } else {
                            TypedKeychainResult::Data {
                                data: Some(Zeroizing::new(item.data.clone())),
                                access: include_access.then_some(item.access),
                                projected: false,
                                cross_class_tainted_keys: Vec::new(),
                            }
                        }
                    }
                }
            }
            TypedKeychainOp::ReadAttributes { account, .. } => {
                let source_map = if batch.mode == RequestMode::LockedScreenCacheOnly {
                    &st.locked_screen_cache
                } else {
                    &st.items
                };
                TypedKeychainResult::Attributes {
                    access: source_map.get(account).map(|item| item.access),
                }
            }
            TypedKeychainOp::ScopedList { .. } => {
                let source_map = if batch.mode == RequestMode::LockedScreenCacheOnly {
                    &st.locked_screen_cache
                } else {
                    &st.items
                };
                let accounts = source_map
                    .iter()
                    .filter(|(acct, _)| {
                        validate_account_for_vault(
                            &batch.vault_id,
                            acct,
                            &batch.allowed_stage_accounts,
                        )
                        .is_ok()
                    })
                    .map(|(acct, item)| (acct.clone(), item.access))
                    .collect();
                TypedKeychainResult::Accounts { accounts }
            }
            TypedKeychainOp::Update {
                operation_id,
                account,
                data,
                access,
                ..
            } => {
                if !st
                    .applied_operation_ids
                    .insert(operation_id.as_str().to_owned())
                {
                    TypedKeychainResult::Written { applied: false }
                } else {
                    let prev_access = st
                        .items
                        .get(account)
                        .map_or(KeychainAccessClass::Automatic, |i| i.access);
                    let next_access = match access {
                        WriteAccessIntent::KeepExisting => prev_access,
                        WriteAccessIntent::Automatic => KeychainAccessClass::Automatic,
                        WriteAccessIntent::RequireApproval => KeychainAccessClass::RequireApproval,
                    };
                    st.items.insert(
                        account.clone(),
                        StoredItem {
                            data: data.to_vec(),
                            access: next_access,
                        },
                    );
                    TypedKeychainResult::Written { applied: true }
                }
            }
            TypedKeychainOp::Add {
                operation_id,
                account,
                data,
                access,
                ..
            } => {
                if !st
                    .applied_operation_ids
                    .insert(operation_id.as_str().to_owned())
                {
                    TypedKeychainResult::Written { applied: false }
                } else {
                    let next_access = match access {
                        WriteAccessIntent::RequireApproval => KeychainAccessClass::RequireApproval,
                        WriteAccessIntent::Automatic | WriteAccessIntent::KeepExisting => {
                            KeychainAccessClass::Automatic
                        }
                    };
                    st.items.insert(
                        account.clone(),
                        StoredItem {
                            data: data.to_vec(),
                            access: next_access,
                        },
                    );
                    TypedKeychainResult::Written { applied: true }
                }
            }
            TypedKeychainOp::Delete {
                operation_id,
                account,
                ..
            } => {
                if !st
                    .applied_operation_ids
                    .insert(operation_id.as_str().to_owned())
                {
                    TypedKeychainResult::Deleted { existed: false }
                } else {
                    let existed = st.items.remove(account).is_some();
                    TypedKeychainResult::Deleted { existed }
                }
            }
        };
        results.push(res);
    }

    KeychainBatchResponse {
        ok: true,
        results,
        error: None,
    }
}

fn batch_err(error: BrokerError) -> KeychainBatchResponse {
    KeychainBatchResponse {
        ok: false,
        results: Vec::new(),
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BrokerClient;
    use crate::unix_socket::UnixSocketTransport;
    use lpm_broker_protocol::{EnvironmentScope, HomeScope, OperationId};
    use lpm_env_companion::account::record_account;
    use lpm_env_companion::protection::PROTECTION_KIND;

    fn test_home() -> HomeScope {
        HomeScope {
            home_digest: "b".repeat(64),
            credential_scope: None,
        }
    }

    fn test_client(agent: &FakeBrokerAgent) -> BrokerClient {
        BrokerClient::with_transport(
            Box::new(UnixSocketTransport::new(agent.socket_path().to_path_buf())),
            "0.90.0",
        )
        .with_hello_timeouts(Duration::from_millis(250), Duration::from_millis(500))
    }

    #[test]
    fn batched_reads_project_values_to_window_class_in_one_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = FakeAgentState::default();
        state.insert_item(
            "proj-1",
            br#"{"environments":{"default":{"DEV":"1"},"production":{"PROD":"secret"}}}"#.to_vec(),
            KeychainAccessClass::RequireApproval,
        );
        state.insert_item(
            record_account("overrides", "proj-1", None),
            b"ov-bytes".to_vec(),
            KeychainAccessClass::RequireApproval,
        );
        state.approved_classes.insert(
            "proj-1".to_owned(),
            BTreeSet::from([EnvironmentClass::Development]),
        );

        let agent = FakeBrokerAgent::start(dir.path().join("broker.sock"), state).unwrap();
        let mut client = test_client(&agent);

        let req = KeychainBatchRequest {
            home: test_home(),
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![
                TypedKeychainOp::ReadData {
                    account: "proj-1".to_owned(),
                    include_access: true,
                    environments: EnvironmentScope::single("default"),
                },
                TypedKeychainOp::ReadData {
                    account: record_account("overrides", "proj-1", None),
                    include_access: true,
                    environments: EnvironmentScope::single("default"),
                },
            ],
        };
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            values_require_approval: true,
            ..Default::default()
        };
        let resp = client.execute_batch(&req, &ctx).expect("batch succeeded");
        assert_eq!(resp.results.len(), 2);
        let TypedKeychainResult::Data {
            data: Some(values_bytes),
            access: Some(KeychainAccessClass::RequireApproval),
            projected,
            ..
        } = &resp.results[0]
        else {
            panic!("expected projected values data");
        };
        assert!(*projected, "omitting production must set projected = true");
        let values_str = std::str::from_utf8(values_bytes).unwrap();
        assert!(values_str.contains("DEV"));
        assert!(
            !values_str.contains("secret"),
            "production secrets must not leak into a development window"
        );
        assert_eq!(agent.state().lock().unwrap().batch_count, 1);
    }

    #[test]
    fn stall_after_write_returns_terminal_unknown_outcome_without_duplicate_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = FakeAgentState {
            fault: FakeAgentFault::StallAfterWrite(Duration::from_millis(250)),
            ..Default::default()
        };
        state.insert_item(
            "proj-1",
            br#"{"environments":{}}"#.to_vec(),
            KeychainAccessClass::Automatic,
        );
        let agent = FakeBrokerAgent::start(dir.path().join("stall.sock"), state).unwrap();
        let mut client = test_client(&agent).with_request_timeout(Duration::from_millis(60));

        let req = KeychainBatchRequest {
            home: test_home(),
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-stall-1").unwrap(),
                account: "proj-1".to_owned(),
                data: Zeroizing::new(br#"{"environments":{"default":{"K":"V"}}}"#.to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
        };
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };
        let err = client
            .execute_batch(&req, &ctx)
            .expect_err("stall past timeout returns unknown outcome");
        assert_eq!(err.code, BrokerErrorCode::HelperUnresponsive);
        assert!(err.outcome_unknown);
        assert!(!err.allows_direct_fallback());
        assert_eq!(agent.state().lock().unwrap().batch_count, 1);
    }

    #[test]
    fn projected_read_reports_cross_class_tainted_keys_without_leaking_prod_values() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = FakeAgentState::default();
        state.insert_item(
            "proj-taint",
            br#"{"environments":{"default":{"PUBLIC_DEV":"prefix_prod_secret_98765_suffix"},"production":{"PROD_API":"prod_secret_98765"}}}"#.to_vec(),
            KeychainAccessClass::RequireApproval,
        );
        state.approved_classes.insert(
            "proj-taint".to_owned(),
            BTreeSet::from([EnvironmentClass::Development]),
        );
        let agent = FakeBrokerAgent::start(dir.path().join("taint.sock"), state).unwrap();
        let mut client = test_client(&agent);

        let req = KeychainBatchRequest {
            home: test_home(),
            vault_id: "proj-taint".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::ReadData {
                account: "proj-taint".to_owned(),
                include_access: true,
                environments: EnvironmentScope::single("default"),
            }],
        };
        let ctx = AccountScopeContext {
            vault_id: "proj-taint".to_owned(),
            values_require_approval: true,
            ..Default::default()
        };
        let resp = client.execute_batch(&req, &ctx).expect("projected read");
        let TypedKeychainResult::Data {
            data: Some(bytes),
            projected,
            cross_class_tainted_keys,
            ..
        } = &resp.results[0]
        else {
            panic!("expected Data result");
        };
        assert!(*projected);
        assert!(
            !std::str::from_utf8(bytes).unwrap().contains("PROD_API"),
            "excluded production environment must not appear in blob"
        );
        assert_eq!(
            cross_class_tainted_keys,
            &vec![("default".to_owned(), "PUBLIC_DEV".to_owned())]
        );
    }

    #[test]
    fn connection_interrupt_retries_once_with_same_operation_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = FakeAgentState {
            fault: FakeAgentFault::InterruptBatchOnce,
            ..Default::default()
        };
        state.insert_item(
            "proj-1",
            br#"{"environments":{}}"#.to_vec(),
            KeychainAccessClass::Automatic,
        );
        let agent = FakeBrokerAgent::start(dir.path().join("broker.sock"), state).unwrap();
        let mut client = test_client(&agent);

        let req = KeychainBatchRequest {
            home: test_home(),
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-retry-1").unwrap(),
                account: "proj-1".to_owned(),
                data: Zeroizing::new(br#"{"environments":{"default":{"K":"V"}}}"#.to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
        };
        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };
        let resp = client
            .execute_batch(&req, &ctx)
            .expect("retry after interrupt succeeds");
        assert_eq!(
            resp.results[0],
            TypedKeychainResult::Written { applied: true }
        );
        let state_arc = agent.state();
        let st = state_arc.lock().unwrap();
        assert_eq!(st.hello_count, 2, "must re-verify hello after interrupt");
        assert!(st.applied_operation_ids.contains("op-retry-1"));
    }

    #[test]
    fn locked_screen_mode_serves_cached_reads_and_refuses_writes_fast() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = FakeAgentState {
            screen_locked: true,
            ..Default::default()
        };
        state.cache_for_locked_screen(
            "proj-1",
            br#"{"environments":{"default":{"DEV":"cached"}}}"#.to_vec(),
            KeychainAccessClass::Automatic,
        );
        let agent = FakeBrokerAgent::start(dir.path().join("broker.sock"), state).unwrap();
        let mut client = test_client(&agent);

        let ctx = AccountScopeContext {
            vault_id: "proj-1".to_owned(),
            ..Default::default()
        };
        let read_req = KeychainBatchRequest {
            home: test_home(),
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::LockedScreenCacheOnly,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::ReadData {
                account: "proj-1".to_owned(),
                include_access: true,
                environments: EnvironmentScope::single("default"),
            }],
        };
        let resp = client
            .execute_batch(&read_req, &ctx)
            .expect("locked-screen cache serves read");
        assert!(matches!(
            &resp.results[0],
            TypedKeychainResult::Data { data: Some(d), .. } if std::str::from_utf8(d).unwrap().contains("cached")
        ));

        let write_req = KeychainBatchRequest {
            mode: RequestMode::LockedScreenCacheOnly,
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-locked-write").unwrap(),
                account: "proj-1".to_owned(),
                data: Zeroizing::new(b"{}".to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
            ..read_req
        };
        let err = client
            .execute_batch(&write_req, &ctx)
            .expect_err("write while locked must fail fast");
        assert_eq!(err.code, BrokerErrorCode::MacLocked);
    }

    #[test]
    fn hello_failures_and_notices_are_classified_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let state = FakeAgentState {
            fault: FakeAgentFault::HangHello(Duration::from_secs(5)),
            ..Default::default()
        };
        let agent = FakeBrokerAgent::start(dir.path().join("hang.sock"), state).unwrap();
        let mut client = test_client(&agent);
        let err = client.ensure_hello().expect_err("timeout");
        assert_eq!(err.code, BrokerErrorCode::HelperUnresponsive);

        let state_refused = FakeAgentState {
            fault: FakeAgentFault::SessionRefused("SSH session refused".to_owned()),
            ..Default::default()
        };
        let agent2 = FakeBrokerAgent::start(dir.path().join("ssh.sock"), state_refused).unwrap();
        let mut client2 = test_client(&agent2);
        let err2 = client2.ensure_hello().expect_err("session refused");
        assert_eq!(err2.code, BrokerErrorCode::SessionRefused);
        assert!(err2.message.contains("SSH"));

        // Notices and pre-flight forbidden op refusal.
        let agent3 =
            FakeBrokerAgent::start(dir.path().join("ok.sock"), FakeAgentState::default()).unwrap();
        let mut client3 = test_client(&agent3);
        client3.send_notice_nonblocking(&NoticeRequest::ProjectInUse {
            home: test_home(),
            vault_id: "proj-1".to_owned(),
            environments: EnvironmentScope::single("default"),
        });
        assert_eq!(agent3.state().lock().unwrap().notices.len(), 1);

        let forbidden = KeychainBatchRequest {
            home: test_home(),
            vault_id: "proj-1".to_owned(),
            mode: RequestMode::Normal,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Delete {
                operation_id: OperationId::new("op-del-prot").unwrap(),
                account: record_account(PROTECTION_KIND, "proj-1", None),
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
        };
        let err3 = client3
            .execute_batch(
                &forbidden,
                &AccountScopeContext {
                    vault_id: "proj-1".to_owned(),
                    ..Default::default()
                },
            )
            .expect_err("forbidden delete rejected pre-flight");
        assert_eq!(err3.code, BrokerErrorCode::OperationForbidden);
        assert_eq!(
            agent3.state().lock().unwrap().batch_count,
            0,
            "pre-flight policy violation must never hit the wire"
        );
    }
}
