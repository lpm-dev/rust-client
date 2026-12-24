//! Level-3 credential broker session runtime for CLI launchers.
//!
//! Coordinates opening, renewing, resuming (PostgreSQL only), and closing
//! Level-3 sessions with LPM Vault Agent, materializing per-run `0700` proxy
//! artifacts (cached base CA bundle + ephemeral session CA + Node preload),
//! constructing trusted proxy/CA/stand-in environment variables, registering
//! ephemeral session tokens for output masking (`[lpm-session]`), and emitting
//! non-secret startup banners and base-URL warnings.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lpm_broker_client::BrokerClient;
use lpm_broker_protocol::{
    BrokerError, BrokerErrorCode, CloseSessionRequest, OpenSessionRequest, OpenedSession,
    RenewSessionRequest, RequestMode, SessionId, SessionStatusRequest,
};
use lpm_common::sanitize_terminal_inline;
use lpm_common::secret_mask::SecretInput;
use lpm_common::{
    ENV_BROKER_APPROVAL_CANCELLED, ENV_BROKER_APPROVAL_DECLINED, ENV_BROKER_APPROVAL_UNAVAILABLE,
    ENV_BROKER_CLIENT_UNSUPPORTED, ENV_BROKER_CREDENTIAL_HELD, ENV_BROKER_HELPER_IMPOSTOR,
    ENV_BROKER_HELPER_INCOMPATIBLE, ENV_BROKER_HELPER_OFF, ENV_BROKER_HELPER_UNRESPONSIVE,
    ENV_BROKER_LOCAL_NETWORK_DENIED, ENV_BROKER_MAC_LOCKED, ENV_BROKER_OPERATION_FORBIDDEN,
    ENV_BROKER_PORTS_EXHAUSTED, ENV_BROKER_RELAY_THROTTLED, ENV_BROKER_RELAY_UNAVAILABLE,
    ENV_BROKER_RESTART_REQUIRED, ENV_BROKER_SANDBOX_DETECTED, ENV_BROKER_SCOPE_DENIED,
    ENV_BROKER_SESSION_ENDED, ENV_BROKER_SESSION_NOT_FOUND, ENV_BROKER_SESSION_REFUSED, LpmError,
};
use lpm_vault::PgConnectionMode;
use rand::Rng as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// Embedded Node.js startup proxy preload script (builtins only, <= 5 ms).
pub fn broker_preload_script() -> &'static str {
    static SCRIPT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SCRIPT.get_or_init(|| {
        use std::io::Read as _;
        const GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/broker_preload.cjs.gz"));
        let mut out = String::new();
        flate2::read::GzDecoder::new(GZ)
            .read_to_string(&mut out)
            .expect("embedded broker_preload.cjs.gz must decompress cleanly");
        out
    })
}

/// Base-CA bundle cache format version (bump if composition changes).
const BASE_CA_CACHE_VERSION: u32 = 3;
/// Replacing CA bundle env variables (must receive a full root bundle + session CA).
const REPLACING_CA_ENV_VARS: [&str; 4] = [
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];
/// Additive CA bundle env variables (parent extra CA + session CA).
const ADDITIVE_CA_ENV_VARS: [&str; 2] = ["NODE_EXTRA_CA_CERTS", "DENO_CERT"];
/// Maximum size of a parent-supplied CA file we will copy into the per-run bundle.
const MAX_PARENT_CA_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Default maximum sleep between lease renewals.
const MAX_RENEW_INTERVAL: Duration = Duration::from_secs(30);
/// Minimum sleep between lease renewals (allows fast renewal in short-lived tests).
const MIN_RENEW_INTERVAL: Duration = Duration::from_millis(200);
/// Short non-interactive RPC timeout for lease renewal and status probes.
const RENEW_RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Short non-interactive RPC timeout for session close on shutdown.
const CLOSE_RPC_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum time to wait for a previously bound PG port to stop listening before resuming.
const PG_RESUME_PORT_QUIET_WAIT: Duration = Duration::from_secs(2);
/// Maximum byte length of a sanitized `command_label` sent to the Agent.
const MAX_SAFE_COMMAND_LABEL_BYTES: usize = 128;
/// Consecutive transient renewal failures tolerated before declaring restart/failure.
const MAX_TRANSIENT_RENEW_FAILURES: u32 = 3;

/// How a command interacts with Level-3 brokered credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BrokerPolicy {
    /// Open a live Level-3 session when the project environment has brokered
    /// bindings (all execution launchers: `run`, `dev`, `exec`, `test`, tasks,
    /// orchestrator services).
    #[default]
    Open,
    /// Omit brokered credentials (e.g. `env print`, `env export`, `env get`).
    Omit,
}

/// Process-scoped cache key so parallel workspace tasks in the same checkout
/// targeting the same vault, environment, binding subset, and local-domain set
/// share one session and port allocation until the last task exits, while
/// distinct git worktrees remain isolated.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SharedSessionKey {
    worktree_root: PathBuf,
    vault_id: String,
    environment: String,
    binding_ids: Option<Vec<String>>,
    local_domains: Vec<String>,
    endpoint_key: Option<String>,
}

fn broker_worktree_scope_root(canonical_project_dir: &Path) -> PathBuf {
    const MAX_ANCESTORS: usize = 64;
    let home = lpm_common::npm_home_dir().map(|h| h.canonicalize().unwrap_or(h));
    for (depth, ancestor) in canonical_project_dir.ancestors().enumerate() {
        if depth >= MAX_ANCESTORS {
            // Fail closed if depth exceeds the ancestor limit so a nested
            // `.git` marker beyond the cap cannot fall back to an outer
            // workspace root.
            return canonical_project_dir.to_path_buf();
        }
        if let Some(ref home_dir) = home
            && ancestor == home_dir.as_path()
            && canonical_project_dir != *home_dir
        {
            break;
        }
        if std::fs::symlink_metadata(ancestor.join(".git")).is_ok() {
            return ancestor.to_path_buf();
        }
    }
    if let Ok(Some(ws_root)) = lpm_workspace::find_workspace_root(canonical_project_dir) {
        let ws_canon = ws_root.canonicalize().unwrap_or(ws_root);
        let crosses_home = home.as_ref().is_some_and(|home_dir| {
            canonical_project_dir.starts_with(home_dir)
                && canonical_project_dir != *home_dir
                && (ws_canon == *home_dir || !ws_canon.starts_with(home_dir))
        });
        if !crosses_home {
            return ws_canon;
        }
    }
    canonical_project_dir.to_path_buf()
}

#[derive(Clone)]
enum SharedOpenError {
    EnvBroker {
        code: &'static str,
        message: String,
        key: Option<String>,
        stage: Option<String>,
        target: Option<String>,
        retry_after_secs: Option<u64>,
    },
    Other(String),
}

impl SharedOpenError {
    fn from_error(err: &LpmError) -> Self {
        match err {
            LpmError::EnvBroker(ctx) => Self::EnvBroker {
                code: ctx.code,
                message: ctx.message.clone(),
                key: ctx.key.clone(),
                stage: ctx.stage.clone(),
                target: ctx.target.clone(),
                retry_after_secs: ctx.retry_after_secs,
            },
            other => Self::Other(other.to_string()),
        }
    }

    fn to_lpm_error(&self) -> LpmError {
        match self {
            Self::EnvBroker {
                code,
                message,
                key,
                stage,
                target,
                retry_after_secs,
            } => LpmError::env_broker(
                code,
                message.clone(),
                key.clone(),
                stage.clone(),
                target.clone(),
                *retry_after_secs,
            ),
            Self::Other(msg) => LpmError::env_broker(
                ENV_BROKER_RELAY_UNAVAILABLE,
                msg.clone(),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            ),
        }
    }
}

#[derive(Clone)]
enum SharedOpenOutcome {
    Live(Arc<BrokerSessionInner>),
    Failed(SharedOpenError),
}

struct SharedInFlightSlot {
    state: Mutex<Option<SharedOpenOutcome>>,
    cvar: Condvar,
}

impl SharedInFlightSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            cvar: Condvar::new(),
        }
    }

    fn finish(&self, outcome: SharedOpenOutcome) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(outcome);
        self.cvar.notify_all();
    }

    fn wait(&self) -> SharedOpenOutcome {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(outcome) = guard.as_ref() {
                return outcome.clone();
            }
            guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

enum SharedSessionEntry {
    InFlight(Arc<SharedInFlightSlot>),
    Live(Weak<BrokerSessionInner>),
}

/// RAII guard that transitions an `InFlight` placeholder in `SHARED_SESSIONS`
/// to either `Live` (on success) or removes it while publishing the error to
/// all waiters in the same concurrent wave so failures never trigger duplicate
/// prompts or sequential retries.
struct SharedOpenGuard {
    key: SharedSessionKey,
    slot: Arc<SharedInFlightSlot>,
    committed: bool,
}

impl SharedOpenGuard {
    fn commit_live(mut self, inner: &Arc<BrokerSessionInner>) {
        {
            let mut shared = SHARED_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
            shared.insert(
                self.key.clone(),
                SharedSessionEntry::Live(Arc::downgrade(inner)),
            );
        }
        self.committed = true;
        self.slot.finish(SharedOpenOutcome::Live(Arc::clone(inner)));
    }

    fn commit_error(mut self, err: &LpmError) {
        self.remove_in_flight_entry();
        self.committed = true;
        self.slot
            .finish(SharedOpenOutcome::Failed(SharedOpenError::from_error(err)));
    }

    fn remove_in_flight_entry(&self) {
        let mut shared = SHARED_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(SharedSessionEntry::InFlight(existing)) = shared.get(&self.key)
            && Arc::ptr_eq(existing, &self.slot)
        {
            shared.remove(&self.key);
        }
    }
}

impl Drop for SharedOpenGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.remove_in_flight_entry();
            self.slot
                .finish(SharedOpenOutcome::Failed(SharedOpenError::Other(
                    "broker session open aborted unexpectedly".to_owned(),
                )));
        }
    }
}

static ACTIVE_SESSIONS: LazyLock<Mutex<Vec<Weak<BrokerSessionInner>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

static SHARED_SESSIONS: LazyLock<Mutex<HashMap<SharedSessionKey, SharedSessionEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static WEBPKI_ROOTS_DIGEST: LazyLock<String> = LazyLock::new(|| {
    let mut hasher = Sha256::new();
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        hasher.update((cert.as_ref().len() as u32).to_le_bytes());
        hasher.update(cert.as_ref());
    }
    hex::encode(hasher.finalize())
});

/// Closes every active Level-3 broker session registered in this process and
/// deletes their per-run `0700` directories.
pub fn close_all_active_sessions(cancel_queries: bool) {
    {
        let mut shared = SHARED_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
        shared.retain(|_, entry| matches!(entry, SharedSessionEntry::InFlight(_)));
    }
    let sessions: Vec<Arc<BrokerSessionInner>> = {
        let Ok(mut guard) = ACTIVE_SESSIONS.lock() else {
            return;
        };
        guard.retain(|w| w.strong_count() > 0);
        guard.iter().filter_map(Weak::upgrade).collect()
    };
    for session in sessions {
        session.close_now(cancel_queries);
    }
}

/// RAII handle keeping a Level-3 broker session alive across `ChildEnv` drops
/// until the launched command or dev orchestrator exits.
#[derive(Clone)]
pub struct ActiveBrokerSession {
    inner: Arc<BrokerSessionInner>,
}

impl std::fmt::Debug for ActiveBrokerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveBrokerSession")
            .field("session_id", &self.current_session_id())
            .field("has_http_proxy", &self.inner.had_https)
            .finish()
    }
}

impl ActiveBrokerSession {
    /// Returns the currently active `SessionId` (updated transparently after a
    /// PostgreSQL-only resume across an Agent restart).
    pub fn current_session_id(&self) -> SessionId {
        self.inner
            .session_id
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
    }

    /// Returns the per-run `0700` directory path if HTTPS artifacts were materialized.
    pub fn run_dir(&self) -> Option<&Path> {
        self.inner.run_dir.as_deref()
    }

    /// Returns the initial [`OpenedSession`] metadata.
    pub fn opened(&self) -> &OpenedSession {
        &self.inner.initial_opened
    }

    /// Explicitly closes the session now (idempotent).
    pub fn close(&self, cancel_queries: bool) {
        self.inner.close_now(cancel_queries);
    }
}

struct BrokerSessionInner {
    initial_opened: OpenedSession,
    session_id: Mutex<SessionId>,
    expires_at_ms: AtomicU64,
    resume_base: OpenSessionRequest,
    pg_ports: BTreeMap<String, u16>,
    pg_tokens: BTreeMap<String, Zeroizing<String>>,
    had_https: bool,
    run_dir: Option<PathBuf>,
    preload_path: Option<PathBuf>,
    base_trusted_env: Vec<(String, String)>,
    session_token_inputs: Vec<SecretInput>,
    shared_key: Option<SharedSessionKey>,
    closed: AtomicBool,
    resume_in_flight: AtomicBool,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    renew_thread: Mutex<Option<JoinHandle<()>>>,
}

impl BrokerSessionInner {
    fn close_now(&self, cancel_queries: bool) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(key) = &self.shared_key {
            let mut shared = SHARED_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
            let matches_self = match shared.get(key) {
                Some(SharedSessionEntry::Live(weak)) => weak
                    .upgrade()
                    .is_none_or(|arc| std::ptr::eq(Arc::as_ptr(&arc), self)),
                _ => false,
            };
            if matches_self {
                shared.remove(key);
            }
        }
        {
            let (lock, cvar) = &*self.stop_signal;
            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            cvar.notify_all();
        }

        // Send CloseSession with a short non-interactive timeout and remove
        // the per-run 0700 directory BEFORE joining the renewal thread so
        // shutdown never stalls behind an in-flight renewal RPC.
        let sid = self
            .session_id
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone());
        let mut client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"))
            .with_request_timeout(CLOSE_RPC_TIMEOUT);
        let _ = client.close_session(&CloseSessionRequest {
            session_id: sid,
            cancel_queries,
        });
        if let Some(dir) = &self.run_dir {
            let _ = fs::remove_dir_all(dir);
        }

        // Skip blocking join during forced/error shutdown or while a 120 s
        // interactive PG resume approval open is in flight; `attempt_pg_resume`
        // closes any late-returned session itself when `self.closed` is set.
        if !cancel_queries
            && !self.resume_in_flight.load(Ordering::SeqCst)
            && let Ok(mut handle_slot) = self.renew_thread.lock()
            && let Some(handle) = handle_slot.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }

    fn trusted_env_for_caller(
        &self,
        existing_trusted_node_options: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut out = self.base_trusted_env.clone();
        if let Some(preload_path) = &self.preload_path {
            out.push((
                "NODE_OPTIONS".to_owned(),
                merge_trusted_node_options(existing_trusted_node_options, preload_path),
            ));
        }
        out
    }
}

impl Drop for BrokerSessionInner {
    fn drop(&mut self) {
        self.close_now(false);
    }
}

/// Prepared Level-3 session environment, masking tokens, banners, and RAII guard.
pub struct BrokerSessionSetup {
    pub session: ActiveBrokerSession,
    pub trusted_env: Vec<(String, String)>,
    pub session_token_inputs: Vec<SecretInput>,
    pub banners: Vec<String>,
}

/// Sanitizes a short display label for `OpenSessionRequest.command_label` so
/// raw script bodies (which may exceed 256 bytes, contain newlines, or carry
/// literal tokens) are never sent to LPM Vault Agent or the Vault UI.
pub fn sanitize_command_label(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in raw.chars() {
        if lpm_broker_protocol::is_disallowed_ui_char(ch) || ch.is_whitespace() {
            if !out.is_empty() && !prev_ws {
                if out.len() >= MAX_SAFE_COMMAND_LABEL_BYTES {
                    break;
                }
                out.push(' ');
                prev_ws = true;
            }
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_SAFE_COMMAND_LABEL_BYTES {
            break;
        }
        out.push(ch);
        prev_ws = false;
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Combined RAII guard held by every command/script/dev launcher for the full
/// child process lifetime, keeping the broker session open, ephemeral session
/// tokens masked as `[lpm-session]`, and trusted broker env vars available for
/// `validate_child_env_with_trusted`.
pub struct BrokerRuntimeGuard {
    session: Option<ActiveBrokerSession>,
    _token_mask_guard: lpm_common::secret_mask::ActiveMaskGuard,
    trusted_env: Vec<(String, String)>,
}

impl BrokerRuntimeGuard {
    pub fn inactive(existing_trusted: &[(String, String)]) -> Self {
        Self {
            session: None,
            _token_mask_guard: lpm_common::secret_mask::ActiveMaskGuard::inactive(),
            trusted_env: existing_trusted.to_vec(),
        }
    }

    #[inline]
    pub fn trusted_env(&self) -> &[(String, String)] {
        &self.trusted_env
    }

    #[inline]
    pub fn session(&self) -> Option<&ActiveBrokerSession> {
        self.session.as_ref()
    }

    /// Opens (or reuses an active process-shared) Level-3 broker session when
    /// needed, activates `[lpm-session]` output masking for its ephemeral
    /// tokens, prints startup banners, and merges its trusted env vars with
    /// `existing_trusted`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_for_layers(
        project_dir: &Path,
        environment: &str,
        values_environment: &str,
        vault_id_hint: Option<&str>,
        brokered: &lpm_vault::EffectiveBrokered,
        allowed_binding_ids: Option<&[String]>,
        command_label: Option<&str>,
        banner_command_hint: Option<&str>,
        local_domains: &[String],
        existing_trusted: &[(String, String)],
        child_vars_for_warnings: &HashMap<String, String>,
        policy: BrokerPolicy,
    ) -> Result<Self, LpmError> {
        let existing_node_options = existing_trusted
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case("NODE_OPTIONS"))
            .map(|(_, v)| v.as_str());

        let Some(setup) = open_broker_session_if_needed(
            project_dir,
            environment,
            values_environment,
            vault_id_hint,
            brokered,
            allowed_binding_ids,
            command_label,
            banner_command_hint,
            local_domains,
            existing_node_options,
            child_vars_for_warnings,
            policy,
        )?
        else {
            return Ok(Self::inactive(existing_trusted));
        };

        let token_mask_guard = if setup.session_token_inputs.is_empty() {
            lpm_common::secret_mask::ActiveMaskGuard::inactive()
        } else {
            let patterns = lpm_common::secret_mask::PatternSet::build(&setup.session_token_inputs);
            lpm_common::secret_mask::activate_for_session(patterns)
        };

        print_broker_banners(&setup.banners);

        let broker_sets_node_options = setup
            .trusted_env
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("NODE_OPTIONS"));
        let mut merged = Vec::with_capacity(existing_trusted.len() + setup.trusted_env.len());
        for (k, v) in existing_trusted {
            if broker_sets_node_options && k.eq_ignore_ascii_case("NODE_OPTIONS") {
                continue;
            }
            merged.push((k.clone(), v.clone()));
        }
        merged.extend(setup.trusted_env);

        Ok(Self {
            session: Some(setup.session),
            _token_mask_guard: token_mask_guard,
            trusted_env: merged,
        })
    }
}

/// Opens (or reuses a live process-scoped) Level-3 broker session when
/// `policy == BrokerPolicy::Open` and the project's effective brokered mirror
/// has active bindings for `environment` (or fails closed when
/// `EffectiveBrokered::FailClosed`).
#[allow(clippy::too_many_arguments)]
pub fn open_broker_session_if_needed(
    project_dir: &Path,
    environment: &str,
    values_environment: &str,
    vault_id_hint: Option<&str>,
    brokered: &lpm_vault::EffectiveBrokered,
    allowed_binding_ids: Option<&[String]>,
    command_label: Option<&str>,
    banner_command_hint: Option<&str>,
    local_domains: &[String],
    existing_trusted_node_options: Option<&str>,
    child_vars_for_warnings: &HashMap<String, String>,
    policy: BrokerPolicy,
) -> Result<Option<BrokerSessionSetup>, LpmError> {
    if policy != BrokerPolicy::Open {
        return Ok(None);
    }

    match brokered {
        lpm_vault::EffectiveBrokered::None => return Ok(None),
        lpm_vault::EffectiveBrokered::FailClosed { reason } => {
            return Err(LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                format!("brokered credentials could not be verified ({reason}); refusing to run"),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            ));
        }
        lpm_vault::EffectiveBrokered::Mirror(mirror) => {
            let has_for_env = mirror
                .0
                .get(environment)
                .is_some_and(|entries| !entries.is_empty())
                || (values_environment != environment
                    && mirror
                        .0
                        .get(values_environment)
                        .is_some_and(|entries| !entries.is_empty()));
            if !has_for_env {
                return Ok(None);
            }
            if allowed_binding_ids.is_some_and(|ids| ids.is_empty()) {
                return Ok(None);
            }
        }
    }

    let vault_id = match vault_id_hint {
        Some(id) if !id.is_empty() => id.to_owned(),
        _ => lpm_vault::linked_vault_id(project_dir)
            .map_err(|err| {
                LpmError::env_broker(
                    ENV_BROKER_SCOPE_DENIED,
                    format!("failed to resolve linked vault for brokered session: {err}"),
                    None,
                    Some("broker_session".to_owned()),
                    None,
                    None,
                )
            })?
            .ok_or_else(|| {
                LpmError::env_broker(
                    ENV_BROKER_SCOPE_DENIED,
                    "project has brokered credentials but no linked vault ID".to_owned(),
                    None,
                    Some("broker_session".to_owned()),
                    None,
                    None,
                )
            })?,
    };

    let effective_env = if brokered_env_present(brokered, environment) {
        environment
    } else {
        values_environment
    };

    let normalized_binding_ids: Option<Vec<String>> = allowed_binding_ids.map(|ids| {
        let mut sorted: Vec<String> = ids.to_vec();
        sorted.sort();
        sorted.dedup();
        sorted
    });
    let mut normalized_domains: Vec<String> = local_domains
        .iter()
        .map(|d| normalize_host_for_match(d))
        .filter(|d| !d.is_empty())
        .collect();
    normalized_domains.sort();
    normalized_domains.dedup();

    let canonical_project_root = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    let worktree_scope_root = broker_worktree_scope_root(&canonical_project_root);
    let shared_key = SharedSessionKey {
        worktree_root: worktree_scope_root.clone(),
        vault_id: vault_id.clone(),
        environment: effective_env.to_owned(),
        binding_ids: normalized_binding_ids.clone(),
        local_domains: normalized_domains.clone(),
        endpoint_key: lpm_broker_client::active_endpoint_cache_key(),
    };

    let mirror_entries = match brokered {
        lpm_vault::EffectiveBrokered::Mirror(mirror) => mirror.0.get(effective_env),
        _ => None,
    };

    // Single-flight lookup/claim on `SHARED_SESSIONS` so concurrent parallel
    // workspace tasks for the same `(vault, env, bindings)` share ONE open RPC,
    // ONE approval prompt, ONE port allocation, and ONE error outcome on failure.
    let in_flight_guard = loop {
        let wait_slot = {
            let mut shared = SHARED_SESSIONS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            shared.retain(|_, entry| match entry {
                SharedSessionEntry::InFlight(_) => true,
                SharedSessionEntry::Live(w) => w.strong_count() > 0,
            });
            match shared.get(&shared_key) {
                Some(SharedSessionEntry::Live(weak)) => {
                    if let Some(existing) = weak.upgrade()
                        && !existing.closed.load(Ordering::SeqCst)
                    {
                        let trusted_env =
                            existing.trusted_env_for_caller(existing_trusted_node_options);
                        let session_token_inputs = existing.session_token_inputs.clone();
                        let banners = collect_broker_banners(
                            &existing.initial_opened,
                            mirror_entries,
                            child_vars_for_warnings,
                            banner_command_hint,
                        );
                        return Ok(Some(BrokerSessionSetup {
                            session: ActiveBrokerSession { inner: existing },
                            trusted_env,
                            session_token_inputs,
                            banners,
                        }));
                    }
                    let slot = Arc::new(SharedInFlightSlot::new());
                    shared.insert(
                        shared_key.clone(),
                        SharedSessionEntry::InFlight(Arc::clone(&slot)),
                    );
                    break SharedOpenGuard {
                        key: shared_key.clone(),
                        slot,
                        committed: false,
                    };
                }
                Some(SharedSessionEntry::InFlight(slot)) => Some(Arc::clone(slot)),
                None => {
                    let slot = Arc::new(SharedInFlightSlot::new());
                    shared.insert(
                        shared_key.clone(),
                        SharedSessionEntry::InFlight(Arc::clone(&slot)),
                    );
                    break SharedOpenGuard {
                        key: shared_key.clone(),
                        slot,
                        committed: false,
                    };
                }
            }
        };
        if let Some(slot) = wait_slot {
            match slot.wait() {
                SharedOpenOutcome::Live(existing) => {
                    if !existing.closed.load(Ordering::SeqCst) {
                        let trusted_env =
                            existing.trusted_env_for_caller(existing_trusted_node_options);
                        let session_token_inputs = existing.session_token_inputs.clone();
                        let banners = collect_broker_banners(
                            &existing.initial_opened,
                            mirror_entries,
                            child_vars_for_warnings,
                            banner_command_hint,
                        );
                        return Ok(Some(BrokerSessionSetup {
                            session: ActiveBrokerSession { inner: existing },
                            trusted_env,
                            session_token_inputs,
                            banners,
                        }));
                    }
                }
                SharedOpenOutcome::Failed(shared_err) => {
                    return Err(shared_err.to_lpm_error());
                }
            }
        }
    };

    let open_result: Result<BrokerSessionSetup, LpmError> = (|| {
        let home = lpm_vault::home_scope_for_current_process().map_err(|err| {
            LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                err,
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            )
        })?;

        let safe_label = command_label.and_then(sanitize_command_label);
        let base_request = OpenSessionRequest {
            home,
            vault_id,
            environment: effective_env.to_owned(),
            project_root: Some(worktree_scope_root.to_string_lossy().into_owned()),
            command_label: safe_label,
            binding_ids: normalized_binding_ids,
            requested_lifetime_secs: None,
            resume_ports: BTreeMap::new(),
            resume_pg_tokens: BTreeMap::new(),
            resume_session_id: None,
            resume_had_https: false,
            mode: RequestMode::Normal,
        };

        let mut client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"));
        let opened = open_session_with_locked_screen_fallback(&mut client, &base_request)?;
        let opened_sid = opened.session_id.clone();

        let parent_env: HashMap<String, String> = if opened.http_proxy.is_some() {
            std::env::vars().collect()
        } else {
            HashMap::new()
        };
        let setup_res = broker_cache_root().and_then(|cache_root| {
            materialize_broker_session_setup_inner(
                opened,
                base_request,
                &cache_root,
                mirror_entries,
                banner_command_hint,
                &normalized_domains,
                existing_trusted_node_options,
                &parent_env,
                child_vars_for_warnings,
                Some(shared_key),
            )
        });
        if setup_res.is_err() {
            let mut cleanup_client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"))
                .with_request_timeout(CLOSE_RPC_TIMEOUT);
            let _ = cleanup_client.close_session(&CloseSessionRequest {
                session_id: opened_sid,
                cancel_queries: true,
            });
        }
        setup_res
    })();

    match open_result {
        Ok(setup) => {
            in_flight_guard.commit_live(&setup.session.inner);
            Ok(Some(setup))
        }
        Err(err) => {
            in_flight_guard.commit_error(&err);
            Err(err)
        }
    }
}

fn brokered_env_present(brokered: &lpm_vault::EffectiveBrokered, env: &str) -> bool {
    match brokered {
        lpm_vault::EffectiveBrokered::Mirror(mirror) => {
            mirror.0.get(env).is_some_and(|m| !m.is_empty())
        }
        _ => false,
    }
}

fn open_session_with_locked_screen_fallback(
    client: &mut BrokerClient,
    request: &OpenSessionRequest,
) -> Result<OpenedSession, LpmError> {
    let first = client.open_session(request);
    let reply = match first {
        Ok(resp) if resp.ok => resp,
        Ok(resp) => {
            let err = resp.error.unwrap_or_else(|| {
                BrokerError::new(
                    BrokerErrorCode::RelayUnavailable,
                    "LPM Vault helper refused session open without an error detail",
                )
            });
            if err.code == BrokerErrorCode::MacLocked {
                let mut locked_req = request.clone();
                locked_req.mode = RequestMode::LockedScreenCacheOnly;
                match client.open_session(&locked_req) {
                    Ok(r) if r.ok => r,
                    Ok(r) => {
                        return Err(map_broker_error(
                            r.error.unwrap_or(err),
                            Some(request.environment.clone()),
                        ));
                    }
                    Err(e) => return Err(map_broker_error(e, Some(request.environment.clone()))),
                }
            } else {
                return Err(map_broker_error(err, Some(request.environment.clone())));
            }
        }
        Err(err) if err.code == BrokerErrorCode::MacLocked => {
            let mut locked_req = request.clone();
            locked_req.mode = RequestMode::LockedScreenCacheOnly;
            match client.open_session(&locked_req) {
                Ok(r) if r.ok => r,
                Ok(r) => {
                    return Err(map_broker_error(
                        r.error.unwrap_or(err),
                        Some(request.environment.clone()),
                    ));
                }
                Err(e) => return Err(map_broker_error(e, Some(request.environment.clone()))),
            }
        }
        Err(err) => return Err(map_broker_error(err, Some(request.environment.clone()))),
    };

    reply.session.ok_or_else(|| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            "LPM Vault helper returned ok without an opened session".to_owned(),
            None,
            Some("broker_session".to_owned()),
            Some(request.environment.clone()),
            None,
        )
    })
}

/// Materializes trusted environment variables, per-run `0700` HTTPS files,
/// masking tokens, startup banners, and the background lease-renewal thread for
/// an already-opened [`OpenedSession`].
#[allow(clippy::too_many_arguments)]
fn materialize_broker_session_setup_inner(
    opened: OpenedSession,
    resume_base: OpenSessionRequest,
    cache_root: &Path,
    mirror_entries: Option<&BTreeMap<String, lpm_vault::BrokeredKeyEntry>>,
    banner_command_hint: Option<&str>,
    local_domains: &[String],
    existing_trusted_node_options: Option<&str>,
    parent_env: &HashMap<String, String>,
    child_vars_for_warnings: &HashMap<String, String>,
    shared_key: Option<SharedSessionKey>,
) -> Result<BrokerSessionSetup, LpmError> {
    let mut base_trusted_env: Vec<(String, String)> = Vec::new();
    let mut session_token_inputs: Vec<SecretInput> = Vec::new();
    let mut pg_ports: BTreeMap<String, u16> = BTreeMap::new();
    let mut pg_tokens: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();

    for pg in &opened.pg_grants {
        pg_ports.insert(pg.binding_id.clone(), pg.local_port);
        if !pg.session_token.is_empty() {
            pg_tokens.insert(pg.binding_id.clone(), pg.session_token.clone());
            session_token_inputs.push(SecretInput::session_token(
                pg.session_token.as_bytes().to_vec(),
            ));
        }
        for (k, v) in &pg.standin_env {
            base_trusted_env.push((k.clone(), v.as_str().to_owned()));
        }
    }

    let had_https = opened.http_proxy.is_some();
    let mut run_dir: Option<PathBuf> = None;
    let mut preload_path: Option<PathBuf> = None;

    if let Some(http) = &opened.http_proxy {
        if !http.proxy_token.is_empty() {
            session_token_inputs.push(SecretInput::session_token(
                http.proxy_token.as_bytes().to_vec(),
            ));
        }
        for (k, v) in &http.standins {
            base_trusted_env.push((k.clone(), v.clone()));
        }

        let dir = create_per_run_broker_dir(cache_root)?;
        let files = match write_session_https_files(
            &dir,
            cache_root,
            &http.root_cert_pem,
            opened.preload_enabled,
            parent_env,
        ) {
            Ok(files) => files,
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                return Err(err);
            }
        };

        let existing_session_proxy = env_lookup_ci(parent_env, lpm_http::LPM_SESSION_PROXY_ENV);
        let parent_https_proxy = env_lookup_ci(parent_env, "HTTPS_PROXY")
            .or_else(|| env_lookup_ci(parent_env, "https_proxy"));
        let lpm_session_proxy =
            compute_lpm_session_proxy_value(existing_session_proxy, parent_https_proxy);

        let parent_no_proxy =
            env_lookup_ci(parent_env, "NO_PROXY").or_else(|| env_lookup_ci(parent_env, "no_proxy"));
        let effective_no_proxy =
            build_effective_no_proxy_with_locals(parent_no_proxy, &http.bound_hosts, local_domains);

        base_trusted_env.push(("HTTPS_PROXY".to_owned(), http.proxy_url.as_str().to_owned()));
        base_trusted_env.push(("https_proxy".to_owned(), http.proxy_url.as_str().to_owned()));
        base_trusted_env.push(("NO_PROXY".to_owned(), effective_no_proxy.clone()));
        base_trusted_env.push(("no_proxy".to_owned(), effective_no_proxy));
        base_trusted_env.push((
            lpm_http::LPM_SESSION_PROXY_ENV.to_owned(),
            lpm_session_proxy,
        ));
        base_trusted_env.push(("NODE_USE_ENV_PROXY".to_owned(), "1".to_owned()));

        for (var, path) in files.ca_env_vars {
            base_trusted_env.push((var, path.to_string_lossy().into_owned()));
        }

        preload_path = files.preload_path;
        run_dir = Some(dir);
    }

    let banners = collect_broker_banners(
        &opened,
        mirror_entries,
        child_vars_for_warnings,
        banner_command_hint,
    );

    let initial_expires_at_ms = opened.expires_at_ms;
    let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
    let inner = Arc::new(BrokerSessionInner {
        session_id: Mutex::new(opened.session_id.clone()),
        expires_at_ms: AtomicU64::new(initial_expires_at_ms),
        initial_opened: opened,
        resume_base,
        pg_ports,
        pg_tokens,
        had_https,
        run_dir,
        preload_path,
        base_trusted_env,
        session_token_inputs: session_token_inputs.clone(),
        shared_key,
        closed: AtomicBool::new(false),
        resume_in_flight: AtomicBool::new(false),
        stop_signal: Arc::clone(&stop_signal),
        renew_thread: Mutex::new(None),
    });

    if let Ok(mut reg) = ACTIVE_SESSIONS.lock() {
        reg.retain(|w| w.strong_count() > 0);
        reg.push(Arc::downgrade(&inner));
    }

    let renew_weak = Arc::downgrade(&inner);
    let renew_stop = Arc::clone(&stop_signal);
    if let Ok(handle) = thread::Builder::new()
        .name("lpm-broker-renew".to_owned())
        .spawn(move || renewal_loop(renew_weak, renew_stop))
        && let Ok(mut slot) = inner.renew_thread.lock()
    {
        *slot = Some(handle);
    }

    let trusted_env = inner.trusted_env_for_caller(existing_trusted_node_options);
    Ok(BrokerSessionSetup {
        session: ActiveBrokerSession { inner },
        trusted_env,
        session_token_inputs,
        banners,
    })
}

fn renewal_loop(weak: Weak<BrokerSessionInner>, stop: Arc<(Mutex<bool>, Condvar)>) {
    let mut client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"))
        .with_request_timeout(RENEW_RPC_TIMEOUT);
    let mut consecutive_transient_failures: u32 = 0;

    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        if inner.closed.load(Ordering::Acquire) {
            return;
        }
        let now_ms = now_unix_ms();
        let current_exp = inner.expires_at_ms.load(Ordering::Relaxed);
        let remaining_ms = current_exp.saturating_sub(now_ms);
        let interval = if consecutive_transient_failures > 0 {
            Duration::from_millis(500 * u64::from(consecutive_transient_failures))
                .min(Duration::from_secs(2))
        } else {
            Duration::from_millis((remaining_ms / 3).max(1))
                .clamp(MIN_RENEW_INTERVAL, MAX_RENEW_INTERVAL)
        };
        drop(inner);

        let (lock, cvar) = &*stop;
        let stopped = match lock.lock() {
            Ok(guard) => {
                if *guard {
                    true
                } else {
                    cvar.wait_timeout(guard, interval).map_or(true, |(g, _)| *g)
                }
            }
            Err(_) => true,
        };
        if stopped {
            return;
        }

        let Some(inner) = weak.upgrade() else {
            return;
        };
        if inner.closed.load(Ordering::Acquire) {
            return;
        }

        let current_sid = inner
            .session_id
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone());

        match client.renew_session(&RenewSessionRequest {
            session_id: current_sid.clone(),
        }) {
            Ok(resp) if resp.ok => {
                consecutive_transient_failures = 0;
                if let Some(new_exp) = resp.expires_at_ms {
                    inner.expires_at_ms.store(new_exp, Ordering::Relaxed);
                }
                continue;
            }
            Ok(resp) => {
                let err = resp.error;
                let code = err
                    .as_ref()
                    .map_or(BrokerErrorCode::SessionNotFound, |e| e.code);
                let msg = err.as_ref().map(|e| e.message.as_str());
                if handle_renewal_failure(
                    &mut client,
                    &inner,
                    &current_sid,
                    code,
                    msg,
                    &mut consecutive_transient_failures,
                ) {
                    continue;
                }
                return;
            }
            Err(err) => {
                if handle_renewal_failure(
                    &mut client,
                    &inner,
                    &current_sid,
                    err.code,
                    Some(err.message.as_str()),
                    &mut consecutive_transient_failures,
                ) {
                    continue;
                }
                return;
            }
        }
    }
}

/// Attempts recovery after a failed lease renewal. Returns `true` if the
/// renewal loop should continue, or `false` if the session is terminal.
fn handle_renewal_failure(
    client: &mut BrokerClient,
    inner: &BrokerSessionInner,
    current_sid: &SessionId,
    code: BrokerErrorCode,
    detail: Option<&str>,
    consecutive_transient_failures: &mut u32,
) -> bool {
    if inner.closed.load(Ordering::Acquire) {
        return false;
    }

    match code {
        BrokerErrorCode::SessionEnded => {
            eprintln!(
                "lpm: brokered credential session ended; new connections will be refused until you restart this command."
            );
            false
        }
        BrokerErrorCode::RestartRequired => {
            eprintln!(
                "lpm: LPM Vault helper restarted; HTTPS credentials cannot resume silently — restart this command."
            );
            false
        }
        BrokerErrorCode::SessionNotFound => {
            if inner.had_https {
                eprintln!(
                    "lpm: LPM Vault helper restarted; HTTPS credentials cannot resume silently — restart this command."
                );
                return false;
            }
            attempt_pg_resume(inner, current_sid, consecutive_transient_failures)
        }
        BrokerErrorCode::HelperUnresponsive | BrokerErrorCode::RelayUnavailable => {
            *consecutive_transient_failures = consecutive_transient_failures.saturating_add(1);

            // A single unanswered renew under heavy CPU load must not kill a
            // live session: probe status or retry before concluding a restart.
            if let Ok(status) = client.session_status(&SessionStatusRequest {
                session_id: current_sid.clone(),
            }) {
                if status.active {
                    *consecutive_transient_failures = 0;
                    if let Some(exp) = status.expires_at_ms {
                        inner.expires_at_ms.store(exp, Ordering::Relaxed);
                    }
                    return true;
                }
                if status.ended_reason.is_some() {
                    eprintln!(
                        "lpm: brokered credential session ended; new connections will be refused until you restart this command."
                    );
                    return false;
                }
                // Status confirms session is absent without an ended_reason (Agent restarted).
                if inner.had_https {
                    eprintln!(
                        "lpm: LPM Vault helper restarted; HTTPS credentials cannot resume silently — restart this command."
                    );
                    return false;
                }
                return attempt_pg_resume(inner, current_sid, consecutive_transient_failures);
            }

            if !inner.had_https && !inner.pg_ports.is_empty() {
                let ports: Vec<u16> = inner.pg_ports.values().copied().collect();
                if !probe_pg_ports_not_listening(&ports) {
                    // Relay ports are still listening; keep renewing rather than
                    // silently dropping out of the renewal loop.
                    return true;
                }
                if *consecutive_transient_failures >= 2 {
                    return attempt_pg_resume(inner, current_sid, consecutive_transient_failures);
                }
                return true;
            }

            // Keep retrying transient helper silence through the remaining
            // lease window (with at least `MAX_TRANSIENT_RENEW_FAILURES` retries
            // after sleep/wake or a local clock jump) so brief CPU starvation
            // never abandons a live HTTPS session prematurely.
            if inner.had_https {
                if now_unix_ms() < inner.expires_at_ms.load(Ordering::Relaxed)
                    || *consecutive_transient_failures < MAX_TRANSIENT_RENEW_FAILURES
                {
                    return true;
                }
                eprintln!(
                    "lpm: LPM Vault helper became unresponsive; HTTPS credentials cannot resume silently — restart this command."
                );
                return false;
            }

            if *consecutive_transient_failures < MAX_TRANSIENT_RENEW_FAILURES {
                return true;
            }

            let safe = detail.map(sanitize_terminal_inline);
            if let Some(msg) = safe {
                eprintln!("lpm: brokered session renewal failed: {msg}");
            } else {
                eprintln!("lpm: brokered session renewal failed.");
            }
            false
        }
        _ => {
            *consecutive_transient_failures = consecutive_transient_failures.saturating_add(1);
            if *consecutive_transient_failures < MAX_TRANSIENT_RENEW_FAILURES {
                return true;
            }
            let safe = detail.map(sanitize_terminal_inline);
            if let Some(msg) = safe {
                eprintln!("lpm: brokered session renewal stopped: {msg}");
            } else {
                eprintln!("lpm: brokered session renewal stopped.");
            }
            false
        }
    }
}

fn attempt_pg_resume(
    inner: &BrokerSessionInner,
    current_sid: &SessionId,
    consecutive_transient_failures: &mut u32,
) -> bool {
    if inner.pg_ports.is_empty() || inner.closed.load(Ordering::Acquire) {
        return false;
    }

    // Only attempt PostgreSQL port-preserving resume after probing confirms
    // nothing is still listening on any of the session's previous PG ports.
    let ports: Vec<u16> = inner.pg_ports.values().copied().collect();
    if !wait_for_pg_ports_quiet(&ports, PG_RESUME_PORT_QUIET_WAIT, &inner.closed) {
        // Ports stayed busy (likely a slow Relay teardown or false alarm): keep
        // the renewal loop alive so a later revoke/expiry is still observed.
        return !inner.closed.load(Ordering::Acquire);
    }

    let mut resume_req = inner.resume_base.clone();
    resume_req.resume_ports = inner.pg_ports.clone();
    resume_req.resume_pg_tokens = inner.pg_tokens.clone();
    resume_req.resume_session_id = Some(current_sid.clone());
    resume_req.resume_had_https = false;

    // Resuming after an Agent restart may require interactive approval when
    // Approval is On, so use a normal-timeout client here while marking
    // `resume_in_flight` (SeqCst before re-checking `closed`) so `close_now`
    // never stalls exit behind it.
    struct ResumeInFlightGuard<'a>(&'a AtomicBool);
    impl Drop for ResumeInFlightGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    inner.resume_in_flight.store(true, Ordering::SeqCst);
    let _in_flight = ResumeInFlightGuard(&inner.resume_in_flight);
    if inner.closed.load(Ordering::SeqCst) {
        return false;
    }

    let mut resume_client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"));
    match resume_client.open_session(&resume_req) {
        Ok(resp) if resp.ok => {
            let Some(resumed) = resp.session else {
                return false;
            };
            // Check `closed` while holding `session_id` so a concurrent
            // `close_now` either observes `resumed.session_id` and closes it,
            // or sets `closed = true` first and we close `resumed.session_id`
            // here — zero orphan window.
            let installed = {
                let mut sid_guard = inner.session_id.lock().unwrap_or_else(|e| e.into_inner());
                if inner.closed.load(Ordering::SeqCst) {
                    false
                } else {
                    *sid_guard = resumed.session_id.clone();
                    true
                }
            };
            if !installed {
                let mut cleanup_client =
                    BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"))
                        .with_request_timeout(CLOSE_RPC_TIMEOUT);
                let _ = cleanup_client.close_session(&CloseSessionRequest {
                    session_id: resumed.session_id,
                    cancel_queries: true,
                });
                return false;
            }
            inner
                .expires_at_ms
                .store(resumed.expires_at_ms, Ordering::Relaxed);
            *consecutive_transient_failures = 0;
            tracing::info!("resumed brokered PostgreSQL session across LPM Vault helper restart");
            true
        }
        Ok(resp) => {
            if let Some(err) = resp.error {
                let msg = sanitize_terminal_inline(&err.message);
                eprintln!("lpm: brokered session could not resume: {msg}");
            }
            false
        }
        Err(err) => {
            let msg = sanitize_terminal_inline(&err.message);
            eprintln!("lpm: brokered session could not resume: {msg}");
            false
        }
    }
}

/// Probes every loopback PostgreSQL port to verify nothing is listening on it.
pub fn probe_pg_ports_not_listening(ports: &[u16]) -> bool {
    for &port in ports {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return false;
        }
    }
    true
}

fn wait_for_pg_ports_quiet(ports: &[u16], budget: Duration, closed: &AtomicBool) -> bool {
    let deadline = std::time::Instant::now() + budget;
    loop {
        if closed.load(Ordering::Acquire) {
            return false;
        }
        if probe_pg_ports_not_listening(ports) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Builds the effective `NO_PROXY` / `no_proxy` value by stripping any parent
/// entry that would bypass any of `bound_hosts` (including wildcards `*`,
/// `*.domain`, `*suffix`, leading-dot `.domain`, bare domain suffixes,
/// scheme/path forms, and `:port` / `:*` suffixes), then appending loopback
/// and `.localhost`.
pub fn build_effective_no_proxy(parent_no_proxy: Option<&str>, bound_hosts: &[String]) -> String {
    build_effective_no_proxy_with_locals(parent_no_proxy, bound_hosts, &[])
}

/// Like [`build_effective_no_proxy`], also adding project-configured local
/// hostnames (from `lpm.json` `services.*.host` / `proxy.host`) so inter-service
/// calls in `lpm dev --https` never route through the HTTPS credential broker.
pub fn build_effective_no_proxy_with_locals(
    parent_no_proxy: Option<&str>,
    bound_hosts: &[String],
    local_domains: &[String],
) -> String {
    let normalized_bound: Vec<String> = bound_hosts
        .iter()
        .map(|h| normalize_host_for_match(h))
        .filter(|h| !h.is_empty())
        .collect();

    let mut kept: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(raw) = parent_no_proxy {
        for part in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if no_proxy_entry_matches_any_bound_host(trimmed, &normalized_bound) {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if seen.insert(lower) {
                kept.push(trimmed.to_owned());
            }
        }
    }

    for local in ["127.0.0.1", "localhost", "::1", ".localhost"] {
        if seen.insert(local.to_owned()) {
            kept.push(local.to_owned());
        }
    }

    for domain in local_domains {
        let norm = normalize_host_for_match(domain);
        if norm.is_empty() || no_proxy_entry_matches_any_bound_host(&norm, &normalized_bound) {
            continue;
        }
        if seen.insert(norm.clone()) {
            kept.push(norm);
        }
    }

    kept.join(",")
}

fn normalize_host_for_match(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn no_proxy_entry_matches_any_bound_host(entry: &str, normalized_bound: &[String]) -> bool {
    let mut norm = entry.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if norm == "*" {
        return !normalized_bound.is_empty();
    }
    if let Some((_, rest)) = norm.split_once("://") {
        norm = rest.to_owned();
    }
    if let Some((before_slash, _)) = norm.split_once('/') {
        norm = before_slash.to_owned();
    }
    // Strip optional `:port` or `:*` on bracketed IPv6 or single-colon entries.
    if norm.starts_with('[')
        && let Some(close_idx) = norm.find(']')
    {
        norm = norm[1..close_idx].to_owned();
    } else if let Some((host_part, port_part)) = norm.rsplit_once(':')
        && !host_part.contains(':')
        && (port_part == "*"
            || (!port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit())))
    {
        norm = host_part.to_owned();
    }
    norm = norm
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_owned();
    if norm.is_empty() {
        return false;
    }

    if let Some(rest) = norm.strip_prefix("*.") {
        if rest.is_empty() {
            return !normalized_bound.is_empty();
        }
        return normalized_bound.iter().any(|bound| {
            bound == rest
                || (bound.len() > rest.len()
                    && bound.ends_with(rest)
                    && bound.as_bytes()[bound.len() - rest.len() - 1] == b'.')
        });
    }
    if let Some(rest) = norm.strip_prefix('*') {
        if rest.is_empty() {
            return !normalized_bound.is_empty();
        }
        return normalized_bound
            .iter()
            .any(|bound| bound == rest || bound.ends_with(rest));
    }

    let suffix = norm.strip_prefix('.').unwrap_or(norm.as_str());
    if suffix.is_empty() {
        return !normalized_bound.is_empty();
    }

    normalized_bound.iter().any(|bound| {
        bound == suffix
            || (bound.len() > suffix.len()
                && bound.ends_with(suffix)
                && bound.as_bytes()[bound.len() - suffix.len() - 1] == b'.')
    })
}

/// Computes the `LPM_SESSION_PROXY` value handed to child processes so nested
/// `lpm` invocations bypass the child broker session proxy and preserve the
/// outermost upstream company proxy (or `direct` if none was set).
pub fn compute_lpm_session_proxy_value(
    existing_session_proxy: Option<&str>,
    parent_https_proxy: Option<&str>,
) -> String {
    if let Some(existing) = existing_session_proxy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !is_lpm_broker_loopback_proxy(existing)
    {
        return existing.to_owned();
    }
    let Some(raw) = parent_https_proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return lpm_http::LPM_SESSION_PROXY_DIRECT.to_owned();
    };
    if is_lpm_broker_loopback_proxy(raw) {
        return lpm_http::LPM_SESSION_PROXY_DIRECT.to_owned();
    }
    raw.to_owned()
}

fn is_lpm_broker_loopback_proxy(raw_url: &str) -> bool {
    let Ok(url) = url::Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let is_loopback = host.eq_ignore_ascii_case("127.0.0.1")
        || host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host == "[::1]";
    let Some(port) = url.port() else {
        return false;
    };
    is_loopback
        && (lpm_broker_protocol::PORT_BLOCK_START..=lpm_broker_protocol::PORT_BLOCK_END)
            .contains(&port)
}

/// Merges LPM's own trusted `NODE_OPTIONS` (e.g. exec's TS loader) with the
/// broker's `--require` preload flag. Never inherits untrusted parent
/// `NODE_OPTIONS`, and never emits `--disable-warning=...` (which causes
/// Node < 20.11 to exit with code 9 before the preload's version check runs).
pub fn merge_trusted_node_options(existing_trusted: Option<&str>, preload_path: &Path) -> String {
    let path_str = preload_path.to_string_lossy();
    let require_flag = if path_str.contains(char::is_whitespace)
        || path_str.contains('"')
        || path_str.contains('\'')
    {
        let escaped = path_str.replace('\\', "\\\\").replace('"', "\\\"");
        format!("--require=\"{escaped}\"")
    } else {
        format!("--require={path_str}")
    };

    let mut parts: Vec<String> = Vec::with_capacity(2);
    if let Some(existing) = existing_trusted.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(existing.to_owned());
    }
    parts.push(require_flag);
    parts.join(" ")
}

/// Resolves the macOS `DARWIN_USER_CACHE_DIR`, failing closed on macOS if
/// `confstr(_CS_DARWIN_USER_CACHE_DIR)` is unavailable (never falling back to
/// sandbox-writable `$XDG_CACHE_HOME` or shared `/tmp`).
pub fn broker_cache_root() -> Result<PathBuf, LpmError> {
    #[cfg(target_os = "macos")]
    {
        darwin_user_cache_dir().ok_or_else(|| {
            LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                "could not resolve macOS DARWIN_USER_CACHE_DIR for broker runtime artifacts"
                    .to_owned(),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            )
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let dir = if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.is_empty()
        {
            let xdg_path = PathBuf::from(xdg);
            let _ = fs::create_dir_all(&xdg_path);
            xdg_path.join("lpm")
        } else {
            #[cfg(unix)]
            let suffix = {
                // SAFETY: `geteuid` has no preconditions and never fails.
                let euid = unsafe { libc::geteuid() };
                format!("lpm-cache-{euid}")
            };
            #[cfg(not(unix))]
            let suffix = "lpm-cache".to_owned();
            std::env::temp_dir().join(suffix)
        };
        ensure_dir_0700(&dir)?;
        Ok(dir)
    }
}

#[cfg(target_os = "macos")]
fn darwin_user_cache_dir() -> Option<PathBuf> {
    let mut buf = vec![0u8; 1024];
    // SAFETY: `confstr` writes a NUL-terminated path into `buf` up to `buf.len()`.
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_CACHE_DIR,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if len == 0 || len > buf.len() {
        return None;
    }
    let slice = &buf[..len.saturating_sub(1)];
    let s = std::str::from_utf8(slice).ok()?;
    if s.is_empty() {
        return None;
    }
    Some(PathBuf::from(s))
}

/// Creates a per-run `0700` directory under `<cache_root>/lpm-broker-runs/`
/// after verifying directory ownership/mode/non-symlink invariants and
/// cleaning up any stale directories owned by dead PIDs.
pub fn create_per_run_broker_dir(cache_root: &Path) -> Result<PathBuf, LpmError> {
    verify_cache_root(cache_root)?;
    let runs_root = cache_root.join("lpm-broker-runs");
    ensure_dir_0700(&runs_root)?;
    cleanup_stale_run_dirs(&runs_root);

    let pid = std::process::id();
    for _ in 0..8 {
        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let dir = runs_root.join(format!("run-{pid}-{}", hex::encode(suffix)));
        match create_single_dir_0700(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(LpmError::env_broker(
                    ENV_BROKER_RELAY_UNAVAILABLE,
                    format!("failed to create broker run directory: {err}"),
                    None,
                    Some("broker_session".to_owned()),
                    None,
                    None,
                ));
            }
        }
    }
    Err(LpmError::env_broker(
        ENV_BROKER_RELAY_UNAVAILABLE,
        "failed to allocate a unique broker run directory".to_owned(),
        None,
        Some("broker_session".to_owned()),
        None,
        None,
    ))
}

fn create_single_dir_0700(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new().create(dir)
    }
}

/// Removes stale `run-<pid>-*` directories whose owning process is no longer alive.
pub fn cleanup_stale_run_dirs(runs_root: &Path) {
    let Ok(entries) = fs::read_dir(runs_root) else {
        return;
    };
    let my_pid = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix("run-") else {
            continue;
        };
        let Some((pid_str, _)) = rest.split_once('-') else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid || pid == 0 {
            continue;
        }
        if !process_is_alive(pid) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn process_is_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return true;
        };
        // SAFETY: `kill(pid, 0)` only checks process existence.
        let rc = unsafe { libc::kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() != Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn verify_cache_root(cache_root: &Path) -> Result<(), LpmError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = fs::symlink_metadata(cache_root).map_err(|err| {
            LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                format!(
                    "broker cache root {} is inaccessible: {err}",
                    cache_root.display()
                ),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            )
        })?;
        // SAFETY: `geteuid` has no preconditions and never fails.
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_dir() || meta.uid() != euid || (meta.mode() & 0o022) != 0 {
            return Err(LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                format!(
                    "refusing untrusted broker cache root {} (must be a non-symlink directory owned by current user without group/world write)",
                    cache_root.display()
                ),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = cache_root;
    }
    Ok(())
}

fn ensure_dir_0700(dir: &Path) -> Result<(), LpmError> {
    match create_single_dir_0700(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(LpmError::env_broker(
                ENV_BROKER_RELAY_UNAVAILABLE,
                format!(
                    "failed to prepare broker directory {}: {err}",
                    dir.display()
                ),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            ));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = fs::symlink_metadata(dir).map_err(|err| {
            LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                format!("failed to stat broker directory {}: {err}", dir.display()),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            )
        })?;
        // SAFETY: `geteuid` has no preconditions and never fails.
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_dir() || meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return Err(LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                format!(
                    "refusing untrusted broker directory {} (must be a 0700 non-symlink directory owned by current user)",
                    dir.display()
                ),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            ));
        }
    }
    Ok(())
}

fn verify_secure_cached_file(path: &Path) -> Result<bool, LpmError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                format!(
                    "failed to stat cached broker file {}: {err}",
                    path.display()
                ),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            ));
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: `geteuid` has no preconditions and never fails.
        let euid = unsafe { libc::geteuid() };
        if !meta.file_type().is_file() || meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return Err(LpmError::env_broker(
                ENV_BROKER_SCOPE_DENIED,
                format!(
                    "refusing untrusted cached broker file {} (must be a 0600 non-symlink file owned by current user)",
                    path.display()
                ),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            ));
        }
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        Ok(meta.file_type().is_file())
    }
}

/// Ensures the cached base CA bundle (`Mozilla roots + macOS admin/user SSL roots`)
/// exists under `<cache_root>/lpm-broker-ca/base-ca-bundle.pem`, rebuilding it
/// under a file lock whenever the live trust-settings digest or bundled root
/// digest changes.
pub fn ensure_cached_base_ca_bundle(cache_root: &Path) -> Result<PathBuf, LpmError> {
    verify_cache_root(cache_root)?;
    let ca_dir = cache_root.join("lpm-broker-ca");
    ensure_dir_0700(&ca_dir)?;
    let bundle_path = ca_dir.join("base-ca-bundle.pem");
    let stamp_path = ca_dir.join("base-ca-bundle.stamp");
    let snapshot = collect_base_ca_trust_snapshot();
    let expected_stamp = compute_base_ca_stamp_from_snapshot(&snapshot);

    if snapshot.complete
        && verify_secure_cached_file(&bundle_path)?
        && verify_secure_cached_file(&stamp_path)?
        && fs::read_to_string(&stamp_path).is_ok_and(|s| s.trim() == expected_stamp)
    {
        return Ok(bundle_path);
    }

    // Serialize concurrent cold-cache rebuilds with a per-cache lock file.
    let lock_path = ca_dir.join("base-ca-bundle.lock");
    let lock_file = open_lock_file_0600(&lock_path)?;
    let mut flock = fd_lock::RwLock::new(lock_file);
    let _write_guard = flock.write().map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to lock base CA cache: {err}"),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })?;

    if snapshot.complete
        && verify_secure_cached_file(&bundle_path)?
        && verify_secure_cached_file(&stamp_path)?
        && fs::read_to_string(&stamp_path).is_ok_and(|s| s.trim() == expected_stamp)
    {
        return Ok(bundle_path);
    }

    if !snapshot.complete
        && verify_secure_cached_file(&bundle_path)?
        && verify_secure_cached_file(&stamp_path)?
    {
        // Keep reusing the last complete bundle instead of overwriting it with
        // a partial snapshot while Security.framework enumeration failed.
        return Ok(bundle_path);
    }

    if !snapshot.complete {
        // Remove any stale stamp before writing a partial bundle so a crash
        // mid-write can never leave a partial bundle paired with a valid stamp.
        let _ = fs::remove_file(&stamp_path);
    }
    let pem = build_base_ca_bundle_pem(&snapshot);
    write_file_atomic_0600(&bundle_path, pem.as_bytes())?;
    if snapshot.complete {
        let _ = write_file_atomic_0600(&stamp_path, expected_stamp.as_bytes());
    }
    Ok(bundle_path)
}

fn open_lock_file_0600(path: &Path) -> Result<fs::File, LpmError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to open CA cache lock {}: {err}", path.display()),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacosSslTrustDecision {
    TrustRoot,
    Deny,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacosTrustEntryResult {
    TrustRoot,
    TrustAsRoot,
    Deny,
    Unspecified,
    Invalid,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct MacosTrustEntry {
    policy_name: Option<String>,
    policy_string: Option<String>,
    result: MacosTrustEntryResult,
}

struct BaseCaTrustSnapshot {
    /// Sorted `DER -> decision` map from User (higher precedence) and Admin domains.
    overrides: BTreeMap<Vec<u8>, MacosSslTrustDecision>,
    /// False if any domain query failed transiently, preventing stamp persistence.
    complete: bool,
}

/// Evaluates a single certificate's trust-settings array in one macOS domain:
/// - Empty array => `Some(TrustRoot)` (Apple's documented "always trust for all policies").
/// - Non-empty array => ignores entries for non-SSL policies (`CodeSigning`,
///   `smime`, `IPSec`, `eap`, etc.), ignores hostname-scoped entries with
///   `kSecTrustSettingsPolicyString`, ignores `Unspecified` / `Invalid` (so
///   a User `Unspecified` entry never shadows an Admin `Deny`), and lets
///   `Deny` win over `TrustRoot`/`TrustAsRoot` within the same domain.
#[cfg(any(target_os = "macos", test))]
fn evaluate_macos_ssl_trust_entries(entries: &[MacosTrustEntry]) -> Option<MacosSslTrustDecision> {
    if entries.is_empty() {
        return Some(MacosSslTrustDecision::TrustRoot);
    }
    let mut trusted = false;
    for entry in entries {
        if entry
            .policy_string
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        {
            continue;
        }
        if entry
            .policy_name
            .as_deref()
            .is_some_and(|p| p != "sslServer")
        {
            continue;
        }
        match entry.result {
            MacosTrustEntryResult::Deny => return Some(MacosSslTrustDecision::Deny),
            MacosTrustEntryResult::TrustRoot | MacosTrustEntryResult::TrustAsRoot => {
                trusted = true;
            }
            MacosTrustEntryResult::Unspecified | MacosTrustEntryResult::Invalid => {}
        }
    }
    trusted.then_some(MacosSslTrustDecision::TrustRoot)
}

fn build_base_ca_bundle_pem(snapshot: &BaseCaTrustSnapshot) -> String {
    let mut pem = String::with_capacity(256 * 1024);
    let mut emitted: BTreeSet<&[u8]> = BTreeSet::new();
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let der = cert.as_ref();
        if matches!(
            snapshot.overrides.get(der),
            Some(MacosSslTrustDecision::Deny)
        ) {
            continue;
        }
        if emitted.insert(der) {
            append_der_as_pem(&mut pem, der);
        }
    }
    for (der, decision) in &snapshot.overrides {
        if *decision == MacosSslTrustDecision::TrustRoot && !emitted.contains(der.as_slice()) {
            append_der_as_pem(&mut pem, der);
        }
    }
    pem
}

fn collect_base_ca_trust_snapshot() -> BaseCaTrustSnapshot {
    #[cfg(target_os = "macos")]
    {
        collect_macos_ssl_trust_snapshot()
    }
    #[cfg(not(target_os = "macos"))]
    {
        BaseCaTrustSnapshot {
            overrides: BTreeMap::new(),
            complete: true,
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_ssl_trust_snapshot() -> BaseCaTrustSnapshot {
    use security_framework::trust_settings::{Domain, TrustSettings};

    let mut overrides: BTreeMap<Vec<u8>, MacosSslTrustDecision> = BTreeMap::new();
    let mut complete = true;
    for domain in [Domain::User, Domain::Admin] {
        let ts = TrustSettings::new(domain);
        let Ok(iter) = ts.iter() else {
            complete = false;
            continue;
        };
        for cert in iter {
            let der = cert.to_der();
            if overrides.contains_key(&der) {
                continue;
            }
            match macos_ssl_trust_decision_for_cert(&cert, domain) {
                Ok(Some(decision)) => {
                    overrides.insert(der, decision);
                }
                Ok(None) => {}
                Err(()) => {
                    complete = false;
                }
            }
        }
    }
    BaseCaTrustSnapshot {
        overrides,
        complete,
    }
}

#[cfg(target_os = "macos")]
fn macos_ssl_trust_decision_for_cert(
    cert: &security_framework::certificate::SecCertificate,
    domain: security_framework::trust_settings::Domain,
) -> Result<Option<MacosSslTrustDecision>, ()> {
    use core_foundation::array::{CFArray, CFArrayRef};
    use core_foundation::base::{CFType, TCFType as _};
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;
    use security_framework_sys::base::{errSecItemNotFound, errSecNoTrustSettings, errSecSuccess};
    use security_framework_sys::trust_settings::{
        SecTrustSettingsCopyTrustSettings, kSecTrustSettingsResultDeny,
        kSecTrustSettingsResultTrustAsRoot, kSecTrustSettingsResultTrustRoot,
        kSecTrustSettingsResultUnspecified,
    };

    const TRUST_ROOT: u32 = kSecTrustSettingsResultTrustRoot;
    const TRUST_AS_ROOT: u32 = kSecTrustSettingsResultTrustAsRoot;
    const DENY: u32 = kSecTrustSettingsResultDeny;
    const UNSPECIFIED: u32 = kSecTrustSettingsResultUnspecified;

    let mut array_ptr: CFArrayRef = std::ptr::null_mut();
    // SAFETY: `cert` is a valid `SecCertificateRef` and `array_ptr` receives a
    // +1 owned `CFArrayRef` on `errSecSuccess` wrapped with `wrap_under_create_rule`.
    let status = unsafe {
        SecTrustSettingsCopyTrustSettings(cert.as_concrete_TypeRef(), domain.into(), &mut array_ptr)
    };
    if status == errSecItemNotFound || status == errSecNoTrustSettings {
        return Ok(None);
    }
    if status != errSecSuccess || array_ptr.is_null() {
        return Err(());
    }
    // SAFETY: `SecTrustSettingsCopyTrustSettings` returned `errSecSuccess` with a non-null +1 CFArrayRef.
    let trust_settings = unsafe { CFArray::<CFDictionary>::wrap_under_create_rule(array_ptr) };

    let policy_name_key = CFString::from_static_string("kSecTrustSettingsPolicyName");
    let policy_string_key = CFString::from_static_string("kSecTrustSettingsPolicyString");
    let settings_result_key = CFString::from_static_string("kSecTrustSettingsResult");

    let mut entries = Vec::with_capacity(trust_settings.len() as usize);
    for dict in trust_settings.iter() {
        let policy_name = dict
            .find(policy_name_key.as_CFTypeRef().cast())
            .and_then(|ptr| {
                // SAFETY: Dictionary values are valid borrowed `CFTypeRef`s.
                unsafe { CFType::wrap_under_get_rule(*ptr) }.downcast::<CFString>()
            })
            .map(|s| s.to_string());
        let policy_string = dict
            .find(policy_string_key.as_CFTypeRef().cast())
            .and_then(|ptr| {
                // SAFETY: Dictionary values are valid borrowed `CFTypeRef`s.
                unsafe { CFType::wrap_under_get_rule(*ptr) }.downcast::<CFString>()
            })
            .map(|s| s.to_string());
        let result = match dict.find(settings_result_key.as_CFTypeRef().cast()) {
            None => MacosTrustEntryResult::TrustRoot,
            Some(ptr) => {
                // SAFETY: Dictionary values are valid borrowed `CFTypeRef`s.
                let raw = unsafe { CFType::wrap_under_get_rule(*ptr) }
                    .downcast::<CFNumber>()
                    .and_then(|num| num.to_i64());
                match raw.and_then(|v| u32::try_from(v).ok()) {
                    Some(TRUST_ROOT) => MacosTrustEntryResult::TrustRoot,
                    Some(TRUST_AS_ROOT) => MacosTrustEntryResult::TrustAsRoot,
                    Some(DENY) => MacosTrustEntryResult::Deny,
                    Some(UNSPECIFIED) => MacosTrustEntryResult::Unspecified,
                    _ => MacosTrustEntryResult::Invalid,
                }
            }
        };
        entries.push(MacosTrustEntry {
            policy_name,
            policy_string,
            result,
        });
    }

    Ok(evaluate_macos_ssl_trust_entries(&entries))
}

fn compute_base_ca_stamp_from_snapshot(snapshot: &BaseCaTrustSnapshot) -> String {
    let digest = WEBPKI_ROOTS_DIGEST.as_str();
    let mut hasher = Sha256::new();
    hasher.update(format!("v{BASE_CA_CACHE_VERSION}:{digest}").as_bytes());
    for (der, decision) in &snapshot.overrides {
        hasher.update((der.len() as u32).to_le_bytes());
        hasher.update(der);
        hasher.update([match decision {
            MacosSslTrustDecision::TrustRoot => 1u8,
            MacosSslTrustDecision::Deny => 2u8,
        }]);
    }
    format!(
        "v{BASE_CA_CACHE_VERSION}:{}",
        hex::encode(hasher.finalize())
    )
}

#[cfg(all(test, unix))]
fn compute_base_ca_stamp() -> String {
    let snapshot = collect_base_ca_trust_snapshot();
    compute_base_ca_stamp_from_snapshot(&snapshot)
}

fn append_der_as_pem(out: &mut String, der: &[u8]) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    let mut line_len = 0usize;
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let chars = [
            TABLE[((triple >> 18) & 0x3f) as usize] as char,
            TABLE[((triple >> 12) & 0x3f) as usize] as char,
            if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3f) as usize] as char
            } else {
                '='
            },
            if chunk.len() > 2 {
                TABLE[(triple & 0x3f) as usize] as char
            } else {
                '='
            },
        ];
        for ch in chars {
            out.push(ch);
            line_len += 1;
            if line_len == 64 {
                out.push('\n');
                line_len = 0;
            }
        }
    }
    if line_len > 0 {
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
}

/// Files materialized in the per-run `0700` directory for an HTTPS broker session.
pub struct HttpsSessionFiles {
    pub ca_env_vars: Vec<(String, PathBuf)>,
    pub preload_path: Option<PathBuf>,
}

/// Writes the per-run CA bundles (cached base bundle + ~1 KiB session CA) and
/// optional Node preload script into `run_dir`, skipping unused default files
/// and deduplicating identical parent CA paths.
pub fn write_session_https_files(
    run_dir: &Path,
    cache_root: &Path,
    session_root_cert_pem: &str,
    preload_enabled: bool,
    parent_env: &HashMap<String, String>,
) -> Result<HttpsSessionFiles, LpmError> {
    let mut ca_env_vars =
        Vec::with_capacity(REPLACING_CA_ENV_VARS.len() + ADDITIVE_CA_ENV_VARS.len());

    let mut default_replacing_path: Option<PathBuf> = None;
    let mut merged_parent_files: HashMap<PathBuf, PathBuf> = HashMap::new();

    for var in REPLACING_CA_ENV_VARS {
        let target = if let Some(parent_path) = env_lookup_ci(parent_env, var)
            .map(Path::new)
            .filter(|p| is_readable_parent_ca_file(p))
        {
            let key = fs::canonicalize(parent_path).unwrap_or_else(|_| parent_path.to_path_buf());
            if let Some(existing) = merged_parent_files.get(&key) {
                existing.clone()
            } else {
                let merged = run_dir.join(format!("ca-{}.pem", var.to_ascii_lowercase()));
                copy_and_append_pem(parent_path, &merged, session_root_cert_pem)?;
                merged_parent_files.insert(key, merged.clone());
                merged
            }
        } else {
            if default_replacing_path.is_none() {
                let base_bundle_path = ensure_cached_base_ca_bundle(cache_root)?;
                let path = run_dir.join("ca-bundle.pem");
                copy_and_append_pem(&base_bundle_path, &path, session_root_cert_pem)?;
                default_replacing_path = Some(path);
            }
            default_replacing_path
                .as_ref()
                .expect("initialized above")
                .clone()
        };
        ca_env_vars.push((var.to_owned(), target));
    }

    let mut default_additive_path: Option<PathBuf> = None;
    for var in ADDITIVE_CA_ENV_VARS {
        let target = if let Some(parent_path) = env_lookup_ci(parent_env, var)
            .map(Path::new)
            .filter(|p| is_readable_parent_ca_file(p))
        {
            let key = fs::canonicalize(parent_path).unwrap_or_else(|_| parent_path.to_path_buf());
            if let Some(existing) = merged_parent_files.get(&key) {
                existing.clone()
            } else {
                let merged = run_dir.join(format!("extra-{}.pem", var.to_ascii_lowercase()));
                copy_and_append_pem(parent_path, &merged, session_root_cert_pem)?;
                merged_parent_files.insert(key, merged.clone());
                merged
            }
        } else {
            if default_additive_path.is_none() {
                let path = run_dir.join("extra-ca.pem");
                write_file_0600(
                    &path,
                    ensure_trailing_newline(session_root_cert_pem).as_bytes(),
                )?;
                default_additive_path = Some(path);
            }
            default_additive_path
                .as_ref()
                .expect("initialized above")
                .clone()
        };
        ca_env_vars.push((var.to_owned(), target));
    }

    let preload_path = if preload_enabled {
        let path = run_dir.join("lpm-proxy-preload.cjs");
        write_file_0600(&path, broker_preload_script().as_bytes())?;
        Some(path)
    } else {
        None
    };

    Ok(HttpsSessionFiles {
        ca_env_vars,
        preload_path,
    })
}

fn is_readable_parent_ca_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_PARENT_CA_FILE_BYTES)
}

fn copy_and_append_pem(src: &Path, dst: &Path, extra_pem: &str) -> Result<(), LpmError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut out = opts.open(dst).map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!(
                "failed to create session CA bundle {}: {err}",
                dst.display()
            ),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })?;
    let src_file = fs::File::open(src).map_err(|err| {
        let _ = fs::remove_file(dst);
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to read base CA bundle {}: {err}", src.display()),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })?;
    let mut bounded = src_file.take(MAX_PARENT_CA_FILE_BYTES + 1);
    let copied = std::io::copy(&mut bounded, &mut out).map_err(|err| {
        let _ = fs::remove_file(dst);
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to copy base CA bundle: {err}"),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })?;
    if copied > MAX_PARENT_CA_FILE_BYTES {
        drop(out);
        let _ = fs::remove_file(dst);
        return Err(LpmError::env_broker(
            ENV_BROKER_SCOPE_DENIED,
            format!(
                "parent CA bundle {} exceeds {} byte limit",
                src.display(),
                MAX_PARENT_CA_FILE_BYTES
            ),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        ));
    }
    out.write_all(b"\n")
        .and_then(|()| out.write_all(ensure_trailing_newline(extra_pem).as_bytes()))
        .map_err(|err| {
            let _ = fs::remove_file(dst);
            LpmError::env_broker(
                ENV_BROKER_RELAY_UNAVAILABLE,
                format!("failed to append session CA: {err}"),
                None,
                Some("broker_session".to_owned()),
                None,
                None,
            )
        })
}

fn ensure_trailing_newline(pem: &str) -> String {
    if pem.ends_with('\n') {
        pem.to_owned()
    } else {
        format!("{pem}\n")
    }
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), LpmError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to write {}: {err}", path.display()),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })?;
    file.write_all(bytes).map_err(|err| {
        let _ = fs::remove_file(path);
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to flush {}: {err}", path.display()),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })
}

fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), LpmError> {
    lpm_common::write_file_atomic_with_options(
        path,
        bytes,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file(),
    )
    .map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to commit {}: {err}", path.display()),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })
}

/// Known SDK base-URL environment variables paired with the provider key
/// prefixes they govern (used to warn when an SDK points at an unbound host).
const KNOWN_SDK_BASE_URL_VARS: &[(&str, &[&str])] = &[
    ("OPENAI_BASE_URL", &["OPENAI_"]),
    ("OPENAI_API_BASE", &["OPENAI_"]),
    ("ANTHROPIC_BASE_URL", &["ANTHROPIC_"]),
    ("STRIPE_API_BASE", &["STRIPE_"]),
    ("GITHUB_API_URL", &["GITHUB_", "GH_"]),
    ("VERCEL_API_URL", &["VERCEL_"]),
    ("CLOUDFLARE_API_BASE_URL", &["CLOUDFLARE_", "CF_"]),
    ("RESEND_BASE_URL", &["RESEND_"]),
    ("POSTMARK_API_URL", &["POSTMARK_"]),
    ("MAILGUN_API_BASE_URL", &["MAILGUN_"]),
    ("TWILIO_API_BASE_URL", &["TWILIO_"]),
    ("UPSTASH_REDIS_REST_URL", &["UPSTASH_"]),
    ("SUPABASE_URL", &["SUPABASE_"]),
    ("NEXT_PUBLIC_SUPABASE_URL", &["SUPABASE_"]),
    ("SENTRY_URL", &["SENTRY_"]),
    ("CLERK_API_URL", &["CLERK_"]),
];

/// Collects sanitized, non-secret startup banners and warnings for a Level-3 session:
/// - PostgreSQL privilege warnings (once per binding)
/// - Transaction-pooler migration banner (`<KEY> → transaction pooler (<target>); migrations need DIRECT_URL`)
/// - Docker Compose container loopback hint (`host.docker.internal`)
/// - Per-key SDK base-URL host-mismatch warnings (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, ...)
pub fn collect_broker_banners(
    opened: &OpenedSession,
    mirror_entries: Option<&BTreeMap<String, lpm_vault::BrokeredKeyEntry>>,
    child_vars: &HashMap<String, String>,
    command_hint: Option<&str>,
) -> Vec<String> {
    let mut banners = Vec::new();
    let cmd_lower = command_hint.unwrap_or("").to_ascii_lowercase();
    let is_migration = is_migration_command(&cmd_lower);
    let is_docker_compose =
        cmd_lower.contains("docker compose") || cmd_lower.contains("docker-compose");

    for pg in &opened.pg_grants {
        let safe_key = sanitize_terminal_inline(&pg.env_key);
        let safe_target = sanitize_terminal_inline(&pg.target_label);
        for warning in &pg.warnings {
            let safe_warn = sanitize_terminal_inline(warning);
            banners.push(format!("lpm: {safe_key}: {safe_warn}"));
        }
        if is_migration && pg.connection_mode == PgConnectionMode::TransactionPooler {
            banners.push(format!(
                "lpm: {safe_key} → transaction pooler ({safe_target}); migrations need DIRECT_URL"
            ));
        }
    }

    if is_docker_compose && (!opened.pg_grants.is_empty() || opened.http_proxy.is_some()) {
        banners.push(
            "lpm: containers started by docker compose cannot reach 127.0.0.1 on the host; route brokered endpoints through host.docker.internal".to_owned(),
        );
    }

    if let Some(http) = &opened.http_proxy {
        let mut hosts_by_key: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for key in http.standins.keys() {
            let mut key_hosts = BTreeSet::new();
            if let Some(entry) = mirror_entries.and_then(|m| m.get(key)) {
                for raw_part in entry
                    .label
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                {
                    let norm = normalize_host_for_match(raw_part);
                    if !norm.is_empty() && norm.contains('.') {
                        key_hosts.insert(norm);
                    }
                }
            }
            if key_hosts.is_empty() {
                for h in &http.bound_hosts {
                    let norm = normalize_host_for_match(h);
                    if !norm.is_empty() {
                        key_hosts.insert(norm);
                    }
                }
            }
            hosts_by_key.insert(key.clone(), key_hosts);
        }
        banners.extend(collect_base_url_warnings_by_key(child_vars, &hosts_by_key));
    }

    banners
}

/// Checks known SDK base-URL environment variables in `child_vars` and warns
/// whenever one points at a host that has no matching binding in the
/// corresponding provider key's bound hosts.
pub fn collect_base_url_warnings_by_key(
    child_vars: &HashMap<String, String>,
    hosts_by_key: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    if hosts_by_key.is_empty() {
        return Vec::new();
    }

    let mut warnings = Vec::new();
    for &(var_name, key_prefixes) in KNOWN_SDK_BASE_URL_VARS {
        let mut matching_key_hosts: BTreeSet<&str> = BTreeSet::new();
        let mut has_matching_key = false;
        for (key, hosts) in hosts_by_key {
            let upper = key.to_ascii_uppercase();
            if key_prefixes.iter().any(|p| upper.starts_with(p)) {
                has_matching_key = true;
                for h in hosts {
                    matching_key_hosts.insert(h.as_str());
                }
            }
        }
        if !has_matching_key || matching_key_hosts.is_empty() {
            continue;
        }
        let Some(raw_val) = env_lookup_ci(child_vars, var_name) else {
            continue;
        };
        let Ok(parsed) = url::Url::parse(raw_val.trim()) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        let norm_host = normalize_host_for_match(host);
        if norm_host.is_empty() || matching_key_hosts.contains(norm_host.as_str()) {
            continue;
        }
        let safe_host = sanitize_terminal_inline(&norm_host);
        warnings.push(format!(
            "lpm: warning: {var_name} points to {safe_host}, which has no brokered HTTPS binding for that key in this session; requests there will not receive substituted credentials"
        ));
    }
    warnings
}

fn is_migration_command(cmd_lower: &str) -> bool {
    if cmd_lower.is_empty() {
        return false;
    }
    [
        "migrate",
        "prisma",
        "drizzle-kit",
        "knex",
        "typeorm",
        "sequelize",
        "db:push",
        "db:migrate",
        "alembic",
        "flyway",
        "liquibase",
    ]
    .iter()
    .any(|kw| cmd_lower.contains(kw))
}

/// Prints any broker startup banners/warnings to stderr.
pub fn print_broker_banners(banners: &[String]) {
    for line in banners {
        let safe = sanitize_terminal_inline(line);
        eprintln!("{safe}");
    }
}

/// Maps a protocol-level [`BrokerError`] into a structured [`LpmError::EnvBroker`].
pub fn map_broker_error(err: BrokerError, target: Option<String>) -> LpmError {
    let code = match err.code {
        BrokerErrorCode::HelperOff => ENV_BROKER_HELPER_OFF,
        BrokerErrorCode::HelperIncompatible => ENV_BROKER_HELPER_INCOMPATIBLE,
        BrokerErrorCode::HelperUnresponsive => ENV_BROKER_HELPER_UNRESPONSIVE,
        BrokerErrorCode::HelperImpostor => ENV_BROKER_HELPER_IMPOSTOR,
        BrokerErrorCode::ClientUnsupported => ENV_BROKER_CLIENT_UNSUPPORTED,
        BrokerErrorCode::SandboxDetected => ENV_BROKER_SANDBOX_DETECTED,
        BrokerErrorCode::SessionRefused => ENV_BROKER_SESSION_REFUSED,
        BrokerErrorCode::ApprovalUnavailable => ENV_BROKER_APPROVAL_UNAVAILABLE,
        BrokerErrorCode::ApprovalDeclined => ENV_BROKER_APPROVAL_DECLINED,
        BrokerErrorCode::ApprovalCancelled => ENV_BROKER_APPROVAL_CANCELLED,
        BrokerErrorCode::MacLocked => ENV_BROKER_MAC_LOCKED,
        BrokerErrorCode::ScopeDenied => ENV_BROKER_SCOPE_DENIED,
        BrokerErrorCode::OperationForbidden => ENV_BROKER_OPERATION_FORBIDDEN,
        BrokerErrorCode::PortsExhausted => ENV_BROKER_PORTS_EXHAUSTED,
        BrokerErrorCode::CredentialHeld => ENV_BROKER_CREDENTIAL_HELD,
        BrokerErrorCode::LocalNetworkDenied => ENV_BROKER_LOCAL_NETWORK_DENIED,
        BrokerErrorCode::RelayThrottled => ENV_BROKER_RELAY_THROTTLED,
        BrokerErrorCode::SessionEnded => ENV_BROKER_SESSION_ENDED,
        BrokerErrorCode::RestartRequired => ENV_BROKER_RESTART_REQUIRED,
        BrokerErrorCode::SessionNotFound => ENV_BROKER_SESSION_NOT_FOUND,
        BrokerErrorCode::RelayUnavailable => ENV_BROKER_RELAY_UNAVAILABLE,
    };
    LpmError::env_broker(
        code,
        err.message,
        None,
        Some("broker_session".to_owned()),
        target,
        err.retry_after_secs,
    )
}

fn env_lookup_ci<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(v) = map.get(key) {
        return Some(v.as_str());
    }
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_broker_protocol::{EnvironmentClass, HttpProxyGrant, PgStandinGrant};

    #[test]
    fn build_effective_no_proxy_strips_exact_wildcard_whitespace_scheme_and_port_matches_and_adds_local_domains()
     {
        let bound = vec!["api.openai.com".to_owned(), "api.stripe.com".to_owned()];
        let parent = Some(
            "*,*.openai.com,.stripe.com,API.OPENAI.COM:443,api.openai.com:*,*openai.com,https://api.stripe.com/v1 internal.corp.local 10.0.0.0/8",
        );
        let locals = vec!["api.app.test".to_owned(), "web.app.localhost".to_owned()];
        let result = build_effective_no_proxy_with_locals(parent, &bound, &locals);
        let parts: Vec<&str> = result.split(',').collect();
        assert!(
            !parts.contains(&"*"),
            "wildcard * must be stripped: {result}"
        );
        assert!(
            !parts
                .iter()
                .any(|p| p.to_ascii_lowercase().contains("openai")),
            "openai entries must be stripped: {result}"
        );
        assert!(
            !parts
                .iter()
                .any(|p| p.to_ascii_lowercase().contains("stripe")),
            "stripe entries must be stripped: {result}"
        );
        assert!(parts.contains(&"internal.corp.local"));
        assert!(parts.contains(&"10.0.0.0/8"));
        assert!(parts.contains(&"127.0.0.1"));
        assert!(parts.contains(&"localhost"));
        assert!(parts.contains(&"::1"));
        assert!(parts.contains(&".localhost"));
        assert!(parts.contains(&"api.app.test"));
        assert!(parts.contains(&"web.app.localhost"));
        assert!(!parts.contains(&".lpm.local"));
    }

    #[test]
    fn compute_lpm_session_proxy_value_preserves_nested_session_proxy_and_drops_broker_loopback() {
        assert_eq!(
            compute_lpm_session_proxy_value(None, None),
            lpm_http::LPM_SESSION_PROXY_DIRECT
        );
        assert_eq!(
            compute_lpm_session_proxy_value(None, Some("http://lpm:secret@127.0.0.1:23552")),
            lpm_http::LPM_SESSION_PROXY_DIRECT
        );
        assert_eq!(
            compute_lpm_session_proxy_value(None, Some("http://corp.proxy:8080")),
            "http://corp.proxy:8080"
        );
        // Double-nested `lpm` must preserve outer LPM_SESSION_PROXY even when
        // parent HTTPS_PROXY is the outer broker's loopback address.
        assert_eq!(
            compute_lpm_session_proxy_value(
                Some("http://corp.proxy:8080"),
                Some("http://lpm:outer@127.0.0.1:23552"),
            ),
            "http://corp.proxy:8080"
        );
    }

    #[test]
    fn merge_trusted_node_options_keeps_trusted_loader_quotes_spaces_and_omits_disable_warning() {
        let with_spaces = Path::new("/tmp/run dir/lpm-proxy-preload.cjs");
        let merged = merge_trusted_node_options(Some("--import=/trusted/ts.mjs"), with_spaces);
        assert!(merged.contains("--import=/trusted/ts.mjs"));
        assert!(
            !merged.contains("--disable-warning"),
            "NODE_OPTIONS must not include --disable-warning (breaks Node < 20.11): {merged}"
        );
        assert!(merged.contains("--require=\"/tmp/run dir/lpm-proxy-preload.cjs\""));
    }

    #[test]
    fn sanitize_command_label_strips_newlines_and_caps_length_for_agent_validation() {
        let huge = format!("echo line1\n{}\x1b[31msecret\x1b[0m", "a".repeat(400));
        let label = sanitize_command_label(&huge).expect("non-empty label");
        assert!(label.len() <= MAX_SAFE_COMMAND_LABEL_BYTES);
        assert!(!label.chars().any(char::is_control));
    }

    #[test]
    fn per_run_dir_is_0700_cleans_dead_pid_dirs_and_appends_session_ca_to_cached_base() {
        let tmp = tempfile::tempdir().unwrap();
        let runs_root = tmp.path().join("lpm-broker-runs");
        create_single_dir_0700(&runs_root).unwrap();

        // Plant a stale run directory for a PID that cannot exist.
        let stale = runs_root.join("run-99999999-deadbeef");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("ca-bundle.pem"), b"stale").unwrap();

        let run_dir = create_per_run_broker_dir(tmp.path()).unwrap();
        #[cfg(unix)]
        {
            assert!(!stale.exists(), "stale dead-PID run dir must be cleaned up");
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&run_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "per-run dir must be mode 0700");
        }

        let session_ca = "-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----\n";
        let files =
            write_session_https_files(&run_dir, tmp.path(), session_ca, true, &HashMap::new())
                .unwrap();

        let base_bundle = tmp.path().join("lpm-broker-ca/base-ca-bundle.pem");
        assert!(base_bundle.is_file());
        let base_len = fs::metadata(&base_bundle).unwrap().len();
        let replacing = run_dir.join("ca-bundle.pem");
        let replacing_text = fs::read_to_string(&replacing).unwrap();
        assert!(replacing_text.len() as u64 > base_len);
        assert!(replacing_text.contains("MIIBTEST"));
        assert!(replacing_text.contains("-----BEGIN CERTIFICATE-----"));

        let additive = run_dir.join("extra-ca.pem");
        assert_eq!(fs::read_to_string(&additive).unwrap(), session_ca);
        assert_eq!(files.ca_env_vars.len(), 6);
        assert!(files.preload_path.as_ref().unwrap().is_file());
    }

    #[cfg(unix)]
    #[test]
    fn broker_cache_dirs_and_ca_bundle_fail_closed_on_symlinks_and_world_writable_modes() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        // 1. Symlinked lpm-broker-runs pointing to a 0777 directory must be refused.
        let tmp = tempfile::tempdir().unwrap();
        let evil_target = tempfile::tempdir().unwrap();
        fs::set_permissions(evil_target.path(), fs::Permissions::from_mode(0o777)).unwrap();
        symlink(evil_target.path(), tmp.path().join("lpm-broker-runs")).unwrap();
        let err = create_per_run_broker_dir(tmp.path()).unwrap_err();
        assert!(
            err.to_string().contains("untrusted") || err.to_string().contains("0700"),
            "unexpected error for symlinked runs dir: {err}"
        );

        // 2. Planted 0666 base-ca-bundle.pem in lpm-broker-ca must be refused.
        let tmp2 = tempfile::tempdir().unwrap();
        let ca_dir = tmp2.path().join("lpm-broker-ca");
        create_single_dir_0700(&ca_dir).unwrap();
        let planted = ca_dir.join("base-ca-bundle.pem");
        fs::write(
            &planted,
            b"-----BEGIN CERTIFICATE-----\nEVIL\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o666)).unwrap();
        let stamp = ca_dir.join("base-ca-bundle.stamp");
        fs::write(&stamp, compute_base_ca_stamp()).unwrap();
        fs::set_permissions(&stamp, fs::Permissions::from_mode(0o600)).unwrap();

        let err2 = ensure_cached_base_ca_bundle(tmp2.path()).unwrap_err();
        assert!(
            err2.to_string().contains("untrusted") || err2.to_string().contains("0600"),
            "unexpected error for 0666 planted CA bundle: {err2}"
        );
    }

    #[test]
    fn collect_broker_banners_scopes_base_url_warnings_per_key_and_sanitizes_control_chars() {
        let opened = OpenedSession {
            session_id: SessionId::new("s_banner_0001").unwrap(),
            vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
            environment: "development".to_owned(),
            environment_class: EnvironmentClass::Development,
            bindings_generation: 1,
            expires_at_ms: now_unix_ms() + 3_600_000,
            pg_grants: vec![PgStandinGrant {
                binding_id: "pg-1".to_owned(),
                env_key: "DATABASE_URL".to_owned(),
                local_port: 23552,
                session_token: Zeroizing::new("lpms_testtoken".to_owned()),
                standin_env: BTreeMap::new(),
                connection_mode: PgConnectionMode::TransactionPooler,
                target_label: "pooler.supabase.com:6543".to_owned(),
                warnings: vec!["SUPERUSER role \x1b[31mcan take over\x1b[0m".to_owned()],
            }],
            http_proxy: Some(HttpProxyGrant {
                local_port: 23553,
                proxy_url: Zeroizing::new("http://lpm:tok@127.0.0.1:23553".to_owned()),
                proxy_token: Zeroizing::new("tok".to_owned()),
                root_cert_pem: String::new(),
                bound_hosts: vec!["api.openai.com".to_owned(), "api.stripe.com".to_owned()],
                standins: BTreeMap::from([
                    ("OPENAI_API_KEY".to_owned(), "sk-lpm123".to_owned()),
                    ("STRIPE_SECRET_KEY".to_owned(), "sk_test_lpm123".to_owned()),
                ]),
            }),
            preload_enabled: true,
        };

        let mirror_entries = BTreeMap::from([
            (
                "OPENAI_API_KEY".to_owned(),
                lpm_vault::BrokeredKeyEntry {
                    binding_id: "http-openai".to_owned(),
                    generation: 1,
                    kind: "http".to_owned(),
                    label: "api.openai.com".to_owned(),
                    hidden_form: "sk-••••".to_owned(),
                    placeholder_shape: "sk-lpm...".to_owned(),
                },
            ),
            (
                "STRIPE_SECRET_KEY".to_owned(),
                lpm_vault::BrokeredKeyEntry {
                    binding_id: "http-stripe".to_owned(),
                    generation: 1,
                    kind: "http".to_owned(),
                    label: "api.stripe.com".to_owned(),
                    hidden_form: "sk_test_••••".to_owned(),
                    placeholder_shape: "sk_test_lpm...".to_owned(),
                },
            ),
        ]);

        // OPENAI_BASE_URL points at Stripe's host — bound for STRIPE_SECRET_KEY
        // but NOT for OPENAI_API_KEY — so per-key scoping MUST warn!
        let child_vars = HashMap::from([(
            "OPENAI_BASE_URL".to_owned(),
            "https://api.stripe.com/v1".to_owned(),
        )]);

        let migration_banners = collect_broker_banners(
            &opened,
            Some(&mirror_entries),
            &child_vars,
            Some("prisma migrate dev"),
        );
        assert!(
            migration_banners
                .iter()
                .any(|b| b.contains("SUPERUSER role") && !b.contains('\x1b'))
        );
        assert!(
            migration_banners
                .iter()
                .any(|b| b.contains("transaction pooler") && b.contains("DIRECT_URL"))
        );
        assert!(
            migration_banners
                .iter()
                .any(|b| b.contains("OPENAI_BASE_URL") && b.contains("api.stripe.com"))
        );

        let docker_banners = collect_broker_banners(
            &opened,
            Some(&mirror_entries),
            &child_vars,
            Some("docker compose up"),
        );
        assert!(
            docker_banners
                .iter()
                .any(|b| b.contains("host.docker.internal"))
        );
    }

    #[test]
    fn probe_pg_ports_not_listening_detects_bound_listener_and_free_port() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(!probe_pg_ports_not_listening(&[port]));
        drop(listener);
        assert!(probe_pg_ports_not_listening(&[port]));
    }

    #[test]
    fn evaluate_macos_ssl_trust_entries_honors_empty_ssl_only_policy_string_and_deny_precedence() {
        // Empty array => always trust (Apple SecTrustSettings contract).
        assert_eq!(
            evaluate_macos_ssl_trust_entries(&[]),
            Some(MacosSslTrustDecision::TrustRoot)
        );

        // Non-SSL policies only (CodeSigning, S/MIME, IPSec) => None (NOT trusted for TLS!).
        assert_eq!(
            evaluate_macos_ssl_trust_entries(&[
                MacosTrustEntry {
                    policy_name: Some("CodeSigning".to_owned()),
                    policy_string: None,
                    result: MacosTrustEntryResult::TrustRoot,
                },
                MacosTrustEntry {
                    policy_name: Some("smime".to_owned()),
                    policy_string: None,
                    result: MacosTrustEntryResult::TrustAsRoot,
                },
            ]),
            None
        );

        // Hostname-scoped SSL exception (PolicyString set) => None (never promote to global CA).
        assert_eq!(
            evaluate_macos_ssl_trust_entries(&[MacosTrustEntry {
                policy_name: Some("sslServer".to_owned()),
                policy_string: Some("single.host.internal".to_owned()),
                result: MacosTrustEntryResult::TrustRoot,
            }]),
            None
        );

        // SSL Unspecified => None (leaves domain undecided so Admin Deny is NOT shadowed).
        assert_eq!(
            evaluate_macos_ssl_trust_entries(&[MacosTrustEntry {
                policy_name: Some("sslServer".to_owned()),
                policy_string: None,
                result: MacosTrustEntryResult::Unspecified,
            }]),
            None
        );

        // SSL TrustAsRoot => TrustRoot.
        assert_eq!(
            evaluate_macos_ssl_trust_entries(&[MacosTrustEntry {
                policy_name: Some("sslServer".to_owned()),
                policy_string: None,
                result: MacosTrustEntryResult::TrustAsRoot,
            }]),
            Some(MacosSslTrustDecision::TrustRoot)
        );

        // Invalid result value is ignored rather than treated as trusted.
        assert_eq!(
            evaluate_macos_ssl_trust_entries(&[MacosTrustEntry {
                policy_name: Some("sslServer".to_owned()),
                policy_string: None,
                result: MacosTrustEntryResult::Invalid,
            }]),
            None
        );

        // Deny wins over TrustRoot within the same domain.
        assert_eq!(
            evaluate_macos_ssl_trust_entries(&[
                MacosTrustEntry {
                    policy_name: Some("sslServer".to_owned()),
                    policy_string: None,
                    result: MacosTrustEntryResult::TrustRoot,
                },
                MacosTrustEntry {
                    policy_name: Some("sslServer".to_owned()),
                    policy_string: None,
                    result: MacosTrustEntryResult::Deny,
                },
            ]),
            Some(MacosSslTrustDecision::Deny)
        );
    }

    #[test]
    fn sanitize_command_label_strips_bidi_override_characters() {
        let label = sanitize_command_label("lpm run build\u{202E}evil\u{200E}").unwrap();
        assert!(
            !label
                .chars()
                .any(lpm_broker_protocol::is_disallowed_ui_char)
        );
        assert_eq!(label, "lpm run build evil");
    }
}
