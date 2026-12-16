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
use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lpm_broker_client::BrokerClient;
use lpm_broker_protocol::{
    BrokerError, BrokerErrorCode, CloseSessionRequest, OpenSessionRequest, OpenedSession,
    RenewSessionRequest, RequestMode, SessionId,
};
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
use zeroize::Zeroizing;

/// Embedded Node.js startup proxy preload script (builtins only, <= 5 ms).
pub const BROKER_PRELOAD_SCRIPT: &str = include_str!("broker_preload.cjs");

/// Base-CA bundle cache format version (bump if composition changes).
const BASE_CA_CACHE_VERSION: u32 = 1;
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
/// Maximum time to wait for a previously bound PG port to stop listening before resuming.
const PG_RESUME_PORT_QUIET_WAIT: Duration = Duration::from_secs(2);

/// How a command interacts with Level-3 brokered credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BrokerPolicy {
    /// Open a live Level-3 session when the project environment has brokered
    /// bindings (all execution launchers: `run`, `dev`, `exec`, `test`, tasks,
    /// orchestrator services).
    #[default]
    Open,
    /// Inspect/describe brokered state without opening a live session.
    Describe,
    /// Omit brokered credentials (e.g. `env print`, `env export`, `env get`).
    Omit,
}

static ACTIVE_SESSIONS: LazyLock<Mutex<Vec<Weak<BrokerSessionInner>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

/// Closes every active Level-3 broker session registered in this process and
/// deletes their per-run `0700` directories.
pub fn close_all_active_sessions(cancel_queries: bool) {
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
    resume_base: OpenSessionRequest,
    pg_ports: BTreeMap<String, u16>,
    had_https: bool,
    run_dir: Option<PathBuf>,
    closed: AtomicBool,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    renew_thread: Mutex<Option<JoinHandle<()>>>,
}

impl BrokerSessionInner {
    fn close_now(&self, cancel_queries: bool) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let (lock, cvar) = &*self.stop_signal;
            if let Ok(mut stopped) = lock.lock() {
                *stopped = true;
                cvar.notify_all();
            }
        }
        if let Ok(mut handle_slot) = self.renew_thread.lock()
            && let Some(handle) = handle_slot.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
        let sid = self
            .session_id
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone());
        let mut client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"));
        let _ = client.close_session(&CloseSessionRequest {
            session_id: sid,
            cancel_queries,
        });
        if let Some(dir) = &self.run_dir {
            let _ = fs::remove_dir_all(dir);
        }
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

    /// Opens a Level-3 broker session when needed, activates `[lpm-session]`
    /// output masking for its ephemeral tokens, prints startup banners, and
    /// merges its trusted env vars with `existing_trusted` (preserving e.g.
    /// `exec`'s trusted `NODE_OPTIONS` alongside `--require lpm-proxy-preload.cjs`).
    #[allow(clippy::too_many_arguments)]
    pub fn open_for_layers(
        project_dir: &Path,
        environment: &str,
        values_environment: &str,
        vault_id_hint: Option<&str>,
        brokered: &lpm_vault::EffectiveBrokered,
        command_label: Option<&str>,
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
            command_label,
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

static PENDING_LOCAL_BIN_GUARDS: LazyLock<Mutex<Vec<BrokerRuntimeGuard>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

/// Retains a [`BrokerRuntimeGuard`] created by `build_local_bin_command*`
/// until `run_built_local_bin_command` completes (or process shutdown).
pub(crate) fn retain_local_bin_guard(guard: BrokerRuntimeGuard) {
    if guard.session.is_some()
        && let Ok(mut slot) = PENDING_LOCAL_BIN_GUARDS.lock()
    {
        slot.push(guard);
    }
}

/// Takes any retained local-bin broker guards so they stay alive for the
/// duration of `run_built_local_bin_command` and close immediately on return.
pub(crate) fn take_local_bin_guards() -> Vec<BrokerRuntimeGuard> {
    PENDING_LOCAL_BIN_GUARDS
        .lock()
        .map(|mut slot| std::mem::take(&mut *slot))
        .unwrap_or_default()
}

/// Opens a Level-3 broker session when `policy == BrokerPolicy::Open` and the
/// project's effective brokered mirror has active bindings for `environment`
/// (or fails closed when `EffectiveBrokered::FailClosed`).
#[allow(clippy::too_many_arguments)]
pub fn open_broker_session_if_needed(
    project_dir: &Path,
    environment: &str,
    values_environment: &str,
    vault_id_hint: Option<&str>,
    brokered: &lpm_vault::EffectiveBrokered,
    command_label: Option<&str>,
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

    let effective_env = if brokered_env_present(brokered, environment) {
        environment
    } else {
        values_environment
    };

    let base_request = OpenSessionRequest {
        home,
        vault_id,
        environment: effective_env.to_owned(),
        project_root: Some(project_dir.to_string_lossy().into_owned()),
        command_label: command_label.map(str::to_owned),
        binding_ids: None,
        requested_lifetime_secs: None,
        resume_ports: BTreeMap::new(),
        resume_session_id: None,
        resume_had_https: false,
        mode: RequestMode::Normal,
    };

    let mut client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"));
    let opened = open_session_with_locked_screen_fallback(&mut client, &base_request)?;

    let parent_env: HashMap<String, String> = std::env::vars().collect();
    let cache_root = broker_cache_root();
    materialize_broker_session_setup(
        opened,
        base_request,
        &cache_root,
        command_label,
        existing_trusted_node_options,
        &parent_env,
        child_vars_for_warnings,
    )
    .map(Some)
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
pub(crate) fn materialize_broker_session_setup(
    opened: OpenedSession,
    resume_base: OpenSessionRequest,
    cache_root: &Path,
    command_label: Option<&str>,
    existing_trusted_node_options: Option<&str>,
    parent_env: &HashMap<String, String>,
    child_vars_for_warnings: &HashMap<String, String>,
) -> Result<BrokerSessionSetup, LpmError> {
    let mut trusted_env: Vec<(String, String)> = Vec::new();
    let mut session_token_inputs: Vec<SecretInput> = Vec::new();
    let mut pg_ports: BTreeMap<String, u16> = BTreeMap::new();

    for pg in &opened.pg_grants {
        pg_ports.insert(pg.binding_id.clone(), pg.local_port);
        if !pg.session_token.is_empty() {
            session_token_inputs.push(SecretInput::session_token(
                pg.session_token.as_bytes().to_vec(),
            ));
        }
        for (k, v) in &pg.standin_env {
            trusted_env.push((k.clone(), v.as_str().to_owned()));
        }
    }

    let had_https = opened.http_proxy.is_some();
    let mut run_dir: Option<PathBuf> = None;

    if let Some(http) = &opened.http_proxy {
        if !http.proxy_token.is_empty() {
            session_token_inputs.push(SecretInput::session_token(
                http.proxy_token.as_bytes().to_vec(),
            ));
        }
        for (k, v) in &http.standins {
            trusted_env.push((k.clone(), v.clone()));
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

        let parent_https_proxy = env_lookup_ci(parent_env, "HTTPS_PROXY")
            .or_else(|| env_lookup_ci(parent_env, "https_proxy"));
        let lpm_session_proxy = compute_lpm_session_proxy_value(parent_https_proxy);

        let parent_no_proxy =
            env_lookup_ci(parent_env, "NO_PROXY").or_else(|| env_lookup_ci(parent_env, "no_proxy"));
        let effective_no_proxy = build_effective_no_proxy(parent_no_proxy, &http.bound_hosts);

        trusted_env.push(("HTTPS_PROXY".to_owned(), http.proxy_url.as_str().to_owned()));
        trusted_env.push(("https_proxy".to_owned(), http.proxy_url.as_str().to_owned()));
        trusted_env.push(("NO_PROXY".to_owned(), effective_no_proxy.clone()));
        trusted_env.push(("no_proxy".to_owned(), effective_no_proxy));
        trusted_env.push((
            lpm_http::LPM_SESSION_PROXY_ENV.to_owned(),
            lpm_session_proxy,
        ));
        trusted_env.push(("NODE_USE_ENV_PROXY".to_owned(), "1".to_owned()));

        for (var, path) in files.ca_env_vars {
            trusted_env.push((var, path.to_string_lossy().into_owned()));
        }

        if let Some(preload_path) = &files.preload_path {
            trusted_env.push((
                "NODE_OPTIONS".to_owned(),
                merge_trusted_node_options(existing_trusted_node_options, preload_path),
            ));
        }

        run_dir = Some(dir);
    }

    let banners = collect_broker_banners(&opened, child_vars_for_warnings, command_label);

    let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
    let inner = Arc::new(BrokerSessionInner {
        session_id: Mutex::new(opened.session_id.clone()),
        initial_opened: opened,
        resume_base,
        pg_ports,
        had_https,
        run_dir,
        closed: AtomicBool::new(false),
        stop_signal: Arc::clone(&stop_signal),
        renew_thread: Mutex::new(None),
    });

    // Register in the global active session registry for shutdown cleanup.
    if let Ok(mut reg) = ACTIVE_SESSIONS.lock() {
        reg.retain(|w| w.strong_count() > 0);
        reg.push(Arc::downgrade(&inner));
    }

    // Spawn lightweight lease-renewal / Agent-restart resume thread.
    let renew_weak = Arc::downgrade(&inner);
    let renew_stop = Arc::clone(&stop_signal);
    if let Ok(handle) = thread::Builder::new()
        .name("lpm-broker-renew".to_owned())
        .spawn(move || renewal_loop(renew_weak, renew_stop))
        && let Ok(mut slot) = inner.renew_thread.lock()
    {
        *slot = Some(handle);
    }

    Ok(BrokerSessionSetup {
        session: ActiveBrokerSession { inner },
        trusted_env,
        session_token_inputs,
        banners,
    })
}

fn renewal_loop(weak: Weak<BrokerSessionInner>, stop: Arc<(Mutex<bool>, Condvar)>) {
    let mut client = BrokerClient::from_env_or_system(env!("CARGO_PKG_VERSION"));
    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        if inner.closed.load(Ordering::Acquire) {
            return;
        }
        let now_ms = now_unix_ms();
        let remaining_ms = inner.initial_opened.expires_at_ms.saturating_sub(now_ms);
        let interval = Duration::from_millis((remaining_ms / 3).max(1))
            .clamp(MIN_RENEW_INTERVAL, MAX_RENEW_INTERVAL);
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
            Ok(resp) if resp.ok => continue,
            Ok(resp) => {
                let code = resp
                    .error
                    .as_ref()
                    .map_or(BrokerErrorCode::SessionNotFound, |e| e.code);
                if handle_renewal_failure(&mut client, &inner, &current_sid, code) {
                    continue;
                }
                return;
            }
            Err(err) => {
                if handle_renewal_failure(&mut client, &inner, &current_sid, err.code) {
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
        BrokerErrorCode::SessionNotFound
        | BrokerErrorCode::HelperUnresponsive
        | BrokerErrorCode::RelayUnavailable => {
            if inner.had_https {
                eprintln!(
                    "lpm: LPM Vault helper restarted; HTTPS credentials cannot resume silently — restart this command."
                );
                return false;
            }
            if inner.pg_ports.is_empty() {
                return false;
            }

            // Only attempt PostgreSQL port-preserving resume after probing confirms
            // nothing is still listening on any of the session's previous PG ports.
            let ports: Vec<u16> = inner.pg_ports.values().copied().collect();
            if !wait_for_pg_ports_quiet(&ports, PG_RESUME_PORT_QUIET_WAIT, &inner.closed) {
                return false;
            }

            let mut resume_req = inner.resume_base.clone();
            resume_req.resume_ports = inner.pg_ports.clone();
            resume_req.resume_session_id = Some(current_sid.clone());
            resume_req.resume_had_https = false;

            match client.open_session(&resume_req) {
                Ok(resp) if resp.ok => {
                    if let Some(resumed) = resp.session {
                        if let Ok(mut sid_guard) = inner.session_id.lock() {
                            *sid_guard = resumed.session_id;
                        }
                        tracing::info!(
                            "resumed brokered PostgreSQL session across LPM Vault helper restart"
                        );
                        return true;
                    }
                    false
                }
                Ok(resp) => {
                    if let Some(err) = resp.error {
                        eprintln!("lpm: brokered session could not resume: {}", err.message);
                    }
                    false
                }
                Err(err) => {
                    eprintln!("lpm: brokered session could not resume: {}", err.message);
                    false
                }
            }
        }
        _ => false,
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
/// `*.domain`, leading-dot `.domain`, bare domain suffixes, and `:port`
/// suffixes), then appending loopback and LPM's local suffixes.
pub fn build_effective_no_proxy(parent_no_proxy: Option<&str>, bound_hosts: &[String]) -> String {
    let normalized_bound: Vec<String> = bound_hosts
        .iter()
        .map(|h| normalize_host_for_match(h))
        .filter(|h| !h.is_empty())
        .collect();

    let mut kept: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(raw) = parent_no_proxy {
        for part in raw.split(',') {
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

    for local in ["127.0.0.1", "localhost", "::1", ".localhost", ".lpm.local"] {
        if seen.insert(local.to_owned()) {
            kept.push(local.to_owned());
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
    // Strip optional `:port` on non-IPv6 entries.
    if !norm.contains(']')
        && let Some((host_part, port_part)) = norm.rsplit_once(':')
        && port_part.chars().all(|c| c.is_ascii_digit())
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

    let suffix = if let Some(rest) = norm.strip_prefix("*.") {
        rest
    } else if let Some(rest) = norm.strip_prefix('.') {
        rest
    } else {
        norm.as_str()
    };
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
/// `lpm` invocations bypass the child broker session proxy and route through
/// the original upstream proxy (or direct if none was set).
pub fn compute_lpm_session_proxy_value(parent_https_proxy: Option<&str>) -> String {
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
/// broker's `--disable-warning=UNDICI-EHPA` and `--require` preload flag.
/// Never inherits untrusted parent `NODE_OPTIONS`.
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

    let mut parts: Vec<String> = Vec::with_capacity(3);
    if let Some(existing) = existing_trusted.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(existing.to_owned());
    }
    parts.push("--disable-warning=UNDICI-EHPA".to_owned());
    parts.push(require_flag);
    parts.join(" ")
}

/// Resolves the macOS `DARWIN_USER_CACHE_DIR` (or platform cache/temp fallback).
pub fn broker_cache_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(dir) = darwin_user_cache_dir() {
        return dir;
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("lpm");
    }
    std::env::temp_dir().join("lpm-cache")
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
/// after cleaning up any stale directories owned by dead PIDs.
pub fn create_per_run_broker_dir(cache_root: &Path) -> Result<PathBuf, LpmError> {
    let runs_root = cache_root.join("lpm-broker-runs");
    ensure_dir_0700(&runs_root)?;
    cleanup_stale_run_dirs(&runs_root);

    let pid = std::process::id();
    for _ in 0..8 {
        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let dir = runs_root.join(format!("run-{pid}-{}", hex::encode(suffix)));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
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

fn ensure_dir_0700(dir: &Path) -> Result<(), LpmError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!(
                "failed to prepare broker directory {}: {err}",
                dir.display()
            ),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })
}

/// Ensures the cached base CA bundle (`Mozilla roots + macOS admin/user SSL roots`)
/// exists under `<cache_root>/lpm-broker-ca/base-ca-bundle.pem`, rebuilding it
/// only when trust settings change.
pub fn ensure_cached_base_ca_bundle(cache_root: &Path) -> Result<PathBuf, LpmError> {
    let ca_dir = cache_root.join("lpm-broker-ca");
    ensure_dir_0700(&ca_dir)?;
    let bundle_path = ca_dir.join("base-ca-bundle.pem");
    let stamp_path = ca_dir.join("base-ca-bundle.stamp");
    let expected_stamp = compute_base_ca_stamp();

    if bundle_path.is_file()
        && fs::read_to_string(&stamp_path).is_ok_and(|s| s.trim() == expected_stamp)
    {
        return Ok(bundle_path);
    }

    let mut pem = String::with_capacity(256 * 1024);
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        append_der_as_pem(&mut pem, cert.as_ref());
    }
    #[cfg(target_os = "macos")]
    {
        append_macos_trusted_roots(&mut pem);
    }

    write_file_atomic_0600(&bundle_path, pem.as_bytes())?;
    let _ = write_file_atomic_0600(&stamp_path, expected_stamp.as_bytes());
    Ok(bundle_path)
}

fn compute_base_ca_stamp() -> String {
    let webpki_count = webpki_root_certs::TLS_SERVER_ROOT_CERTS.len();
    #[cfg(target_os = "macos")]
    {
        let sys_mtime = file_mtime_secs(Path::new("/Library/Keychains/System.keychain"));
        let admin_trust_mtime =
            file_mtime_secs(Path::new("/Library/Security/Trust Settings/Admin.plist"));
        let user_trust_mtime = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map_or(0, |h| file_mtime_secs(&h.join("Library/Keychains")));
        format!(
            "v{BASE_CA_CACHE_VERSION}:w{webpki_count}:s{sys_mtime}:a{admin_trust_mtime}:u{user_trust_mtime}"
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        format!("v{BASE_CA_CACHE_VERSION}:w{webpki_count}")
    }
}

#[cfg(target_os = "macos")]
fn file_mtime_secs(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

#[cfg(target_os = "macos")]
fn append_macos_trusted_roots(out: &mut String) {
    // Export certificates from System.keychain (admin-installed corporate roots)
    // when readable; non-fatal if unavailable in restricted test environments.
    if let Ok(output) = std::process::Command::new("/usr/bin/security")
        .args([
            "find-certificate",
            "-a",
            "-p",
            "/Library/Keychains/System.keychain",
        ])
        .output()
        && output.status.success()
        && let Ok(text) = std::str::from_utf8(&output.stdout)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        if !out.ends_with('\n') && !out.is_empty() {
            out.push('\n');
        }
        out.push_str(text);
    }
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
/// optional Node preload script into `run_dir`.
pub fn write_session_https_files(
    run_dir: &Path,
    cache_root: &Path,
    session_root_cert_pem: &str,
    preload_enabled: bool,
    parent_env: &HashMap<String, String>,
) -> Result<HttpsSessionFiles, LpmError> {
    let base_bundle_path = ensure_cached_base_ca_bundle(cache_root)?;
    let default_replacing_path = run_dir.join("ca-bundle.pem");
    copy_and_append_pem(
        &base_bundle_path,
        &default_replacing_path,
        session_root_cert_pem,
    )?;

    let default_additive_path = run_dir.join("extra-ca.pem");
    write_file_0600(
        &default_additive_path,
        ensure_trailing_newline(session_root_cert_pem).as_bytes(),
    )?;

    let mut ca_env_vars =
        Vec::with_capacity(REPLACING_CA_ENV_VARS.len() + ADDITIVE_CA_ENV_VARS.len());

    for var in REPLACING_CA_ENV_VARS {
        let target = if let Some(parent_path) = env_lookup_ci(parent_env, var)
            .map(Path::new)
            .filter(|p| is_readable_parent_ca_file(p))
        {
            let merged = run_dir.join(format!("ca-{}.pem", var.to_ascii_lowercase()));
            copy_and_append_pem(parent_path, &merged, session_root_cert_pem)?;
            merged
        } else {
            default_replacing_path.clone()
        };
        ca_env_vars.push((var.to_owned(), target));
    }

    for var in ADDITIVE_CA_ENV_VARS {
        let target = if let Some(parent_path) = env_lookup_ci(parent_env, var)
            .map(Path::new)
            .filter(|p| is_readable_parent_ca_file(p))
        {
            let merged = run_dir.join(format!("extra-{}.pem", var.to_ascii_lowercase()));
            copy_and_append_pem(parent_path, &merged, session_root_cert_pem)?;
            merged
        } else {
            default_additive_path.clone()
        };
        ca_env_vars.push((var.to_owned(), target));
    }

    let preload_path = if preload_enabled {
        let path = run_dir.join("lpm-proxy-preload.cjs");
        write_file_0600(&path, BROKER_PRELOAD_SCRIPT.as_bytes())?;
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
    let mut src_file = fs::File::open(src).map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to read base CA bundle {}: {err}", src.display()),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })?;
    std::io::copy(&mut src_file, &mut out).map_err(|err| {
        LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to copy base CA bundle: {err}"),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        )
    })?;
    out.write_all(b"\n")
        .and_then(|()| out.write_all(ensure_trailing_newline(extra_pem).as_bytes()))
        .map_err(|err| {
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
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut suffix = [0u8; 6];
    rand::rng().fill_bytes(&mut suffix);
    let tmp = parent.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        hex::encode(suffix)
    ));
    write_file_0600(&tmp, bytes)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(LpmError::env_broker(
            ENV_BROKER_RELAY_UNAVAILABLE,
            format!("failed to commit {}: {err}", path.display()),
            None,
            Some("broker_session".to_owned()),
            None,
            None,
        ));
    }
    Ok(())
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

/// Collects non-secret startup banners and warnings for a Level-3 session:
/// - PostgreSQL privilege warnings (once per binding)
/// - Transaction-pooler migration banner (`<KEY> → transaction pooler (<target>); migrations need DIRECT_URL`)
/// - Docker Compose container loopback hint (`host.docker.internal`)
/// - SDK base-URL host-mismatch warnings (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, ...)
pub fn collect_broker_banners(
    opened: &OpenedSession,
    child_vars: &HashMap<String, String>,
    command_hint: Option<&str>,
) -> Vec<String> {
    let mut banners = Vec::new();
    let cmd_lower = command_hint.unwrap_or("").to_ascii_lowercase();
    let is_migration = is_migration_command(&cmd_lower);
    let is_docker_compose =
        cmd_lower.contains("docker compose") || cmd_lower.contains("docker-compose");

    for pg in &opened.pg_grants {
        for warning in &pg.warnings {
            banners.push(format!("lpm: {}: {warning}", pg.env_key));
        }
        if is_migration && pg.connection_mode == PgConnectionMode::TransactionPooler {
            banners.push(format!(
                "lpm: {} → transaction pooler ({}); migrations need DIRECT_URL",
                pg.env_key, pg.target_label
            ));
        }
    }

    if is_docker_compose && (!opened.pg_grants.is_empty() || opened.http_proxy.is_some()) {
        banners.push(
            "lpm: containers started by docker compose cannot reach 127.0.0.1 on the host; route brokered endpoints through host.docker.internal".to_owned(),
        );
    }

    if let Some(http) = &opened.http_proxy {
        let bound_keys: BTreeSet<String> = http.standins.keys().cloned().collect();
        banners.extend(collect_base_url_warnings(
            child_vars,
            &http.bound_hosts,
            &bound_keys,
        ));
    }

    banners
}

/// Checks known SDK base-URL environment variables in `child_vars` and warns
/// whenever one points at a host that has no matching binding in `bound_hosts`
/// while a corresponding provider key is bound in this session.
pub fn collect_base_url_warnings(
    child_vars: &HashMap<String, String>,
    bound_hosts: &[String],
    bound_env_keys: &BTreeSet<String>,
) -> Vec<String> {
    if bound_hosts.is_empty() || bound_env_keys.is_empty() {
        return Vec::new();
    }
    let normalized_bound: BTreeSet<String> = bound_hosts
        .iter()
        .map(|h| normalize_host_for_match(h))
        .filter(|h| !h.is_empty())
        .collect();

    let mut warnings = Vec::new();
    for &(var_name, key_prefixes) in KNOWN_SDK_BASE_URL_VARS {
        let has_matching_key = bound_env_keys.iter().any(|k| {
            let upper = k.to_ascii_uppercase();
            key_prefixes.iter().any(|p| upper.starts_with(p))
        });
        if !has_matching_key {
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
        if norm_host.is_empty() || normalized_bound.contains(&norm_host) {
            continue;
        }
        warnings.push(format!(
            "lpm: warning: {var_name} points to {norm_host}, which has no brokered HTTPS binding in this session; requests there will not receive substituted credentials"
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
        eprintln!("{line}");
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

/// Ensures `Zeroizing` import stays used on all targets (also available for
/// future ephemeral secret helpers).
#[allow(dead_code)]
fn _zeroize_marker(s: Zeroizing<String>) -> usize {
    s.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_broker_protocol::{EnvironmentClass, HttpProxyGrant, PgStandinGrant};

    #[test]
    fn build_effective_no_proxy_strips_exact_wildcard_suffix_and_port_matches_for_bound_hosts() {
        let bound = vec!["api.openai.com".to_owned(), "api.stripe.com".to_owned()];
        let parent = Some(
            "*,*.openai.com,.stripe.com,API.OPENAI.COM:443,stripe.com,internal.corp.local,10.0.0.0/8",
        );
        let result = build_effective_no_proxy(parent, &bound);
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
        assert!(parts.contains(&".lpm.local"));
    }

    #[test]
    fn compute_lpm_session_proxy_value_preserves_upstream_and_drops_broker_loopback() {
        assert_eq!(
            compute_lpm_session_proxy_value(None),
            lpm_http::LPM_SESSION_PROXY_DIRECT
        );
        assert_eq!(
            compute_lpm_session_proxy_value(Some("http://lpm:secret@127.0.0.1:23552")),
            lpm_http::LPM_SESSION_PROXY_DIRECT
        );
        assert_eq!(
            compute_lpm_session_proxy_value(Some("http://corp.proxy:8080")),
            "http://corp.proxy:8080"
        );
    }

    #[test]
    fn merge_trusted_node_options_keeps_trusted_loader_and_quotes_spaces() {
        let with_spaces = Path::new("/tmp/run dir/lpm-proxy-preload.cjs");
        let merged = merge_trusted_node_options(Some("--import=/trusted/ts.mjs"), with_spaces);
        assert!(merged.contains("--import=/trusted/ts.mjs"));
        assert!(merged.contains("--disable-warning=UNDICI-EHPA"));
        assert!(merged.contains("--require=\"/tmp/run dir/lpm-proxy-preload.cjs\""));
    }

    #[test]
    fn per_run_dir_is_0700_cleans_dead_pid_dirs_and_appends_session_ca_to_cached_base() {
        let tmp = tempfile::tempdir().unwrap();
        let runs_root = tmp.path().join("lpm-broker-runs");
        fs::create_dir_all(&runs_root).unwrap();

        // Plant a stale run directory for a PID that cannot exist.
        let stale = runs_root.join("run-99999999-deadbeef");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("ca-bundle.pem"), b"stale").unwrap();

        let run_dir = create_per_run_broker_dir(tmp.path()).unwrap();
        assert!(!stale.exists(), "stale dead-PID run dir must be cleaned up");
        #[cfg(unix)]
        {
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

    #[test]
    fn collect_broker_banners_reports_pooler_migration_docker_compose_and_base_url_mismatch() {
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
                warnings: vec!["SUPERUSER role can take over the server".to_owned()],
            }],
            http_proxy: Some(HttpProxyGrant {
                local_port: 23553,
                proxy_url: Zeroizing::new("http://lpm:tok@127.0.0.1:23553".to_owned()),
                proxy_token: Zeroizing::new("tok".to_owned()),
                root_cert_pem: String::new(),
                bound_hosts: vec!["api.openai.com".to_owned()],
                standins: BTreeMap::from([("OPENAI_API_KEY".to_owned(), "sk-lpm123".to_owned())]),
            }),
            preload_enabled: true,
        };

        let child_vars = HashMap::from([(
            "OPENAI_BASE_URL".to_owned(),
            "https://proxy.custom.example/v1".to_owned(),
        )]);

        let migration_banners =
            collect_broker_banners(&opened, &child_vars, Some("prisma migrate dev"));
        assert!(
            migration_banners
                .iter()
                .any(|b| b.contains("SUPERUSER role"))
        );
        assert!(
            migration_banners
                .iter()
                .any(|b| b.contains("transaction pooler") && b.contains("DIRECT_URL"))
        );
        assert!(
            migration_banners
                .iter()
                .any(|b| b.contains("OPENAI_BASE_URL") && b.contains("proxy.custom.example"))
        );

        let docker_banners =
            collect_broker_banners(&opened, &child_vars, Some("docker compose up"));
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
}
