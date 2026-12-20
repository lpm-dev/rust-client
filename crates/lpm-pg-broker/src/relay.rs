//! Async PostgreSQL credential broker session listener and connection relay.
//!
//! Architecture per v1 §6, v4 §7, and Appendix D:
//! - Loopback-only listener strictly within the frozen broker port block
//!   (`23552..=23615`).
//! - Startup-phase codec with local SCRAM-SHA-256 (4096 iterations), lazy
//!   ephemeral P-256 local TLS (both SSLRequest and direct TLS), protocol 3.0
//!   and 3.2 negotiated independently per leg, variable-length cancel mapping
//!   over upstream TLS, and per-session connection / handshake / auth limits.
//! - Post-startup relay using 8 KiB initial buffers (grown up to 64 KiB on
//!   demand and shrunk back to 8 KiB after spikes or idle silence to stay
//!   within §14's <= 64 KiB idle connection budget), with coalesced backend
//!   message-boundary tracking, explicit TLS flushes under backpressure,
//!   6543 transaction-pooler hint injection, and clean mid-stream revocation
//!   within <= 100 ms.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use lpm_broker_protocol::{PORT_BLOCK_END, PORT_BLOCK_START};
use lpm_env_companion::brokered::{
    PgConnectionMode, PgUpstreamAuth, PgUpstreamTrust, PostgresqlBinding,
};
use parking_lot::Mutex;
use rand::Rng as _;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OnceCell, Semaphore, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::checks::{
    CatalogReadability, EndCheckCircuitBreaker, EndCheckOutcome, RolePrivilegeReport,
    SessionSnapshot, TouchedDatabases, capture_opening_inspection, capture_snapshot,
    diff_cluster_wide_snapshots, diff_snapshots, end_check_delay, end_check_startup_options,
    evaluate_end_check_result,
};
#[cfg(unix)]
use crate::connect::{
    CancelTarget, DEFAULT_CONNECT_TIMEOUT, UnixUpstreamConnector, UpstreamTransport,
    dial_cancel_target_with_connector, dial_upstream_with_connector,
};
#[cfg(not(unix))]
use crate::connect::{
    CancelTarget, DEFAULT_CONNECT_TIMEOUT, UpstreamTransport, dial_cancel_target, dial_upstream,
};
use crate::scram::{
    ChannelBinding, DEFAULT_LOCAL_SCRAM_ITERATIONS, MECH_SCRAM_SHA_256, MECH_SCRAM_SHA_256_PLUS,
    ScramClient, ScramKeyCache, ScramServer, ScramVerifier,
};
use crate::standin::{PgStandInEnv, build_standin_env, generate_session_token};
use crate::tls::{
    build_ephemeral_local_tls_config, build_upstream_tls_config, classify_upstream_tls_error,
    tls_server_end_point_hash,
};
use crate::wire::{
    AuthMessage, ErrorFields, InitialPacket, MAX_BACKEND_MESSAGE_BYTES, MAX_STARTUP_MESSAGE_BYTES,
    MAX_STARTUP_PACKET_BYTES, PROTOCOL_V3_0, PROTOCOL_V3_2, WireError, decode_auth_message,
    decode_backend_key_data, decode_negotiate_protocol_minor, decode_sasl_initial_response,
    encode_auth_ok, encode_auth_sasl, encode_auth_sasl_continue, encode_auth_sasl_final,
    encode_backend_key_data, encode_cancel_request, encode_error_response,
    encode_negotiate_protocol_version, encode_sasl_initial_response, encode_ssl_request,
    encode_startup_message, filter_startup_params, maybe_inject_tx_pooler_hint, preserved_sqlstate,
    push_typed_message, read_initial_packet_counted, read_typed_message, send_fatal,
    write_typed_message,
};

/// Initial per-direction relay buffer size (Appendix D: 8 KiB to meet <= 64 KiB idle budget).
pub const INITIAL_RELAY_BUF_BYTES: usize = 8 * 1024;
/// Peak per-direction relay buffer size during large bursts; shrunk back afterward.
pub const MAX_RELAY_BUF_BYTES: usize = 64 * 1024;
/// Idle silence duration after which grown relay buffers shrink back to 8 KiB.
const IDLE_SHRINK_DELAY: Duration = Duration::from_secs(2);
/// Maximum handshake duration from TCP accept to ReadyForQuery (v1 §6: 10 s).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Wait time for a per-session connection slot before returning 53300 (v1 §6: 5 s).
pub const CONNECTION_SLOT_WAIT: Duration = Duration::from_secs(5);
/// Maximum time `s2c` waits for an in-flight backend frame to finish once revoked.
const REVOKE_FRAME_DRAIN_TIMEOUT: Duration = Duration::from_millis(40);
/// Maximum time `s2c` spends writing FATAL 57P01 and shutting down on revoke.
const REVOKE_FATAL_WRITE_TIMEOUT: Duration = Duration::from_millis(25);
/// Maximum time `revoke()` waits for local connection teardown and fast cancels.
/// Kept strictly below `LPMRelayCore`'s 85 ms concurrent revoke budget so PG
/// teardown always completes its own drain + force-abort before the outer budget.
const REVOKE_TOTAL_WAIT_BUDGET: Duration = Duration::from_millis(65);
/// Maximum time `s2c` drains after clean (non-revoked) `c2s` half-close.
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum cancel requests accepted per second per session (per bucket).
const MAX_CANCELS_PER_SECOND: u32 = 32;
/// Maximum failed local SCRAM attempts before short backoff throttle engages.
const AUTH_THROTTLE_THRESHOLD: u32 = 3;
/// Maximum simultaneous accepted sockets in unauthenticated local handshake.
const MAX_PENDING_HANDSHAKES: usize = 64;
/// Maximum authenticated local sockets concurrently waiting for a connection slot.
const MAX_SLOT_WAITERS: usize = 128;
/// Maximum concurrent upstream cancel forwarding dials.
const MAX_CONCURRENT_CANCEL_DIALS: usize = 16;
/// Maximum concurrent bounded FATAL rejection writers when handshake cap is full.
const MAX_CONCURRENT_REJECTIONS: usize = 16;
/// Maximum buffered upstream startup messages before ReadyForQuery.
const MAX_UPSTREAM_STARTUP_MESSAGES: usize = 128;
/// Maximum cumulative payload bytes buffered during upstream startup.
const MAX_UPSTREAM_STARTUP_BYTES: usize = 128 * 1024;
/// Process-wide bound on concurrent blocking PBKDF2 derivations.
const MAX_CONCURRENT_PBKDF2: usize = 8;

fn pbkdf2_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_PBKDF2)))
}

#[derive(Debug, Error)]
pub enum RelayError {
    #[error(
        "requested local port {0} is outside the frozen broker port block ({PORT_BLOCK_START}..={PORT_BLOCK_END})"
    )]
    PortOutsideBlock(u16),
    #[error("no free port available in broker port block ({PORT_BLOCK_START}..={PORT_BLOCK_END})")]
    NoFreePort,
    #[error("failed to bind local PostgreSQL broker listener: {0}")]
    Bind(#[from] std::io::Error),
    #[error("TLS configuration error: {0}")]
    Tls(#[from] crate::tls::TlsConfigError),
    #[error("SCRAM verifier error: {0}")]
    Scram(#[from] crate::scram::ScramError),
    #[error("invalid PostgreSQL binding: {0}")]
    InvalidBinding(String),
}

/// Configuration for starting one brokered PostgreSQL session.
#[derive(Clone)]
pub struct PgSessionConfig {
    pub binding_label: String,
    pub binding: PostgresqlBinding,
    pub upstream_password: Zeroizing<Vec<u8>>,
    /// Explicit local port in `23552..=23615`, or `None` to pick the first free port in block.
    pub listen_port: Option<u16>,
    /// Optional pre-generated 256-bit `lpms_...` session token supplied by the
    /// Agent (used on initial grant and Relay restart continuity). When `None`,
    /// a fresh token is generated locally.
    pub session_token: Option<Zeroizing<String>>,
    /// Maximum concurrent client connections for this session (default 32).
    pub max_connections: u32,
    /// Local SCRAM-SHA-256 iteration count (default 4096).
    pub local_scram_iterations: u32,
    /// Upstream connect timeout (default 10 s).
    pub connect_timeout: Duration,
    /// When true, captures opening privilege report + catalog snapshot on the
    /// first upstream connection for each touched database.
    pub capture_opening_inspection: bool,
    /// Persisted SCRAM-SHA-256-PLUS pin from earlier sessions on this binding.
    pub initial_scram_plus_pin: bool,
    /// Shared per-credential-group circuit breaker so at most ONE `28P01` ever
    /// reaches an upstream server across sessions and end checks.
    pub circuit_breaker: Option<Arc<Mutex<EndCheckCircuitBreaker>>>,
    /// When true (default), `run_end_check` waits `end_check_delay(...)` before
    /// probing Supavisor custom-role bindings.
    pub apply_supavisor_delay: bool,
    /// Optional delegate for opening Unix-domain PostgreSQL upstream sockets
    /// when running inside a sandboxed Relay.
    #[cfg(unix)]
    pub unix_upstream_connector: Option<UnixUpstreamConnector>,
}

impl std::fmt::Debug for PgSessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgSessionConfig")
            .field("binding_label", &self.binding_label)
            .field("host", &self.binding.host)
            .field("port", &self.binding.port)
            .field("database", &self.binding.database)
            .field("user", &self.binding.user)
            .field("listen_port", &self.listen_port)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

impl PgSessionConfig {
    pub fn new(
        binding_label: impl Into<String>,
        binding: PostgresqlBinding,
        upstream_password: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            binding_label: binding_label.into(),
            binding,
            upstream_password,
            listen_port: None,
            session_token: None,
            max_connections: 32,
            local_scram_iterations: DEFAULT_LOCAL_SCRAM_ITERATIONS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            capture_opening_inspection: true,
            initial_scram_plus_pin: false,
            circuit_breaker: None,
            apply_supavisor_delay: true,
            #[cfg(unix)]
            unix_upstream_connector: None,
        }
    }
}

#[derive(Clone)]
struct ActiveCancelEntry {
    conn_id: u64,
    local_pid: i32,
    local_secret: Zeroizing<Vec<u8>>,
    upstream_pid: i32,
    upstream_secret: Zeroizing<Vec<u8>>,
    target: CancelTarget,
}

struct CancelRateLimiter {
    window_start: Instant,
    count: u32,
}

impl CancelRateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self) -> bool {
        if self.window_start.elapsed() >= Duration::from_secs(1) {
            self.window_start = Instant::now();
            self.count = 0;
        }
        if self.count >= MAX_CANCELS_PER_SECOND {
            return false;
        }
        self.count += 1;
        true
    }
}

struct SessionShared {
    binding_label: String,
    binding: PostgresqlBinding,
    upstream_password: Zeroizing<Vec<u8>>,
    scram_key_cache: Arc<ScramKeyCache>,
    verifier: ScramVerifier,
    upstream_tls: Option<Arc<ClientConfig>>,
    local_tls: OnceCell<Arc<ServerConfig>>,
    max_connections: u32,
    conn_semaphore: Arc<Semaphore>,
    handshake_semaphore: Arc<Semaphore>,
    slot_wait_semaphore: Arc<Semaphore>,
    cancel_forward_semaphore: Arc<Semaphore>,
    rejection_semaphore: Arc<Semaphore>,
    connect_timeout: Duration,
    capture_opening_inspection: bool,
    apply_supavisor_delay: bool,
    /// Set once the upstream has authenticated with SCRAM-SHA-256-PLUS (or
    /// seeded from a persisted pin / `PgUpstreamAuth::ScramPlus`); refuses any
    /// subsequent downgrade to plain SCRAM or cleartext.
    seen_scram_plus: AtomicBool,
    /// Set once upstream advertises `server_version` >= 18 and has not downgraded
    /// protocol 3.2 via `NegotiateProtocolVersion` or `0A000`.
    upstream_supports_v3_2: AtomicBool,
    /// Sticky latch set once upstream downgrades 3.2 -> 3.0 so a later
    /// `ParameterStatus("server_version") >= 18` cannot re-enable 3.2.
    upstream_v3_2_downgraded: AtomicBool,
    observed_server_version_major: AtomicU32,
    revoked: AtomicBool,
    revoke_tx: watch::Sender<bool>,
    active_connections: AtomicUsize,
    connections_drained: Notify,
    active_conn_tasks: Mutex<BTreeMap<u64, AbortHandle>>,
    failed_auth_count: AtomicU32,
    next_conn_id: AtomicU64,
    active_cancels: Mutex<Vec<ActiveCancelEntry>>,
    valid_cancel_rate: Mutex<CancelRateLimiter>,
    unknown_cancel_rate: Mutex<CancelRateLimiter>,
    touched_databases: Mutex<TouchedDatabases>,
    /// Serializes opening inspection so concurrent first connections wait until
    /// the pre-client baseline finishes before receiving `ReadyForQuery`.
    inspection_lock: tokio::sync::Mutex<()>,
    /// Databases whose opening inspection failed (never replaced by a late baseline).
    opening_inspection_failed: Mutex<BTreeSet<String>>,
    /// True once any local client has reached `ReadyForQuery` (can run SQL).
    client_reached_ready: AtomicBool,
    /// Earliest cluster-wide baseline captured strictly before any client reached `ReadyForQuery`.
    earliest_cluster_baseline: Mutex<Option<SessionSnapshot>>,
    privilege_report: Mutex<Option<RolePrivilegeReport>>,
    opening_snapshots: Mutex<BTreeMap<String, SessionSnapshot>>,
    circuit_breaker: Arc<Mutex<EndCheckCircuitBreaker>>,
    #[cfg(unix)]
    unix_upstream_connector: Option<UnixUpstreamConnector>,
}

struct ActiveConnectionGuard {
    shared: Arc<SessionShared>,
    task_id: u64,
}

impl ActiveConnectionGuard {
    fn enter(shared: &Arc<SessionShared>, task_id: u64) -> Self {
        shared.active_connections.fetch_add(1, Ordering::AcqRel);
        Self {
            shared: Arc::clone(shared),
            task_id,
        }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.shared.active_conn_tasks.lock().remove(&self.task_id);
        if self
            .shared
            .active_connections
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            self.shared.connections_drained.notify_waiters();
        }
    }
}

impl SessionShared {
    async fn local_tls_config(&self) -> Result<Arc<ServerConfig>, crate::tls::TlsConfigError> {
        let cfg = self
            .local_tls
            .get_or_try_init(|| async {
                tokio::task::spawn_blocking(build_ephemeral_local_tls_config)
                    .await
                    .map_err(|e| crate::tls::TlsConfigError::EphemeralCert(e.to_string()))?
            })
            .await?;
        Ok(Arc::clone(cfg))
    }

    fn uses_upstream_tls(&self) -> bool {
        !self.binding.plaintext_loopback
            && !self.binding.allow_local_vm_bridge_plaintext
            && self.binding.unix_socket_path.is_none()
    }

    fn observed_major_version(&self) -> Option<u16> {
        let v = self.observed_server_version_major.load(Ordering::Relaxed);
        if v == 0 {
            self.binding.server_version_major
        } else {
            u16::try_from(v).ok()
        }
    }

    fn register_cancel(&self, entry: ActiveCancelEntry) {
        self.active_cancels.lock().push(entry);
    }

    fn unregister_cancel(&self, conn_id: u64) {
        self.active_cancels.lock().retain(|e| e.conn_id != conn_id);
    }

    fn abort_all_active_tasks(&self) {
        let handles = std::mem::take(&mut *self.active_conn_tasks.lock());
        for handle in handles.into_values() {
            handle.abort();
        }
    }

    /// Constant-time lookup across active cancel entries with separate rate
    /// limits for matched vs. unknown keys so forged cancel floods cannot
    /// starve legitimate cancels.
    fn lookup_cancel_constant_time(&self, pid: i32, secret: &[u8]) -> Option<ActiveCancelEntry> {
        let matched = {
            let entries = self.active_cancels.lock();
            let mut found: Option<ActiveCancelEntry> = None;
            for entry in entries.iter() {
                let pid_eq = entry.local_pid.to_be_bytes().ct_eq(&pid.to_be_bytes());
                let secret_eq = if entry.local_secret.len() == secret.len() {
                    entry.local_secret.as_slice().ct_eq(secret)
                } else {
                    subtle::Choice::from(0)
                };
                if (pid_eq & secret_eq).unwrap_u8() == 1 {
                    found = Some(entry.clone());
                }
            }
            found
        };

        if let Some(entry) = matched {
            if self.valid_cancel_rate.lock().allow() {
                Some(entry)
            } else {
                None
            }
        } else {
            let _ = self.unknown_cancel_rate.lock().allow();
            None
        }
    }

    fn needs_opening_inspection(&self, database: &str) -> bool {
        if !self.capture_opening_inspection {
            return false;
        }
        if self.opening_snapshots.lock().contains_key(database) {
            return false;
        }
        if self.opening_inspection_failed.lock().contains(database) {
            return false;
        }
        true
    }
}

/// Live brokered PostgreSQL session handle.
pub struct PgBrokerSession {
    port: u16,
    standin: PgStandInEnv,
    session_token: Zeroizing<String>,
    shared: Arc<SessionShared>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
}

impl PgBrokerSession {
    /// Starts a new brokered PostgreSQL session listening on `127.0.0.1:<port>`
    /// inside the frozen broker port block (`23552..=23615`).
    pub async fn start(config: PgSessionConfig) -> Result<Self, RelayError> {
        Self::start_with_listener(config, None).await
    }

    /// Starts a new brokered PostgreSQL session using an optional pre-bound
    /// loopback listener passed from the Agent (for example via `xpc_fd_create`).
    pub async fn start_with_listener(
        config: PgSessionConfig,
        prebound_listener: Option<std::net::TcpListener>,
    ) -> Result<Self, RelayError> {
        config
            .binding
            .validate(&config.binding_label)
            .map_err(|e| RelayError::InvalidBinding(e.to_string()))?;

        let listener = match prebound_listener {
            Some(std_listener) => {
                let addr = std_listener.local_addr()?;
                if !addr.ip().is_loopback() {
                    return Err(RelayError::InvalidBinding(format!(
                        "prebound listener address {addr} is not loopback"
                    )));
                }
                if !(PORT_BLOCK_START..=PORT_BLOCK_END).contains(&addr.port()) {
                    return Err(RelayError::PortOutsideBlock(addr.port()));
                }
                if let Some(expected) = config.listen_port
                    && addr.port() != expected
                {
                    return Err(RelayError::InvalidBinding(format!(
                        "prebound listener port {} does not match granted port {expected}",
                        addr.port()
                    )));
                }
                std_listener.set_nonblocking(true)?;
                TcpListener::from_std(std_listener)?
            }
            None => bind_in_port_block(config.listen_port).await?,
        };
        let port = listener.local_addr()?.port();

        let session_token = match config.session_token {
            Some(tok) => {
                if tok.len() < 16 {
                    return Err(RelayError::InvalidBinding(
                        "supplied session_token must be at least 16 bytes".to_owned(),
                    ));
                }
                tok
            }
            None => generate_session_token(),
        };
        let token_for_hash = session_token.clone();
        let scram_iters = config.local_scram_iterations;
        let verifier = tokio::task::spawn_blocking(move || {
            ScramVerifier::from_token(&token_for_hash, scram_iters)
        })
        .await
        .map_err(|e| RelayError::InvalidBinding(format!("SCRAM verifier task failed: {e}")))??;

        let standin = build_standin_env(&config.binding, port, &session_token);

        let uses_tls = !config.binding.plaintext_loopback
            && !config.binding.allow_local_vm_bridge_plaintext
            && config.binding.unix_socket_path.is_none();
        let upstream_tls = if uses_tls {
            let trust = config.binding.trust.clone();
            let cfg = tokio::task::spawn_blocking(move || build_upstream_tls_config(&trust))
                .await
                .map_err(|e| {
                    RelayError::InvalidBinding(format!("TLS config task failed: {e}"))
                })??;
            Some(cfg)
        } else {
            None
        };

        let upstream_v3_2 = config
            .binding
            .server_version_major
            .is_some_and(|major| major >= 18);
        let initial_plus_pin = config.initial_scram_plus_pin
            || config.binding.upstream_auth == PgUpstreamAuth::ScramPlus;
        let max_conns = config.max_connections.clamp(1, 256);
        let (revoke_tx, _revoke_rx) = watch::channel(false);
        let circuit_breaker = config
            .circuit_breaker
            .unwrap_or_else(|| Arc::new(Mutex::new(EndCheckCircuitBreaker::new())));

        let shared = Arc::new(SessionShared {
            binding_label: config.binding_label,
            binding: config.binding,
            upstream_password: config.upstream_password,
            scram_key_cache: Arc::new(ScramKeyCache::new()),
            verifier,
            upstream_tls,
            local_tls: OnceCell::new(),
            max_connections: max_conns,
            conn_semaphore: Arc::new(Semaphore::new(max_conns as usize)),
            handshake_semaphore: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            slot_wait_semaphore: Arc::new(Semaphore::new(MAX_SLOT_WAITERS)),
            cancel_forward_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CANCEL_DIALS)),
            rejection_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_REJECTIONS)),
            connect_timeout: config.connect_timeout,
            capture_opening_inspection: config.capture_opening_inspection,
            apply_supavisor_delay: config.apply_supavisor_delay,
            seen_scram_plus: AtomicBool::new(initial_plus_pin),
            upstream_supports_v3_2: AtomicBool::new(upstream_v3_2),
            upstream_v3_2_downgraded: AtomicBool::new(false),
            observed_server_version_major: AtomicU32::new(0),
            revoked: AtomicBool::new(false),
            revoke_tx,
            active_connections: AtomicUsize::new(0),
            connections_drained: Notify::new(),
            active_conn_tasks: Mutex::new(BTreeMap::new()),
            failed_auth_count: AtomicU32::new(0),
            next_conn_id: AtomicU64::new(1),
            active_cancels: Mutex::new(Vec::new()),
            valid_cancel_rate: Mutex::new(CancelRateLimiter::new()),
            unknown_cancel_rate: Mutex::new(CancelRateLimiter::new()),
            touched_databases: Mutex::new(TouchedDatabases::default()),
            inspection_lock: tokio::sync::Mutex::new(()),
            opening_inspection_failed: Mutex::new(BTreeSet::new()),
            client_reached_ready: AtomicBool::new(false),
            earliest_cluster_baseline: Mutex::new(None),
            privilege_report: Mutex::new(None),
            opening_snapshots: Mutex::new(BTreeMap::new()),
            circuit_breaker,
            #[cfg(unix)]
            unix_upstream_connector: config.unix_upstream_connector,
        });

        let accept_shared = Arc::clone(&shared);
        let accept_task = tokio::spawn(async move {
            accept_loop(listener, accept_shared).await;
        });

        Ok(Self {
            port,
            standin,
            session_token,
            shared,
            accept_task: Mutex::new(Some(accept_task)),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn standin_env(&self) -> &PgStandInEnv {
        &self.standin
    }

    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    pub fn seen_scram_plus(&self) -> bool {
        self.shared.seen_scram_plus.load(Ordering::Acquire)
    }

    pub fn touched_databases(&self) -> Vec<String> {
        self.shared.touched_databases.lock().list()
    }

    pub fn privilege_report(&self) -> Option<RolePrivilegeReport> {
        self.shared.privilege_report.lock().clone()
    }

    pub fn opening_snapshots(&self) -> BTreeMap<String, SessionSnapshot> {
        self.shared.opening_snapshots.lock().clone()
    }

    pub fn is_revoked(&self) -> bool {
        self.shared.revoked.load(Ordering::Acquire)
    }

    /// Dispatches bounded-concurrency upstream PostgreSQL `CancelRequest`s for
    /// every currently active connection in this session without revoking the
    /// session listener itself.
    pub async fn cancel_active_queries(&self) -> usize {
        let entries: Vec<ActiveCancelEntry> = self.shared.active_cancels.lock().clone();
        let entry_count = entries.len();
        if entry_count == 0 {
            return 0;
        }
        let shared_for_cancels = Arc::clone(&self.shared);
        let cancel_driver = tokio::spawn(async move {
            let mut join_set = tokio::task::JoinSet::new();
            for entry in entries {
                let shared = Arc::clone(&shared_for_cancels);
                let sem = Arc::clone(&shared_for_cancels.cancel_forward_semaphore);
                join_set.spawn(async move {
                    if let Ok(_permit) = sem.acquire_owned().await {
                        let _ = forward_upstream_cancel(&shared, &entry).await;
                    }
                });
            }
            while join_set.join_next().await.is_some() {}
        });
        let _ = timeout_at(Instant::now() + REVOKE_TOTAL_WAIT_BUDGET, cancel_driver).await;
        entry_count
    }

    /// Revokes the session immediately:
    /// 1. Marks the session revoked and wakes all active handshakes and relays
    ///    to send FATAL `57P01` at the next message boundary and close.
    /// 2. Stops accepting new connections and waits for the listener task to exit.
    /// 3. Dispatches bounded-concurrency upstream `CancelRequest`s for every
    ///    active connection, waits within the <= 100 ms revoke budget, and
    ///    force-aborts any remaining backpressured connection tasks so no
    ///    upstream socket or open transaction outlives revocation.
    pub async fn revoke(&self) -> usize {
        self.revoke_with_options(true).await
    }

    /// Revokes this session with optional upstream `CancelRequest` dispatch.
    /// Cancellation-safe: even if the caller drops this future early on an
    /// outer timeout, the drop guard immediately aborts all remaining active
    /// connection tasks so no upstream socket outlives revocation.
    pub async fn revoke_with_options(&self, cancel_queries: bool) -> usize {
        struct AbortOnDrop<'a>(&'a SessionShared);
        impl Drop for AbortOnDrop<'_> {
            fn drop(&mut self) {
                self.0.abort_all_active_tasks();
            }
        }

        self.shared.revoked.store(true, Ordering::Release);
        let _abort_guard = AbortOnDrop(&self.shared);
        // Snapshot active cancels BEFORE waking relays so fast local teardown
        // cannot unregister an entry before we dispatch its upstream cancel.
        let entries: Vec<ActiveCancelEntry> = if cancel_queries {
            self.shared.active_cancels.lock().clone()
        } else {
            Vec::new()
        };
        let entry_count = entries.len();
        let _ = self.shared.revoke_tx.send(true);
        let accept_handle = self.accept_task.lock().take();
        if let Some(handle) = accept_handle {
            handle.abort();
            let _ = handle.await;
        }
        let deadline = Instant::now() + REVOKE_TOTAL_WAIT_BUDGET;

        let cancel_driver = if cancel_queries && !entries.is_empty() {
            let shared_for_cancels = Arc::clone(&self.shared);
            Some(tokio::spawn(async move {
                let mut join_set = tokio::task::JoinSet::new();
                for entry in entries {
                    let shared = Arc::clone(&shared_for_cancels);
                    let sem = Arc::clone(&shared_for_cancels.cancel_forward_semaphore);
                    join_set.spawn(async move {
                        if let Ok(_permit) = sem.acquire_owned().await {
                            let _ = forward_upstream_cancel(&shared, &entry).await;
                        }
                    });
                }
                while join_set.join_next().await.is_some() {}
            }))
        } else {
            None
        };

        let drain_fut = async {
            loop {
                let notified = self.shared.connections_drained.notified();
                if self.shared.active_connections.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        };

        let _ = timeout_at(deadline, async {
            if let Some(driver) = cancel_driver {
                let _ = tokio::join!(drain_fut, driver);
            } else {
                drain_fut.await;
            }
        })
        .await;

        // Drop guard also invokes `abort_all_active_tasks()`, ensuring both
        // normal completion and early future cancellation tear down immediately.
        entry_count
    }

    /// Runs the hardened end-of-session check off the CLI exit path against every
    /// database touched during this session (using the pre-client opening snapshot
    /// AND the earliest cluster-wide baseline), honoring the Supavisor
    /// credential-cache delay and the per-credential-group single-failure circuit
    /// breaker.
    pub async fn run_end_check(&self) -> BTreeMap<String, EndCheckOutcome> {
        let touched = self.touched_databases();
        let snapshots = self.opening_snapshots();
        let failed_dbs = self.shared.opening_inspection_failed.lock().clone();
        let earliest_cluster = self.shared.earliest_cluster_baseline.lock().clone();
        let mut outcomes = BTreeMap::new();

        if touched.is_empty() {
            return outcomes;
        }

        let already_tripped_before_check = self.shared.circuit_breaker.lock().is_tripped();
        let mut emitted_prior_rejection = false;

        if self.shared.apply_supavisor_delay && !already_tripped_before_check {
            let delay = end_check_delay(
                self.shared.binding.provider,
                self.shared.binding.mode,
                &self.shared.binding.user,
            );
            if !delay.is_zero() {
                sleep(delay).await;
            }
        }

        let mut cluster_verified_via_surviving_db = false;
        let mut removed_dbs: Vec<String> = Vec::new();

        for db in touched {
            if self.shared.circuit_breaker.lock().is_tripped() {
                if already_tripped_before_check && !emitted_prior_rejection {
                    emitted_prior_rejection = true;
                    outcomes.insert(
                        db,
                        EndCheckOutcome::PasswordRejected {
                            sqlstate: "28P01".to_owned(),
                        },
                    );
                } else {
                    outcomes.insert(
                        db,
                        EndCheckOutcome::Unverified {
                            reason: "end-check circuit breaker tripped after prior 28P01 rejection"
                                .to_owned(),
                        },
                    );
                }
                continue;
            }
            if failed_dbs.contains(&db) {
                outcomes.insert(
                    db,
                    EndCheckOutcome::Unverified {
                        reason: "opening session inspection failed before client queries"
                            .to_owned(),
                    },
                );
                continue;
            }
            let Some(before) = snapshots.get(&db) else {
                outcomes.insert(
                    db,
                    EndCheckOutcome::Unverified {
                        reason: "opening session inspection did not complete for this database"
                            .to_owned(),
                    },
                );
                continue;
            };
            let (rejected_28p01, removed_3d000, after_res) =
                connect_and_capture_end_snapshot(&self.shared, &db, before.readability).await;
            if removed_3d000 {
                removed_dbs.push(db.clone());
                outcomes.insert(db, EndCheckOutcome::DatabaseRemoved);
                continue;
            }
            if !rejected_28p01 && let Ok(after_snap) = &after_res {
                let mut alerts = diff_snapshots(before, after_snap);
                if let Some(ref earliest) = earliest_cluster {
                    for alert in diff_cluster_wide_snapshots(earliest, after_snap) {
                        if !alerts.contains(&alert) {
                            alerts.push(alert);
                        }
                    }
                    cluster_verified_via_surviving_db = true;
                }
                let outcome = if alerts.is_empty() {
                    EndCheckOutcome::Clean
                } else {
                    EndCheckOutcome::Alerts {
                        alerts,
                        hold_binding: false,
                    }
                };
                outcomes.insert(db, outcome);
                continue;
            }
            let mut cb = self.shared.circuit_breaker.lock();
            let outcome = evaluate_end_check_result(
                &mut cb,
                rejected_28p01,
                removed_3d000,
                before,
                after_res,
            );
            outcomes.insert(db, outcome);
        }

        // If every database with a pre-client baseline was dropped (`3D000`) and no
        // surviving database verified cluster-wide catalogs against `earliest_cluster`,
        // probe the binding's default database (or `postgres`) so dropped temporary DBs
        // can never hide newly created roles or privilege escalations.
        if let Some(ref earliest) = earliest_cluster
            && !cluster_verified_via_surviving_db
            && !removed_dbs.is_empty()
            && !self.shared.circuit_breaker.lock().is_tripped()
        {
            let mut fallback_candidates: Vec<&str> = Vec::new();
            if !removed_dbs
                .iter()
                .any(|d| d == &self.shared.binding.database)
            {
                fallback_candidates.push(&self.shared.binding.database);
            }
            if !removed_dbs.iter().any(|d| d == "postgres")
                && !fallback_candidates.contains(&"postgres")
            {
                fallback_candidates.push("postgres");
            }
            let fallback_readability = CatalogReadability {
                cron_job_readable: false,
                ..earliest.readability
            };
            let mut fallback_outcome: Option<EndCheckOutcome> = None;
            for fallback_db in fallback_candidates {
                let (rejected_28p01, removed_3d000, after_res) = connect_and_capture_end_snapshot(
                    &self.shared,
                    fallback_db,
                    fallback_readability,
                )
                .await;
                if rejected_28p01 {
                    self.shared.circuit_breaker.lock().record_auth_rejected();
                    fallback_outcome = Some(EndCheckOutcome::PasswordRejected {
                        sqlstate: "28P01".to_owned(),
                    });
                    break;
                }
                if removed_3d000 {
                    continue;
                }
                match after_res {
                    Ok(after_snap) => {
                        let alerts = diff_cluster_wide_snapshots(earliest, &after_snap);
                        fallback_outcome = Some(if alerts.is_empty() {
                            EndCheckOutcome::DatabaseRemoved
                        } else {
                            EndCheckOutcome::Alerts {
                                alerts,
                                hold_binding: false,
                            }
                        });
                        break;
                    }
                    Err(reason) => {
                        fallback_outcome = Some(EndCheckOutcome::Unverified { reason });
                        break;
                    }
                }
            }
            let final_removed_outcome = fallback_outcome.unwrap_or_else(|| {
                EndCheckOutcome::Unverified {
                    reason:
                        "all touched databases were removed and no fallback database was reachable to verify cluster-wide catalogs"
                            .to_owned(),
                }
            });
            if final_removed_outcome != EndCheckOutcome::DatabaseRemoved
                && let Some(first_removed) = removed_dbs.first()
            {
                outcomes.insert(first_removed.clone(), final_removed_outcome);
            }
        }

        outcomes
    }
}

impl Drop for PgBrokerSession {
    fn drop(&mut self) {
        self.shared.revoked.store(true, Ordering::Release);
        let _ = self.shared.revoke_tx.send(true);
        if let Some(handle) = self.accept_task.lock().take() {
            handle.abort();
        }
        self.shared.abort_all_active_tasks();
    }
}

async fn bind_in_port_block(explicit_port: Option<u16>) -> Result<TcpListener, RelayError> {
    if let Some(port) = explicit_port {
        if !(PORT_BLOCK_START..=PORT_BLOCK_END).contains(&port) {
            return Err(RelayError::PortOutsideBlock(port));
        }
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        return TcpListener::bind(addr).await.map_err(RelayError::Bind);
    }
    for port in PORT_BLOCK_START..=PORT_BLOCK_END {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        if let Ok(listener) = TcpListener::bind(addr).await {
            return Ok(listener);
        }
    }
    Err(RelayError::NoFreePort)
}

async fn wait_revoked(revoke_rx: &mut watch::Receiver<bool>) {
    if *revoke_rx.borrow_and_update() {
        return;
    }
    loop {
        if revoke_rx.changed().await.is_err() || *revoke_rx.borrow_and_update() {
            return;
        }
    }
}

async fn race_with_revoke<F, T>(revoke_rx: &mut watch::Receiver<bool>, fut: F) -> Option<T>
where
    F: Future<Output = T>,
{
    if *revoke_rx.borrow_and_update() {
        return None;
    }
    tokio::select! {
        biased;
        _ = wait_revoked(revoke_rx) => None,
        out = fut => Some(out),
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<SessionShared>) {
    let mut revoke_rx = shared.revoke_tx.subscribe();
    loop {
        if *revoke_rx.borrow_and_update() || shared.revoked.load(Ordering::Acquire) {
            break;
        }
        tokio::select! {
            biased;
            _ = wait_revoked(&mut revoke_rx) => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        match err.kind() {
                            std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::Interrupted => continue,
                            _ => {
                                sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        }
                    }
                };
                if shared.revoked.load(Ordering::Acquire) {
                    if let Ok(permit) = Arc::clone(&shared.rejection_semaphore).try_acquire_owned() {
                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut s = stream;
                            let _ = timeout(
                                REVOKE_FATAL_WRITE_TIMEOUT,
                                send_fatal(&mut s, "57P01", "LPM Vault: session ended", None),
                            )
                            .await;
                        });
                    }
                    continue;
                }
                let Ok(hs_permit) = Arc::clone(&shared.handshake_semaphore).try_acquire_owned() else {
                    if let Ok(permit) = Arc::clone(&shared.rejection_semaphore).try_acquire_owned() {
                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut s = stream;
                            let _ = timeout(
                                Duration::from_millis(200),
                                send_fatal(
                                    &mut s,
                                    "53300",
                                    "LPM Vault: too many concurrent PostgreSQL handshakes",
                                    None,
                                ),
                            )
                            .await;
                        });
                    }
                    continue;
                };
                if shared.revoked.load(Ordering::Acquire) {
                    continue;
                }
                let task_id = shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
                // Spawn outside `active_conn_tasks` and hand off `ActiveConnectionGuard`
                // via oneshot so an inline future drop during runtime shutdown cannot
                // re-enter `active_conn_tasks.lock()` on the same thread, and `Drop`
                // cannot race ahead of task registration.
                let (guard_tx, guard_rx) = tokio::sync::oneshot::channel::<ActiveConnectionGuard>();
                let conn_shared = Arc::clone(&shared);
                let handle = tokio::spawn(async move {
                    let Ok(_active_guard) = guard_rx.await else {
                        return;
                    };
                    let _ = stream.set_nodelay(true);
                    handle_local_connection(stream, conn_shared, hs_permit).await;
                });
                let active_guard = {
                    let mut tasks = shared.active_conn_tasks.lock();
                    if shared.revoked.load(Ordering::Acquire) {
                        handle.abort();
                        continue;
                    }
                    if handle.is_finished() {
                        continue;
                    }
                    tasks.insert(task_id, handle.abort_handle());
                    ActiveConnectionGuard::enter(&shared, task_id)
                };
                let _ = guard_tx.send(active_guard);
            }
        }
    }
}

enum LocalStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl LocalStream {
    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    async fn read_initial_counted(
        &mut self,
        first_byte: Option<u8>,
        max_len: usize,
    ) -> Result<(InitialPacket, usize), WireError> {
        match self {
            Self::Plain(s) => read_initial_packet_counted(s, first_byte, max_len).await,
            Self::Tls(s) => read_initial_packet_counted(s, first_byte, max_len).await,
        }
    }
}

/// Prefixed stream for direct TLS (`0x16` byte already read before handing off
/// to `TlsAcceptor`).
struct PrefixedStream {
    prefix: Option<u8>,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(byte) = self.prefix.take() {
            buf.put_slice(&[byte]);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

enum LocalStreamAny {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    DirectTls(Box<tokio_rustls::server::TlsStream<PrefixedStream>>),
}

enum LocalReadHalf {
    Plain(OwnedReadHalf),
    Tls(ReadHalf<tokio_rustls::server::TlsStream<TcpStream>>),
    DirectTls(ReadHalf<tokio_rustls::server::TlsStream<PrefixedStream>>),
}

enum LocalWriteHalf {
    Plain(OwnedWriteHalf),
    Tls(WriteHalf<tokio_rustls::server::TlsStream<TcpStream>>),
    DirectTls(WriteHalf<tokio_rustls::server::TlsStream<PrefixedStream>>),
}

impl AsyncRead for LocalReadHalf {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::DirectTls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LocalWriteHalf {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::DirectTls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::DirectTls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::DirectTls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl LocalStreamAny {
    fn from_local(s: LocalStream) -> Self {
        match s {
            LocalStream::Plain(p) => Self::Plain(p),
            LocalStream::Tls(t) => Self::Tls(t),
        }
    }

    fn is_tls(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }

    fn into_split(self) -> (LocalReadHalf, LocalWriteHalf) {
        match self {
            Self::Plain(s) => {
                let (r, w) = s.into_split();
                (LocalReadHalf::Plain(r), LocalWriteHalf::Plain(w))
            }
            Self::Tls(s) => {
                let (r, w) = tokio::io::split(*s);
                (LocalReadHalf::Tls(r), LocalWriteHalf::Tls(w))
            }
            Self::DirectTls(s) => {
                let (r, w) = tokio::io::split(*s);
                (LocalReadHalf::DirectTls(r), LocalWriteHalf::DirectTls(w))
            }
        }
    }

    async fn read_initial_counted(
        &mut self,
        first_byte: Option<u8>,
        max_len: usize,
    ) -> Result<(InitialPacket, usize), WireError> {
        match self {
            Self::Plain(s) => read_initial_packet_counted(s, first_byte, max_len).await,
            Self::Tls(s) => read_initial_packet_counted(s, first_byte, max_len).await,
            Self::DirectTls(s) => read_initial_packet_counted(s, first_byte, max_len).await,
        }
    }

    async fn read_msg(&mut self, max_len: usize) -> Result<(u8, Vec<u8>), WireError> {
        match self {
            Self::Plain(s) => read_typed_message(s, max_len).await,
            Self::Tls(s) => read_typed_message(s, max_len).await,
            Self::DirectTls(s) => read_typed_message(s, max_len).await,
        }
    }

    async fn write_msg(&mut self, tag: u8, body: &[u8]) -> Result<(), WireError> {
        match self {
            Self::Plain(s) => write_typed_message(s, tag, body).await,
            Self::Tls(s) => write_typed_message(s, tag, body).await,
            Self::DirectTls(s) => write_typed_message(s, tag, body).await,
        }
    }

    async fn write_all_and_flush(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        match self {
            Self::Plain(s) => {
                s.write_all(bytes).await?;
                s.flush().await
            }
            Self::Tls(s) => {
                s.write_all(bytes).await?;
                s.flush().await
            }
            Self::DirectTls(s) => {
                s.write_all(bytes).await?;
                s.flush().await
            }
        }
    }

    async fn send_fatal(
        &mut self,
        sqlstate: &str,
        message: &str,
        hint: Option<&str>,
    ) -> Result<(), WireError> {
        match self {
            Self::Plain(s) => send_fatal(s, sqlstate, message, hint).await,
            Self::Tls(s) => send_fatal(s, sqlstate, message, hint).await,
            Self::DirectTls(s) => send_fatal(s, sqlstate, message, hint).await,
        }
    }

    async fn shutdown_cleanly(&mut self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown().await;
            }
            Self::Tls(s) => {
                let _ = s.shutdown().await;
            }
            Self::DirectTls(s) => {
                let _ = s.shutdown().await;
            }
        }
    }
}

enum UpstreamStream {
    PlainTcp(TcpStream),
    TlsTcp(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

enum UpstreamReadHalf {
    PlainTcp(OwnedReadHalf),
    TlsTcp(ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedReadHalf),
}

enum UpstreamWriteHalf {
    PlainTcp(OwnedWriteHalf),
    TlsTcp(WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::unix::OwnedWriteHalf),
}

impl UpstreamStream {
    fn into_split(self) -> (UpstreamReadHalf, UpstreamWriteHalf) {
        match self {
            Self::PlainTcp(s) => {
                let (r, w) = s.into_split();
                (
                    UpstreamReadHalf::PlainTcp(r),
                    UpstreamWriteHalf::PlainTcp(w),
                )
            }
            Self::TlsTcp(s) => {
                let (r, w) = tokio::io::split(*s);
                (UpstreamReadHalf::TlsTcp(r), UpstreamWriteHalf::TlsTcp(w))
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                let (r, w) = s.into_split();
                (UpstreamReadHalf::Unix(r), UpstreamWriteHalf::Unix(w))
            }
        }
    }
}

impl AsyncRead for UpstreamReadHalf {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamWriteHalf {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::PlainTcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::TlsTcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn handle_local_connection(
    mut tcp: TcpStream,
    shared: Arc<SessionShared>,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
) {
    let mut revoke_rx = shared.revoke_tx.subscribe();
    let hs_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut unauth_budget = MAX_STARTUP_PACKET_BYTES;

    // 1. Read first byte to distinguish direct TLS (0x16) from PostgreSQL startup packet.
    let Some(Ok(Ok(first_byte))) =
        race_with_revoke(&mut revoke_rx, timeout_at(hs_deadline, tcp.read_u8())).await
    else {
        return;
    };

    let mut local = if first_byte == 0x16 {
        let Some(Ok(cfg)) = race_with_revoke(&mut revoke_rx, shared.local_tls_config()).await
        else {
            return;
        };
        let acceptor = TlsAcceptor::from(cfg);
        let prefixed = PrefixedStream {
            prefix: Some(first_byte),
            inner: tcp,
        };
        match race_with_revoke(
            &mut revoke_rx,
            timeout_at(
                hs_deadline,
                acceptor.accept_with(prefixed, |conn| {
                    conn.set_buffer_limit(Some(INITIAL_RELAY_BUF_BYTES));
                }),
            ),
        )
        .await
        {
            Some(Ok(Ok(tls))) => {
                // Direct TLS requires ALPN `postgresql` per PostgreSQL 17+ spec.
                if tls.get_ref().1.alpn_protocol() != Some(crate::tls::PG_ALPN) {
                    return;
                }
                LocalStreamAny::DirectTls(Box::new(tls))
            }
            _ => return,
        }
    } else {
        match negotiate_local_initial_loop(
            tcp,
            first_byte,
            &shared,
            &mut revoke_rx,
            hs_deadline,
            &mut unauth_budget,
        )
        .await
        {
            Ok((stream, packet)) => {
                if let InitialPacket::CancelRequest { pid, secret } = packet {
                    drop(handshake_permit);
                    handle_local_cancel(stream, &shared, &mut revoke_rx, pid, &secret).await;
                    return;
                }
                let InitialPacket::Startup {
                    protocol_version,
                    params,
                } = packet
                else {
                    return;
                };
                finish_local_startup(
                    stream,
                    shared,
                    handshake_permit,
                    revoke_rx,
                    hs_deadline,
                    unauth_budget,
                    protocol_version,
                    params,
                )
                .await;
                return;
            }
            Err(()) => return,
        }
    };

    // Direct TLS path: read the StartupMessage or CancelRequest inside TLS.
    let Some(Ok(Ok((packet, consumed)))) = race_with_revoke(
        &mut revoke_rx,
        timeout_at(hs_deadline, local.read_initial_counted(None, unauth_budget)),
    )
    .await
    else {
        return;
    };
    if consumed > unauth_budget {
        return;
    }
    unauth_budget -= consumed;

    match packet {
        InitialPacket::CancelRequest { pid, secret } => {
            drop(handshake_permit);
            handle_local_cancel(local, &shared, &mut revoke_rx, pid, &secret).await;
        }
        InitialPacket::Startup {
            protocol_version,
            params,
        } => {
            finish_local_startup(
                local,
                shared,
                handshake_permit,
                revoke_rx,
                hs_deadline,
                unauth_budget,
                protocol_version,
                params,
            )
            .await;
        }
        InitialPacket::SslRequest | InitialPacket::GssEncRequest => {
            let _ = timeout(
                REVOKE_FATAL_WRITE_TIMEOUT,
                local.send_fatal(
                    "08P01",
                    "LPM Vault: unexpected TLS/GSS negotiation inside TLS stream",
                    None,
                ),
            )
            .await;
        }
    }
}

async fn negotiate_local_initial_loop(
    tcp: TcpStream,
    first_byte: u8,
    shared: &SessionShared,
    revoke_rx: &mut watch::Receiver<bool>,
    hs_deadline: Instant,
    unauth_budget: &mut usize,
) -> Result<(LocalStreamAny, InitialPacket), ()> {
    let mut pending_first = Some(first_byte);
    let mut local = LocalStream::Plain(tcp);
    // Allow at most 2 preamble probes (e.g., GSSENCRequest then SSLRequest).
    for _ in 0..3 {
        let Some(Ok(Ok((pkt, consumed)))) = race_with_revoke(
            revoke_rx,
            timeout_at(
                hs_deadline,
                local.read_initial_counted(pending_first.take(), *unauth_budget),
            ),
        )
        .await
        else {
            return Err(());
        };
        if consumed > *unauth_budget {
            return Err(());
        }
        *unauth_budget -= consumed;

        match pkt {
            InitialPacket::GssEncRequest => {
                if local.is_tls() {
                    return Err(());
                }
                if let LocalStream::Plain(ref mut s) = local {
                    let res = race_with_revoke(
                        revoke_rx,
                        timeout_at(hs_deadline, async {
                            s.write_all(b"N").await?;
                            s.flush().await
                        }),
                    )
                    .await;
                    if !matches!(res, Some(Ok(Ok(())))) {
                        return Err(());
                    }
                }
            }
            InitialPacket::SslRequest => {
                if local.is_tls() {
                    return Err(());
                }
                let LocalStream::Plain(mut s) = local else {
                    return Err(());
                };
                let Some(Ok(cfg)) = race_with_revoke(revoke_rx, shared.local_tls_config()).await
                else {
                    let _ = s.write_all(b"N").await;
                    return Err(());
                };
                let write_res = race_with_revoke(
                    revoke_rx,
                    timeout_at(hs_deadline, async {
                        s.write_all(b"S").await?;
                        s.flush().await
                    }),
                )
                .await;
                if !matches!(write_res, Some(Ok(Ok(())))) {
                    return Err(());
                }
                let acceptor = TlsAcceptor::from(cfg);
                let Some(Ok(Ok(tls))) = race_with_revoke(
                    revoke_rx,
                    timeout_at(
                        hs_deadline,
                        acceptor.accept_with(s, |conn| {
                            conn.set_buffer_limit(Some(INITIAL_RELAY_BUF_BYTES));
                        }),
                    ),
                )
                .await
                else {
                    return Err(());
                };
                local = LocalStream::Tls(Box::new(tls));
            }
            other => return Ok((LocalStreamAny::from_local(local), other)),
        }
    }
    Err(())
}

async fn handle_local_cancel(
    mut local: LocalStreamAny,
    shared: &SessionShared,
    revoke_rx: &mut watch::Receiver<bool>,
    pid: i32,
    secret: &[u8],
) {
    if let Some(entry) = shared.lookup_cancel_constant_time(pid, secret)
        && let Some(Ok(Ok(_permit))) = race_with_revoke(
            revoke_rx,
            timeout(
                shared.connect_timeout,
                Arc::clone(&shared.cancel_forward_semaphore).acquire_owned(),
            ),
        )
        .await
    {
        let _ = race_with_revoke(revoke_rx, forward_upstream_cancel(shared, &entry)).await;
    }
    // Appendix D: when a cancel arrives inside local TLS (libpq 17+ PQcancelCreate),
    // forward upstream first, then close cleanly with TLS `close_notify`.
    if local.is_tls() {
        let _ = timeout(Duration::from_millis(200), local.shutdown_cleanly()).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_local_startup(
    mut local: LocalStreamAny,
    shared: Arc<SessionShared>,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
    mut revoke_rx: watch::Receiver<bool>,
    hs_deadline: Instant,
    mut unauth_budget: usize,
    local_protocol_version: u32,
    client_params: Vec<(String, String)>,
) {
    if shared.revoked.load(Ordering::Acquire) || *revoke_rx.borrow_and_update() {
        let _ = timeout(
            REVOKE_FATAL_WRITE_TIMEOUT,
            local.send_fatal("57P01", "LPM Vault: session ended", None),
        )
        .await;
        return;
    }

    // 1. Authenticate client locally via SCRAM-SHA-256 BEFORE validating user/params
    // so unauthenticated local probes cannot enumerate `binding.user`.
    let auth_res = race_with_revoke(
        &mut revoke_rx,
        timeout_at(
            hs_deadline,
            authenticate_local_scram(&mut local, &shared, &mut unauth_budget),
        ),
    )
    .await;
    match auth_res {
        None => {
            let _ = timeout(
                REVOKE_FATAL_WRITE_TIMEOUT,
                local.send_fatal("57P01", "LPM Vault: session ended", None),
            )
            .await;
            return;
        }
        Some(Ok(Ok(()))) => {
            shared.failed_auth_count.store(0, Ordering::Relaxed);
        }
        Some(Ok(Err(msg))) => {
            let fails = shared.failed_auth_count.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= AUTH_THROTTLE_THRESHOLD {
                let backoff_ms =
                    50u64.saturating_mul(1u64 << (fails - AUTH_THROTTLE_THRESHOLD).min(5));
                let _ = race_with_revoke(&mut revoke_rx, sleep(Duration::from_millis(backoff_ms)))
                    .await;
            }
            let _ = timeout(
                Duration::from_millis(200),
                local.send_fatal("28P01", &msg, None),
            )
            .await;
            return;
        }
        Some(Err(_)) => {
            let _ = timeout(
                Duration::from_millis(200),
                local.send_fatal("08P01", "LPM Vault: local authentication timed out", None),
            )
            .await;
            return;
        }
    }

    // Unauthenticated local handshake complete; release handshake permit immediately.
    drop(handshake_permit);

    // 2. Validate startup parameters (reject replication, enforce user, filter params).
    let filtered = match filter_startup_params(
        &client_params,
        &shared.binding.user,
        &shared.binding.database,
        shared.binding.routing_options.as_deref(),
    ) {
        Ok(f) => f,
        Err((sqlstate, message)) => {
            let _ = timeout(
                Duration::from_millis(200),
                local.send_fatal(&sqlstate, &message, None),
            )
            .await;
            return;
        }
    };
    drop(client_params);

    // 3. Acquire per-session connection slot (wait up to 5 s, then 53300 naming the limit).
    let Ok(slot_wait_permit) = Arc::clone(&shared.slot_wait_semaphore).try_acquire_owned() else {
        let _ = timeout(
            Duration::from_millis(200),
            local.send_fatal(
                "53300",
                &format!(
                    "LPM Vault ({}): too many connections queued waiting for a session slot",
                    shared.binding_label
                ),
                None,
            ),
        )
        .await;
        return;
    };
    let conn_permit = match race_with_revoke(
        &mut revoke_rx,
        timeout(
            CONNECTION_SLOT_WAIT,
            Arc::clone(&shared.conn_semaphore).acquire_owned(),
        ),
    )
    .await
    {
        None => {
            let _ = timeout(
                REVOKE_FATAL_WRITE_TIMEOUT,
                local.send_fatal("57P01", "LPM Vault: session ended", None),
            )
            .await;
            return;
        }
        Some(Ok(Ok(permit))) => permit,
        Some(_) => {
            let _ = timeout(
                Duration::from_millis(200),
                local.send_fatal(
                    "53300",
                    &format!(
                        "LPM Vault ({}): session reached its maxConnections limit ({})",
                        shared.binding_label, shared.max_connections
                    ),
                    None,
                ),
            )
            .await;
            return;
        }
    };
    drop(slot_wait_permit);

    // 4. Connect and authenticate upstream (single-flight gated & abortable on revoke).
    let upstream_conn = match race_with_revoke(
        &mut revoke_rx,
        connect_and_auth_upstream(&shared, &filtered.database, &filtered.upstream_params),
    )
    .await
    {
        None => {
            let _ = timeout(
                REVOKE_FATAL_WRITE_TIMEOUT,
                local.send_fatal("57P01", "LPM Vault: session ended", None),
            )
            .await;
            return;
        }
        Some(Ok(conn)) => conn,
        Some(Err(err)) => {
            let _ = timeout(
                Duration::from_millis(200),
                local.send_fatal(&err.sqlstate, &err.message, None),
            )
            .await;
            return;
        }
    };

    let (
        mut upstream,
        cancel_target,
        upstream_key_data,
        buffered_startup_msgs,
        ready_for_query_body,
    ) = upstream_conn;

    // 5. Record touched database and serialize opening inspection BEFORE any
    // concurrent connection to that database (or to the session before the
    // initial cluster baseline exists) can receive `ReadyForQuery`.
    shared.touched_databases.lock().record(&filtered.database);
    if shared.needs_opening_inspection(&filtered.database) {
        let _inspect_guard = match race_with_revoke(
            &mut revoke_rx,
            timeout(HANDSHAKE_TIMEOUT, shared.inspection_lock.lock()),
        )
        .await
        {
            None => {
                let _ = timeout(
                    REVOKE_FATAL_WRITE_TIMEOUT,
                    local.send_fatal("57P01", "LPM Vault: session ended", None),
                )
                .await;
                return;
            }
            Some(Err(_)) => {
                let _ = timeout(
                    Duration::from_millis(200),
                    local.send_fatal(
                        "08006",
                        &format!(
                            "LPM Vault ({}): timed out waiting for opening session inspection",
                            shared.binding_label
                        ),
                        None,
                    ),
                )
                .await;
                return;
            }
            Some(Ok(guard)) => guard,
        };

        if shared.needs_opening_inspection(&filtered.database) {
            if shared.client_reached_ready.load(Ordering::Acquire)
                && shared.earliest_cluster_baseline.lock().is_none()
            {
                // A prior connection already allowed client SQL without any pre-client
                // cluster baseline; refuse to fabricate a late baseline.
                shared
                    .opening_inspection_failed
                    .lock()
                    .insert(filtered.database.clone());
            } else {
                let live_major = shared.observed_major_version();
                let cached_readability = shared.binding.readability.as_ref().and_then(|probe| {
                    let version_compatible = shared.binding.server_version_major.is_none()
                        || live_major.is_none()
                        || shared.binding.server_version_major == live_major;
                    version_compatible
                        .then(|| CatalogReadability::from_probe(probe, live_major))
                        .filter(|r| r.server_version_num > 0)
                });

                let inspection_res = race_with_revoke(
                    &mut revoke_rx,
                    capture_opening_inspection(
                        &mut upstream,
                        &filtered.database,
                        live_major,
                        cached_readability,
                    ),
                )
                .await;

                match inspection_res {
                    None => {
                        let _ = timeout(
                            REVOKE_FATAL_WRITE_TIMEOUT,
                            local.send_fatal("57P01", "LPM Vault: session ended", None),
                        )
                        .await;
                        return;
                    }
                    Some(Ok((report, snapshot))) => {
                        let mut priv_guard = shared.privilege_report.lock();
                        if priv_guard.is_none() {
                            *priv_guard = Some(report);
                        }
                        drop(priv_guard);
                        if !shared.client_reached_ready.load(Ordering::Acquire) {
                            let mut cluster_guard = shared.earliest_cluster_baseline.lock();
                            if cluster_guard.is_none() {
                                *cluster_guard = Some(snapshot.clone());
                            }
                            drop(cluster_guard);
                            shared
                                .opening_snapshots
                                .lock()
                                .insert(filtered.database.clone(), snapshot);
                        } else if shared.earliest_cluster_baseline.lock().is_some() {
                            shared
                                .opening_snapshots
                                .lock()
                                .insert(filtered.database.clone(), snapshot);
                        } else {
                            // A concurrent connection allowed client SQL before any
                            // pre-client cluster baseline existed; do not record a late baseline.
                            shared
                                .opening_inspection_failed
                                .lock()
                                .insert(filtered.database.clone());
                        }
                    }
                    Some(Err(err)) => {
                        tracing::warn!(
                            binding = %shared.binding_label,
                            database = %filtered.database,
                            error = %err.message,
                            connection_dirty = err.connection_dirty,
                            "opening PostgreSQL session inspection failed"
                        );
                        shared
                            .opening_inspection_failed
                            .lock()
                            .insert(filtered.database.clone());
                        if err.connection_dirty {
                            let _ = timeout(
                                Duration::from_millis(200),
                                local.send_fatal(
                                    "08006",
                                    &format!(
                                        "LPM Vault ({}): opening inspection left upstream connection in an unrecoverable state",
                                        shared.binding_label
                                    ),
                                    None,
                                ),
                            )
                            .await;
                            return;
                        }
                    }
                }
            }
        }
    }

    // 6. Coalesce local AuthenticationOk, optional local NegotiateProtocolVersion,
    // startup parameters, rewritten BackendKeyData, and ReadyForQuery into ONE write.
    let conn_id = shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let mut registered_cancel = false;
    let mut startup_reply = Vec::with_capacity(512);
    if push_typed_message(&mut startup_reply, b'R', &encode_auth_ok()).is_err() {
        return;
    }

    if local_protocol_version > PROTOCOL_V3_2 || !filtered.stripped_pq_options.is_empty() {
        let neg = encode_negotiate_protocol_version(2, &filtered.stripped_pq_options);
        if push_typed_message(&mut startup_reply, b'v', &neg).is_err() {
            return;
        }
    }

    for (tag, body) in buffered_startup_msgs {
        if tag == b'K' {
            if let Some((up_pid, up_secret)) = upstream_key_data.as_ref() {
                let local_key_len = if local_protocol_version >= PROTOCOL_V3_2 {
                    32
                } else {
                    4
                };
                let mut local_secret = Zeroizing::new(vec![0u8; local_key_len]);
                rand::rng().fill_bytes(&mut local_secret);
                shared.register_cancel(ActiveCancelEntry {
                    conn_id,
                    local_pid: *up_pid,
                    local_secret: local_secret.clone(),
                    upstream_pid: *up_pid,
                    upstream_secret: up_secret.clone(),
                    target: cancel_target.clone(),
                });
                registered_cancel = true;
                let rewritten = encode_backend_key_data(*up_pid, &local_secret);
                if push_typed_message(&mut startup_reply, b'K', &rewritten).is_err() {
                    shared.unregister_cancel(conn_id);
                    return;
                }
                continue;
            }
        } else if tag == b'v' {
            // Upstream NegotiateProtocolVersion is handled per-leg, never forwarded verbatim.
            continue;
        }
        if push_typed_message(&mut startup_reply, tag, &body).is_err() {
            if registered_cancel {
                shared.unregister_cancel(conn_id);
            }
            return;
        }
    }
    if push_typed_message(&mut startup_reply, b'Z', &ready_for_query_body).is_err() {
        if registered_cancel {
            shared.unregister_cancel(conn_id);
        }
        return;
    }

    // Free all startup allocations before entering the relay loop.
    drop(filtered);
    drop(upstream_key_data);
    let _ = cancel_target;
    drop(ready_for_query_body);

    // Close the race window between `register_cancel` and `revoke()`: if the
    // session was revoked before we flushed `ReadyForQuery`, abort immediately.
    if shared.revoked.load(Ordering::Acquire) || *revoke_rx.borrow_and_update() {
        if registered_cancel {
            shared.unregister_cancel(conn_id);
        }
        let _ = timeout(
            REVOKE_FATAL_WRITE_TIMEOUT,
            local.send_fatal("57P01", "LPM Vault: session ended", None),
        )
        .await;
        return;
    }

    shared.client_reached_ready.store(true, Ordering::Release);

    let write_res = race_with_revoke(
        &mut revoke_rx,
        timeout(HANDSHAKE_TIMEOUT, local.write_all_and_flush(&startup_reply)),
    )
    .await;
    drop(startup_reply);
    if !matches!(write_res, Some(Ok(Ok(())))) {
        if registered_cancel {
            shared.unregister_cancel(conn_id);
        }
        if shared.revoked.load(Ordering::Acquire) {
            let _ = timeout(
                REVOKE_FATAL_WRITE_TIMEOUT,
                local.send_fatal("57P01", "LPM Vault: session ended", None),
            )
            .await;
        }
        return;
    }

    // 7. Post-startup bidirectional relay with 8 KiB initial buffers & coalesced boundary tracking.
    relay_bidirectional(local, upstream, &shared).await;

    if registered_cancel {
        shared.unregister_cancel(conn_id);
    }
    drop(conn_permit);
}

async fn authenticate_local_scram(
    local: &mut LocalStreamAny,
    shared: &SessionShared,
    _unauth_budget: &mut usize,
) -> Result<(), String> {
    // Dedicated 2 KiB budget for the two local SCRAM client messages so valid
    // near-10 KiB StartupMessages never fail SCRAM due to tight remaining budget.
    let mut scram_budget: usize = 2048;

    local
        .write_msg(b'R', &encode_auth_sasl(&[MECH_SCRAM_SHA_256]))
        .await
        .map_err(|_| "LPM Vault: client disconnected during authentication".to_owned())?;

    let max1 = scram_budget.saturating_sub(5);
    let (tag, body) = local
        .read_msg(max1)
        .await
        .map_err(|_| "LPM Vault: malformed SCRAM initial response".to_owned())?;
    let consumed1 = 5 + body.len();
    if consumed1 > scram_budget {
        return Err("LPM Vault: SCRAM message budget exceeded".to_owned());
    }
    scram_budget -= consumed1;

    if tag != b'p' {
        return Err("LPM Vault: expected SASLInitialResponse from client".to_owned());
    }
    let (mech, client_first) = decode_sasl_initial_response(&body)
        .map_err(|_| "LPM Vault: malformed SASLInitialResponse".to_owned())?;
    if mech != MECH_SCRAM_SHA_256 {
        return Err(format!(
            "LPM Vault: unsupported local SASL mechanism `{mech}`"
        ));
    }

    let (server, server_first) =
        ScramServer::accept_client_first(shared.verifier.clone(), &client_first)
            .map_err(|_| "LPM Vault: invalid SCRAM client-first message".to_owned())?;

    local
        .write_msg(b'R', &encode_auth_sasl_continue(server_first.as_bytes()))
        .await
        .map_err(|_| "LPM Vault: client disconnected during SCRAM challenge".to_owned())?;

    let max2 = scram_budget.saturating_sub(5);
    if max2 < 4 {
        return Err("LPM Vault: SCRAM message budget exceeded".to_owned());
    }
    let (tag2, client_final) = local
        .read_msg(max2)
        .await
        .map_err(|_| "LPM Vault: malformed SCRAM client-final message".to_owned())?;
    let consumed2 = 5 + client_final.len();
    if consumed2 > scram_budget {
        return Err("LPM Vault: SCRAM message budget exceeded".to_owned());
    }

    if tag2 != b'p' {
        return Err("LPM Vault: expected SASLResponse from client".to_owned());
    }
    let server_final = server
        .finish(&client_final)
        .map_err(|_| "LPM Vault: invalid session token".to_owned())?;

    local
        .write_msg(b'R', &encode_auth_sasl_final(server_final.as_bytes()))
        .await
        .map_err(|_| "LPM Vault: client disconnected before SCRAM completion".to_owned())?;
    Ok(())
}

type UpstreamAuthOutput = (
    UpstreamStream,
    CancelTarget,
    Option<(i32, Zeroizing<Vec<u8>>)>,
    Vec<(u8, Vec<u8>)>,
    Vec<u8>,
);

struct UpstreamAuthError {
    sqlstate: String,
    message: String,
    /// True ONLY when upstream returned SQLSTATE `28P01` BEFORE `AuthenticationOk`
    /// over verified TLS (distinguishing real password rejection from post-auth
    /// PG 17+ login event triggers).
    password_rejected_before_auth_ok: bool,
    /// True ONLY when upstream returned SQLSTATE `3D000` BEFORE any
    /// `ParameterStatus` / `BackendKeyData` (distinguishing real missing DB from
    /// a PG 17+ login event trigger raising `3D000`).
    database_removed_before_ready: bool,
    /// True ONLY when upstream itself emitted an `ErrorResponse` (`E`) before any
    /// authentication challenge (safe signal for strict-pooler `-c` options fallback).
    upstream_pre_challenge_error: bool,
}

impl UpstreamAuthError {
    fn new(sqlstate: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            sqlstate: sqlstate.into(),
            message: message.into(),
            password_rejected_before_auth_ok: false,
            database_removed_before_ready: false,
            upstream_pre_challenge_error: false,
        }
    }
}

async fn connect_and_auth_upstream(
    shared: &SessionShared,
    database: &str,
    upstream_params: &[(String, String)],
) -> Result<UpstreamAuthOutput, UpstreamAuthError> {
    let label = &shared.binding_label;
    if shared.circuit_breaker.lock().is_tripped() {
        return Err(UpstreamAuthError::new(
            "28P01",
            format!(
                "LPM Vault ({label}): binding held after prior upstream authentication failure; update the stored password to resume"
            ),
        ));
    }

    // Dial TCP/Unix and negotiate upstream TLS concurrently WITHOUT holding
    // `auth_flight_gate` so slow DNS/TCP/TLS handshakes never head-of-line block
    // sibling connections or `run_end_check` (neither step transmits credentials).
    #[cfg(unix)]
    let transport = dial_upstream_with_connector(
        &shared.binding,
        shared.connect_timeout,
        shared.unix_upstream_connector.as_ref(),
    )
    .await
    .map_err(|e| UpstreamAuthError::new("08006", e.to_string()))?;
    #[cfg(not(unix))]
    let transport = dial_upstream(&shared.binding, shared.connect_timeout)
        .await
        .map_err(|e| UpstreamAuthError::new("08006", e.to_string()))?;
    let cancel_target = transport.cancel_target();

    let (mut upstream, tls_cb_hash) = upgrade_upstream_transport(transport, shared)
        .await
        .map_err(|e| UpstreamAuthError::new("08006", format!("LPM Vault ({label}): {e}")))?;

    // Acquire the single-flight authentication gate ONLY while the current
    // credentials have not yet been verified (`!is_auth_verified`), dropping it
    // as soon as `AuthenticationOk` is validated. Once verified, concurrent pool
    // bursts authenticate in parallel; any `28P01` or password rotation resets
    // `auth_verified` back to false.
    let mut flight_guard = {
        let needs_gate = {
            let breaker = shared.circuit_breaker.lock();
            if breaker.is_tripped() {
                return Err(UpstreamAuthError::new(
                    "28P01",
                    format!(
                        "LPM Vault ({label}): binding held after prior upstream authentication failure; update the stored password to resume"
                    ),
                ));
            }
            !breaker.is_auth_verified()
        };
        if needs_gate {
            let flight_gate = shared.circuit_breaker.lock().auth_flight_gate();
            let guard = timeout(HANDSHAKE_TIMEOUT, flight_gate.lock_owned())
                .await
                .map_err(|_| {
                    UpstreamAuthError::new(
                        "08006",
                        format!(
                            "LPM Vault ({label}): timed out waiting for upstream authentication gate"
                        ),
                    )
                })?;
            let (tripped, verified) = {
                let breaker = shared.circuit_breaker.lock();
                (breaker.is_tripped(), breaker.is_auth_verified())
            };
            if tripped {
                return Err(UpstreamAuthError::new(
                    "28P01",
                    format!(
                        "LPM Vault ({label}): binding held after prior upstream authentication failure; update the stored password to resume"
                    ),
                ));
            }
            if verified {
                drop(guard);
                None
            } else {
                Some(guard)
            }
        } else {
            None
        }
    };

    let auth_deadline = Instant::now() + HANDSHAKE_TIMEOUT;

    let upstream_proto = if shared.upstream_supports_v3_2.load(Ordering::Acquire)
        && !shared.upstream_v3_2_downgraded.load(Ordering::Acquire)
    {
        PROTOCOL_V3_2
    } else {
        PROTOCOL_V3_0
    };
    let startup_bytes = encode_startup_message(upstream_proto, upstream_params).map_err(|e| {
        UpstreamAuthError::new(
            "08P01",
            format!("LPM Vault ({label}): failed to encode upstream startup: {e}"),
        )
    })?;
    timeout_at(auth_deadline, async {
        upstream.write_all(&startup_bytes).await?;
        upstream.flush().await
    })
    .await
    .map_err(|_| {
        UpstreamAuthError::new(
            "08006",
            format!("LPM Vault ({label}): timed out sending upstream startup"),
        )
    })?
    .map_err(|e| {
        UpstreamAuthError::new(
            "08006",
            format!("LPM Vault ({label}): failed sending upstream startup: {e}"),
        )
    })?;

    // Drive upstream authentication phase under one cumulative deadline.
    let mut challenged = false;
    let mut authenticated_ok = false;
    let mut buffered_msgs: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut buffered_bytes = 0usize;
    let mut key_data: Option<(i32, Zeroizing<Vec<u8>>)> = None;
    let mut scram_client: Option<ScramClient> = None;
    let mut scram_server_verified = false;
    let mut used_scram_plus = false;

    loop {
        let (tag, mut body) = timeout_at(
            auth_deadline,
            read_typed_message(&mut upstream, MAX_STARTUP_MESSAGE_BYTES),
        )
        .await
        .map_err(|_| {
            UpstreamAuthError::new(
                "08006",
                format!("LPM Vault ({label}): upstream authentication timed out"),
            )
        })?
        .map_err(|e| {
            UpstreamAuthError::new(
                "08006",
                format!("LPM Vault ({label}): upstream closed during startup: {e}"),
            )
        })?;

        match tag {
            b'R' => {
                let auth = decode_auth_message(&body).map_err(|e| {
                    UpstreamAuthError::new(
                        "08P01",
                        format!("LPM Vault ({label}): malformed upstream auth message: {e}"),
                    )
                })?;
                match auth {
                    AuthMessage::Ok => {
                        if !challenged {
                            return Err(UpstreamAuthError::new(
                                "28000",
                                format!(
                                    "LPM Vault ({label}): upstream server never asked for a password (trust auth); nothing to hide"
                                ),
                            ));
                        }
                        if scram_client.is_some() && !scram_server_verified {
                            return Err(UpstreamAuthError::new(
                                "28000",
                                format!(
                                    "LPM Vault ({label}): upstream sent AuthenticationOk without verifying SCRAM server signature"
                                ),
                            ));
                        }
                        if used_scram_plus {
                            shared.seen_scram_plus.store(true, Ordering::Release);
                        }
                        authenticated_ok = true;
                        shared.circuit_breaker.lock().record_auth_succeeded();
                        // Release single-flight gate immediately once password auth succeeded.
                        drop(flight_guard.take());
                    }
                    AuthMessage::Md5Password(_) => {
                        return Err(UpstreamAuthError::new(
                            "28000",
                            format!(
                                "LPM Vault ({label}): upstream requested MD5 authentication, which the broker refuses"
                            ),
                        ));
                    }
                    AuthMessage::CleartextPassword => {
                        let allowed_trust = matches!(
                            shared.binding.trust,
                            PgUpstreamTrust::ProviderPreset { .. }
                                | PgUpstreamTrust::CustomCa { .. }
                        );
                        let must_use_plus = shared.binding.require_channel_binding
                            || shared.seen_scram_plus.load(Ordering::Acquire);
                        if must_use_plus
                            || !shared.uses_upstream_tls()
                            || shared.binding.upstream_auth != PgUpstreamAuth::CleartextOverTls
                            || !allowed_trust
                        {
                            return Err(UpstreamAuthError::new(
                                "28000",
                                format!(
                                    "LPM Vault ({label}): upstream requested cleartext password, which is only permitted over verify-full TLS with a provider preset or custom CA when SCRAM-PLUS is not pinned"
                                ),
                            ));
                        }
                        challenged = true;
                        let mut pw_body =
                            Zeroizing::new(Vec::with_capacity(shared.upstream_password.len() + 1));
                        pw_body.extend_from_slice(&shared.upstream_password);
                        pw_body.push(0);
                        timeout_at(
                            auth_deadline,
                            write_typed_message(&mut upstream, b'p', &pw_body),
                        )
                        .await
                        .map_err(|_| {
                            UpstreamAuthError::new(
                                "08006",
                                format!("LPM Vault ({label}): timed out sending upstream auth"),
                            )
                        })?
                        .map_err(|e| {
                            UpstreamAuthError::new(
                                "08006",
                                format!("LPM Vault ({label}): failed sending upstream auth: {e}"),
                            )
                        })?;
                    }
                    AuthMessage::Sasl { mechanisms } => {
                        let has_plus = mechanisms.iter().any(|m| m == MECH_SCRAM_SHA_256_PLUS);
                        let has_plain = mechanisms.iter().any(|m| m == MECH_SCRAM_SHA_256);
                        let must_use_plus = shared.binding.require_channel_binding
                            || shared.seen_scram_plus.load(Ordering::Acquire);

                        let channel_binding = if let Some(cb_hash) = tls_cb_hash.as_ref() {
                            if has_plus {
                                used_scram_plus = true;
                                ChannelBinding::TlsServerEndPoint(cb_hash.clone())
                            } else if must_use_plus {
                                return Err(UpstreamAuthError::new(
                                    "28000",
                                    format!(
                                        "LPM Vault ({label}): upstream did not offer SCRAM-SHA-256-PLUS required by channel binding / downgrade pin"
                                    ),
                                ));
                            } else if has_plain {
                                ChannelBinding::SupportedNotUsed
                            } else {
                                return Err(UpstreamAuthError::new(
                                    "28000",
                                    format!(
                                        "LPM Vault ({label}): upstream offered no supported SCRAM-SHA-256 mechanism"
                                    ),
                                ));
                            }
                        } else if must_use_plus {
                            return Err(UpstreamAuthError::new(
                                "28000",
                                format!("LPM Vault ({label}): SCRAM-SHA-256-PLUS requires TLS"),
                            ));
                        } else if has_plain {
                            ChannelBinding::None
                        } else {
                            return Err(UpstreamAuthError::new(
                                "28000",
                                format!(
                                    "LPM Vault ({label}): upstream offered no supported SCRAM-SHA-256 mechanism"
                                ),
                            ));
                        };

                        challenged = true;
                        let (client, client_first) =
                            ScramClient::start(shared.upstream_password.clone(), channel_binding);
                        let init_body = encode_sasl_initial_response(
                            client.mechanism(),
                            client_first.as_bytes(),
                        );
                        scram_client = Some(client);
                        timeout_at(
                            auth_deadline,
                            write_typed_message(&mut upstream, b'p', &init_body),
                        )
                        .await
                        .map_err(|_| {
                            UpstreamAuthError::new(
                                "08006",
                                format!("LPM Vault ({label}): timed out sending SASL init"),
                            )
                        })?
                        .map_err(|e| {
                            UpstreamAuthError::new(
                                "08006",
                                format!("LPM Vault ({label}): failed sending SASL init: {e}"),
                            )
                        })?;
                    }
                    AuthMessage::SaslContinue(data) => {
                        let Some(mut client) = scram_client.take() else {
                            return Err(UpstreamAuthError::new(
                                "08P01",
                                format!("LPM Vault ({label}): unexpected SASLContinue"),
                            ));
                        };
                        let cached_final = client
                            .try_handle_server_first_from_cache(&data, &shared.scram_key_cache)
                            .map_err(|e| {
                                UpstreamAuthError::new(
                                    "28000",
                                    format!("LPM Vault ({label}): SCRAM challenge failed: {e}"),
                                )
                            })?;
                        let (client, client_final) = if let Some(client_final) = cached_final {
                            (client, client_final)
                        } else {
                            let _pbkdf2_permit = timeout_at(
                                auth_deadline,
                                Arc::clone(pbkdf2_semaphore()).acquire_owned(),
                            )
                            .await
                            .map_err(|_| {
                                UpstreamAuthError::new(
                                    "08006",
                                    format!(
                                        "LPM Vault ({label}): upstream authentication timed out"
                                    ),
                                )
                            })?
                            .map_err(|_| {
                                UpstreamAuthError::new(
                                    "08006",
                                    format!("LPM Vault ({label}): SCRAM worker pool closed"),
                                )
                            })?;
                            let key_cache = Arc::clone(&shared.scram_key_cache);
                            let (client, client_final) = tokio::task::spawn_blocking(move || {
                                let res =
                                    client.handle_server_first_cached(&data, Some(&key_cache));
                                (client, res)
                            })
                            .await
                            .map_err(|_| {
                                UpstreamAuthError::new(
                                    "28000",
                                    format!("LPM Vault ({label}): SCRAM calculation task panicked"),
                                )
                            })?;
                            let client_final = client_final.map_err(|e| {
                                UpstreamAuthError::new(
                                    "28000",
                                    format!("LPM Vault ({label}): SCRAM challenge failed: {e}"),
                                )
                            })?;
                            (client, client_final)
                        };
                        scram_client = Some(client);
                        timeout_at(
                            auth_deadline,
                            write_typed_message(&mut upstream, b'p', client_final.as_bytes()),
                        )
                        .await
                        .map_err(|_| {
                            UpstreamAuthError::new(
                                "08006",
                                format!("LPM Vault ({label}): timed out sending SCRAM final"),
                            )
                        })?
                        .map_err(|e| {
                            UpstreamAuthError::new(
                                "08006",
                                format!("LPM Vault ({label}): failed sending SCRAM final: {e}"),
                            )
                        })?;
                    }
                    AuthMessage::SaslFinal(data) => {
                        let Some(client) = scram_client.as_ref() else {
                            return Err(UpstreamAuthError::new(
                                "08P01",
                                format!("LPM Vault ({label}): unexpected SASLFinal"),
                            ));
                        };
                        client.verify_server_final(&data).map_err(|e| {
                            UpstreamAuthError::new(
                                "28000",
                                format!(
                                    "LPM Vault ({label}): upstream SCRAM verification failed: {e}"
                                ),
                            )
                        })?;
                        scram_server_verified = true;
                    }
                    AuthMessage::Unsupported(code) => {
                        return Err(UpstreamAuthError::new(
                            "28000",
                            format!(
                                "LPM Vault ({label}): upstream requested unsupported authentication method ({code})"
                            ),
                        ));
                    }
                }
            }
            b'E' => {
                let fields = ErrorFields::parse(&body).unwrap_or_default();
                let sqlstate = preserved_sqlstate(&fields, "08006").to_owned();
                if !authenticated_ok && upstream_proto >= PROTOCOL_V3_2 && sqlstate == "0A000" {
                    shared
                        .upstream_v3_2_downgraded
                        .store(true, Ordering::Release);
                    shared
                        .upstream_supports_v3_2
                        .store(false, Ordering::Release);
                }
                let password_rejected_before_auth_ok =
                    !authenticated_ok && sqlstate == "28P01" && shared.uses_upstream_tls();
                let database_removed_before_ready = sqlstate == "3D000" && buffered_msgs.is_empty();
                let upstream_pre_challenge_error = !challenged && !authenticated_ok;
                if password_rejected_before_auth_ok {
                    shared.circuit_breaker.lock().record_auth_rejected();
                }
                let safe_msg = format!(
                    "LPM Vault ({label}): upstream `{}:{}/{database}` rejected startup (SQLSTATE {sqlstate})",
                    shared.binding.host, shared.binding.port
                );
                return Err(UpstreamAuthError {
                    sqlstate,
                    message: safe_msg,
                    password_rejected_before_auth_ok,
                    database_removed_before_ready,
                    upstream_pre_challenge_error,
                });
            }
            b'v' => {
                if let Some(minor) = decode_negotiate_protocol_minor(&body)
                    && minor < 2
                {
                    shared
                        .upstream_v3_2_downgraded
                        .store(true, Ordering::Release);
                    shared
                        .upstream_supports_v3_2
                        .store(false, Ordering::Release);
                }
            }
            b'K' => {
                if key_data.is_some() {
                    zeroize::Zeroize::zeroize(&mut body);
                    return Err(UpstreamAuthError::new(
                        "08P01",
                        format!("LPM Vault ({label}): upstream sent duplicate BackendKeyData"),
                    ));
                }
                let parsed = decode_backend_key_data(&body);
                zeroize::Zeroize::zeroize(&mut body);
                let parsed = parsed.map_err(|e| {
                    UpstreamAuthError::new(
                        "08P01",
                        format!("LPM Vault ({label}): invalid upstream BackendKeyData: {e}"),
                    )
                })?;
                key_data = Some(parsed);
                // Store only a sentinel marker; raw upstream cancel bytes stay in `Zeroizing`.
                push_bounded_startup_msg(
                    &mut buffered_msgs,
                    &mut buffered_bytes,
                    tag,
                    Vec::new(),
                    label,
                )?;
            }
            b'S' => {
                if let Some(ver) = parse_server_version_major(&body) {
                    shared
                        .observed_server_version_major
                        .store(u32::from(ver), Ordering::Relaxed);
                    if ver >= 18 && !shared.upstream_v3_2_downgraded.load(Ordering::Acquire) {
                        shared.upstream_supports_v3_2.store(true, Ordering::Release);
                    }
                }
                push_bounded_startup_msg(
                    &mut buffered_msgs,
                    &mut buffered_bytes,
                    tag,
                    body,
                    label,
                )?;
            }
            b'Z' => {
                if !authenticated_ok {
                    return Err(UpstreamAuthError::new(
                        "28000",
                        format!(
                            "LPM Vault ({label}): upstream sent ReadyForQuery without AuthenticationOk"
                        ),
                    ));
                }
                return Ok((upstream, cancel_target, key_data, buffered_msgs, body));
            }
            _ => {
                push_bounded_startup_msg(
                    &mut buffered_msgs,
                    &mut buffered_bytes,
                    tag,
                    body,
                    label,
                )?;
            }
        }
    }
}

fn push_bounded_startup_msg(
    buffered: &mut Vec<(u8, Vec<u8>)>,
    total_bytes: &mut usize,
    tag: u8,
    body: Vec<u8>,
    label: &str,
) -> Result<(), UpstreamAuthError> {
    if buffered.len() >= MAX_UPSTREAM_STARTUP_MESSAGES {
        return Err(UpstreamAuthError::new(
            "08P01",
            format!("LPM Vault ({label}): upstream sent too many startup messages"),
        ));
    }
    *total_bytes = total_bytes.saturating_add(body.len());
    if *total_bytes > MAX_UPSTREAM_STARTUP_BYTES {
        return Err(UpstreamAuthError::new(
            "08P01",
            format!("LPM Vault ({label}): upstream startup messages exceeded byte limit"),
        ));
    }
    buffered.push((tag, body));
    Ok(())
}

async fn upgrade_upstream_transport(
    transport: UpstreamTransport,
    shared: &SessionShared,
) -> Result<(UpstreamStream, Option<Vec<u8>>), String> {
    match transport {
        UpstreamTransport::Tcp { mut stream, .. } => {
            let Some(tls_cfg) = shared.upstream_tls.as_ref() else {
                return Ok((UpstreamStream::PlainTcp(stream), None));
            };
            let tls_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
            let ssl_req = encode_ssl_request();
            timeout_at(tls_deadline, async {
                stream.write_all(&ssl_req).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| "upstream SSLRequest write timed out".to_owned())?
            .map_err(|_| "failed sending upstream SSLRequest".to_owned())?;

            let reply = timeout_at(tls_deadline, stream.read_u8())
                .await
                .map_err(|_| "upstream timed out answering SSLRequest".to_owned())?
                .map_err(|_| "upstream closed after SSLRequest".to_owned())?;
            if reply != b'S' {
                return Err(
                    "upstream server refused TLS (answered 'N' to SSLRequest); plaintext is disabled for this binding"
                        .to_owned(),
                );
            }
            let server_name = ServerName::try_from(shared.binding.host.clone())
                .map_err(|_| format!("invalid TLS server name `{}`", shared.binding.host))?;
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let tls_stream = timeout_at(
                tls_deadline,
                connector.connect_with(server_name, stream, |conn| {
                    conn.set_buffer_limit(Some(INITIAL_RELAY_BUF_BYTES));
                }),
            )
            .await
            .map_err(|_| "upstream TLS handshake timed out".to_owned())?
            .map_err(|e| classify_upstream_tls_error(&e).to_owned())?;

            let cb_hash = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|leaf| tls_server_end_point_hash(leaf.as_ref()))
                .transpose()
                .map_err(|e| format!("failed computing channel binding hash: {e}"))?;
            Ok((UpstreamStream::TlsTcp(Box::new(tls_stream)), cb_hash))
        }
        #[cfg(unix)]
        UpstreamTransport::Unix { stream, .. } => Ok((UpstreamStream::Unix(stream), None)),
    }
}

async fn forward_upstream_cancel(
    shared: &SessionShared,
    entry: &ActiveCancelEntry,
) -> Result<(), String> {
    let cancel_deadline = Instant::now() + shared.connect_timeout;
    #[cfg(unix)]
    let transport = dial_cancel_target_with_connector(
        &shared.binding,
        &entry.target,
        shared.connect_timeout,
        shared.unix_upstream_connector.as_ref(),
    )
    .await
    .map_err(|e| e.to_string())?;
    #[cfg(not(unix))]
    let transport = dial_cancel_target(&shared.binding, &entry.target, shared.connect_timeout)
        .await
        .map_err(|e| e.to_string())?;
    let (mut upstream, _) = upgrade_upstream_transport(transport, shared).await?;
    let wire = Zeroizing::new(
        encode_cancel_request(entry.upstream_pid, &entry.upstream_secret)
            .map_err(|e| e.to_string())?,
    );
    timeout_at(cancel_deadline, async {
        upstream.write_all(&wire).await?;
        upstream.flush().await?;
        let _ = upstream.shutdown().await;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| "upstream cancel write timed out".to_owned())?
    .map_err(|e| e.to_string())?;
    Ok(())
}

async fn connect_and_capture_end_snapshot(
    shared: &SessionShared,
    database: &str,
    readability: CatalogReadability,
) -> (bool, bool, Result<SessionSnapshot, String>) {
    let startup_opts = end_check_startup_options(
        shared.binding.routing_options.as_deref(),
        shared.observed_major_version(),
    );
    let params = vec![
        ("user".to_owned(), shared.binding.user.clone()),
        ("database".to_owned(), database.to_owned()),
        ("options".to_owned(), startup_opts),
    ];
    let conn_res = match connect_and_auth_upstream(shared, database, &params).await {
        Ok(conn) => Ok(conn),
        Err(err)
            if shared.binding.mode != PgConnectionMode::Direct
                && err.upstream_pre_challenge_error
                && matches!(err.sqlstate.as_str(), "08P01" | "42704") =>
        {
            // Strict poolers (PgBouncer/Supavisor) can reject `-c` startup options;
            // retry once with routing options only (HARDENED_TX_PREAMBLE still sets
            // timeouts inside the read-only transaction).
            let mut fallback_params = vec![
                ("user".to_owned(), shared.binding.user.clone()),
                ("database".to_owned(), database.to_owned()),
            ];
            if let Some(routing) = shared.binding.routing_options.as_deref()
                && !routing.trim().is_empty()
            {
                fallback_params.push(("options".to_owned(), routing.trim().to_owned()));
            }
            connect_and_auth_upstream(shared, database, &fallback_params).await
        }
        Err(err) => Err(err),
    };

    match conn_res {
        Ok((mut upstream, _, _, _, _)) => {
            let snap = capture_snapshot(&mut upstream, database, readability).await;
            let _ = timeout(Duration::from_secs(2), async {
                let _ = write_typed_message(&mut upstream, b'X', &[]).await;
                let _ = upstream.shutdown().await;
            })
            .await;
            (false, false, snap)
        }
        Err(err) => (
            err.password_rejected_before_auth_ok,
            err.database_removed_before_ready,
            Err(err.message),
        ),
    }
}

fn parse_server_version_major(param_status_body: &[u8]) -> Option<u16> {
    let nul = param_status_body.iter().position(|&b| b == 0)?;
    let key = std::str::from_utf8(&param_status_body[..nul]).ok()?;
    if key != "server_version" {
        return None;
    }
    let val_bytes = &param_status_body[nul + 1..];
    let val_end = val_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(val_bytes.len());
    let val = std::str::from_utf8(&val_bytes[..val_end]).ok()?;
    let major_str = val.split(['.', ' ']).next()?;
    major_str.parse::<u16>().ok()
}

/// Post-startup bidirectional relay with 8 KiB initial buffers (grown up to
/// 64 KiB under load and shrunk back to 8 KiB after spikes or idle silence via
/// a single pinned timer), explicit TLS flushes, coalesced backend
/// message-boundary tracking for 6543 transaction-pooler hint injection, clean
/// half-close teardown, and bounded mid-stream revocation.
async fn relay_bidirectional(
    local: LocalStreamAny,
    upstream: UpstreamStream,
    shared: &SessionShared,
) {
    let (mut local_r, mut local_w) = local.into_split();
    let (mut up_r, mut up_w) = upstream.into_split();

    let mut revoke_rx_c2s = shared.revoke_tx.subscribe();
    let mut revoke_rx_s2c = shared.revoke_tx.subscribe();
    let is_tx_pooler = shared.binding.mode == PgConnectionMode::TransactionPooler;
    let label = shared.binding_label.clone();

    if *revoke_rx_s2c.borrow_and_update() || shared.revoked.load(Ordering::Acquire) {
        let _ = timeout(
            REVOKE_FATAL_WRITE_TIMEOUT,
            send_revoked_fatal(&mut local_w, &label),
        )
        .await;
        let _ = timeout(REVOKE_FATAL_WRITE_TIMEOUT, local_w.shutdown()).await;
        let _ = timeout(REVOKE_FATAL_WRITE_TIMEOUT, up_w.shutdown()).await;
        return;
    }

    let c2s = async {
        let mut buf = vec![0u8; INITIAL_RELAY_BUF_BYTES];
        let mut last_read_at = Instant::now();
        let mut shrink_armed = false;
        let idle_timer = tokio::time::sleep(IDLE_SHRINK_DELAY);
        tokio::pin!(idle_timer);

        loop {
            tokio::select! {
                biased;
                _ = wait_revoked(&mut revoke_rx_c2s) => {
                    break;
                }
                read = local_r.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            last_read_at = Instant::now();
                            let write_res = race_with_revoke(&mut revoke_rx_c2s, async {
                                up_w.write_all(&buf[..n]).await?;
                                up_w.flush().await
                            })
                            .await;
                            if !matches!(write_res, Some(Ok(()))) {
                                break;
                            }
                            adjust_relay_buffer(&mut buf, n);
                            if buf.len() > INITIAL_RELAY_BUF_BYTES && !shrink_armed {
                                idle_timer.as_mut().reset(last_read_at + IDLE_SHRINK_DELAY);
                                shrink_armed = true;
                            } else if buf.len() <= INITIAL_RELAY_BUF_BYTES {
                                shrink_armed = false;
                            }
                        }
                    }
                }
                () = &mut idle_timer, if shrink_armed => {
                    if last_read_at.elapsed() >= IDLE_SHRINK_DELAY {
                        shrink_relay_buffer(&mut buf);
                        shrink_armed = false;
                    } else {
                        idle_timer.as_mut().reset(last_read_at + IDLE_SHRINK_DELAY);
                    }
                }
            }
        }
        let _ = timeout(REVOKE_FATAL_WRITE_TIMEOUT, up_w.shutdown()).await;
    };

    let s2c = async {
        let mut read_buf = vec![0u8; INITIAL_RELAY_BUF_BYTES];
        let mut state = BackendBoundaryState::Header {
            hdr: [0u8; 5],
            filled: 0,
        };
        let mut revoked =
            *revoke_rx_s2c.borrow_and_update() || shared.revoked.load(Ordering::Acquire);
        let mut revoke_deadline: Option<Instant> = None;
        let mut last_read_at = Instant::now();
        let mut shrink_armed = false;
        let idle_timer = tokio::time::sleep(IDLE_SHRINK_DELAY);
        tokio::pin!(idle_timer);

        if revoked {
            let _ = timeout(
                REVOKE_FATAL_WRITE_TIMEOUT,
                send_revoked_fatal(&mut local_w, &label),
            )
            .await;
            let _ = timeout(REVOKE_FATAL_WRITE_TIMEOUT, local_w.shutdown()).await;
            return;
        }

        loop {
            let drain_timeout = async {
                match revoke_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;
                _ = wait_revoked(&mut revoke_rx_s2c), if !revoked => {
                    revoked = true;
                    shrink_armed = false;
                    if state.is_at_boundary() {
                        let _ = timeout(
                            REVOKE_FATAL_WRITE_TIMEOUT,
                            send_revoked_fatal(&mut local_w, &label),
                        )
                        .await;
                        break;
                    }
                    revoke_deadline = Some(Instant::now() + REVOKE_FRAME_DRAIN_TIMEOUT);
                }
                _ = drain_timeout => {
                    break;
                }
                read = up_r.read(&mut read_buf) => {
                    match read {
                        Ok(0) | Err(_) => {
                            if revoked && state.is_at_boundary() {
                                let _ = timeout(
                                    REVOKE_FATAL_WRITE_TIMEOUT,
                                    send_revoked_fatal(&mut local_w, &label),
                                )
                                .await;
                            }
                            break;
                        }
                        Ok(n) => {
                            last_read_at = Instant::now();
                            let write_ok = if revoked {
                                let dl = revoke_deadline.unwrap_or_else(|| Instant::now() + REVOKE_FRAME_DRAIN_TIMEOUT);
                                matches!(
                                    timeout_at(dl, async {
                                        forward_backend_chunk(
                                            &read_buf[..n],
                                            &mut state,
                                            &mut local_w,
                                            is_tx_pooler,
                                            &label,
                                            true,
                                        )
                                        .await?;
                                        local_w.flush().await
                                    })
                                    .await,
                                    Ok(Ok(()))
                                )
                            } else {
                                matches!(
                                    race_with_revoke(&mut revoke_rx_s2c, async {
                                        forward_backend_chunk(
                                            &read_buf[..n],
                                            &mut state,
                                            &mut local_w,
                                            is_tx_pooler,
                                            &label,
                                            false,
                                        )
                                        .await?;
                                        local_w.flush().await
                                    })
                                    .await,
                                    Some(Ok(()))
                                )
                            };
                            if !write_ok {
                                break;
                            }
                            if revoked && state.is_at_boundary() {
                                let _ = timeout(
                                    REVOKE_FATAL_WRITE_TIMEOUT,
                                    send_revoked_fatal(&mut local_w, &label),
                                )
                                .await;
                                break;
                            }
                            adjust_relay_buffer(&mut read_buf, n);
                            if !revoked && read_buf.len() > INITIAL_RELAY_BUF_BYTES && !shrink_armed {
                                idle_timer.as_mut().reset(last_read_at + IDLE_SHRINK_DELAY);
                                shrink_armed = true;
                            } else if read_buf.len() <= INITIAL_RELAY_BUF_BYTES {
                                shrink_armed = false;
                            }
                        }
                    }
                }
                () = &mut idle_timer, if shrink_armed && !revoked => {
                    if last_read_at.elapsed() >= IDLE_SHRINK_DELAY {
                        shrink_relay_buffer(&mut read_buf);
                        shrink_armed = false;
                    } else {
                        idle_timer.as_mut().reset(last_read_at + IDLE_SHRINK_DELAY);
                    }
                }
            }
        }
        let _ = timeout(REVOKE_FATAL_WRITE_TIMEOUT, local_w.shutdown()).await;
    };

    tokio::pin!(c2s);
    tokio::pin!(s2c);

    tokio::select! {
        _ = &mut s2c => {
            // Backend closed or revoked: abort c2s immediately on return.
        }
        _ = &mut c2s => {
            let drain_limit = if shared.revoked.load(Ordering::Acquire) {
                REVOKE_FRAME_DRAIN_TIMEOUT + REVOKE_FATAL_WRITE_TIMEOUT
            } else {
                HALF_CLOSE_DRAIN_TIMEOUT
            };
            let _ = timeout(drain_limit, &mut s2c).await;
        }
    }
}

fn adjust_relay_buffer(buf: &mut Vec<u8>, last_read: usize) {
    if last_read == buf.len() && buf.len() < MAX_RELAY_BUF_BYTES {
        let next = (buf.len() * 2).min(MAX_RELAY_BUF_BYTES);
        buf.resize(next, 0);
    } else if last_read < INITIAL_RELAY_BUF_BYTES / 2 && buf.len() > INITIAL_RELAY_BUF_BYTES {
        shrink_relay_buffer(buf);
    }
}

fn shrink_relay_buffer(buf: &mut Vec<u8>) {
    if buf.len() > INITIAL_RELAY_BUF_BYTES {
        buf.truncate(INITIAL_RELAY_BUF_BYTES);
        buf.shrink_to(INITIAL_RELAY_BUF_BYTES);
    }
}

async fn send_revoked_fatal<W: AsyncWrite + Unpin>(
    writer: &mut W,
    label: &str,
) -> Result<(), WireError> {
    let body = encode_error_response(
        "FATAL",
        "57P01",
        &format!("LPM Vault ({label}): session revoked"),
        None,
    );
    write_typed_message(writer, b'E', &body).await
}

enum BackendBoundaryState {
    Header { hdr: [u8; 5], filled: usize },
    PassThrough { remaining: usize },
    BufferError { body: Vec<u8>, remaining: usize },
}

impl BackendBoundaryState {
    fn is_at_boundary(&self) -> bool {
        matches!(self, Self::Header { filled: 0, .. })
    }
}

/// Scans `data` on PostgreSQL backend message boundaries and coalesces all
/// contiguous pass-through frames into single `write_all` calls.
async fn forward_backend_chunk<W: AsyncWrite + Unpin>(
    data: &[u8],
    state: &mut BackendBoundaryState,
    writer: &mut W,
    is_tx_pooler: bool,
    label: &str,
    stop_at_boundary: bool,
) -> Result<(), std::io::Error> {
    let mut pos = 0usize;
    let mut passthrough_span_start: Option<usize> = None;

    while pos < data.len() {
        match state {
            BackendBoundaryState::Header { hdr, filled } => {
                // Fast path: full 5-byte header available directly inside `data[pos..]`.
                if *filled == 0 && data.len() - pos >= 5 {
                    let tag = data[pos];
                    let len = u32::from_be_bytes([
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                        data[pos + 4],
                    ]) as usize;
                    if !(4..=MAX_BACKEND_MESSAGE_BYTES).contains(&len) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "malformed backend message length",
                        ));
                    }
                    let payload_len = len - 4;
                    if is_tx_pooler && tag == b'E' && payload_len <= 16 * 1024 {
                        if let Some(start) = passthrough_span_start.take() {
                            writer.write_all(&data[start..pos]).await?;
                        }
                        pos += 5;
                        if payload_len == 0 {
                            flush_rewritten_error(writer, &[], label).await?;
                            if stop_at_boundary {
                                return Ok(());
                            }
                        } else {
                            *state = BackendBoundaryState::BufferError {
                                body: Vec::with_capacity(payload_len),
                                remaining: payload_len,
                            };
                        }
                    } else {
                        passthrough_span_start.get_or_insert(pos);
                        pos += 5;
                        if payload_len == 0 {
                            if stop_at_boundary {
                                if let Some(start) = passthrough_span_start.take() {
                                    writer.write_all(&data[start..pos]).await?;
                                }
                                return Ok(());
                            }
                        } else {
                            *state = BackendBoundaryState::PassThrough {
                                remaining: payload_len,
                            };
                        }
                    }
                    continue;
                }

                // Slow path: header straddles chunk boundary.
                if let Some(start) = passthrough_span_start.take() {
                    writer.write_all(&data[start..pos]).await?;
                }
                let need = 5 - *filled;
                let take = need.min(data.len() - pos);
                hdr[*filled..*filled + take].copy_from_slice(&data[pos..pos + take]);
                *filled += take;
                pos += take;
                if *filled == 5 {
                    let tag = hdr[0];
                    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    if !(4..=MAX_BACKEND_MESSAGE_BYTES).contains(&len) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "malformed backend message length",
                        ));
                    }
                    let payload_len = len - 4;
                    if is_tx_pooler && tag == b'E' && payload_len <= 16 * 1024 {
                        if payload_len == 0 {
                            flush_rewritten_error(writer, &[], label).await?;
                            *state = BackendBoundaryState::Header {
                                hdr: [0u8; 5],
                                filled: 0,
                            };
                            if stop_at_boundary {
                                return Ok(());
                            }
                        } else {
                            *state = BackendBoundaryState::BufferError {
                                body: Vec::with_capacity(payload_len),
                                remaining: payload_len,
                            };
                        }
                    } else {
                        writer.write_all(hdr).await?;
                        if payload_len == 0 {
                            *state = BackendBoundaryState::Header {
                                hdr: [0u8; 5],
                                filled: 0,
                            };
                            if stop_at_boundary {
                                return Ok(());
                            }
                        } else {
                            *state = BackendBoundaryState::PassThrough {
                                remaining: payload_len,
                            };
                        }
                    }
                }
            }
            BackendBoundaryState::PassThrough { remaining } => {
                passthrough_span_start.get_or_insert(pos);
                let take = (*remaining).min(data.len() - pos);
                pos += take;
                *remaining -= take;
                if *remaining == 0 {
                    *state = BackendBoundaryState::Header {
                        hdr: [0u8; 5],
                        filled: 0,
                    };
                    if stop_at_boundary {
                        if let Some(start) = passthrough_span_start.take() {
                            writer.write_all(&data[start..pos]).await?;
                        }
                        return Ok(());
                    }
                }
            }
            BackendBoundaryState::BufferError { body, remaining } => {
                let take = (*remaining).min(data.len() - pos);
                body.extend_from_slice(&data[pos..pos + take]);
                pos += take;
                *remaining -= take;
                if *remaining == 0 {
                    flush_rewritten_error(writer, body, label).await?;
                    *state = BackendBoundaryState::Header {
                        hdr: [0u8; 5],
                        filled: 0,
                    };
                    if stop_at_boundary {
                        return Ok(());
                    }
                }
            }
        }
    }

    if let Some(start) = passthrough_span_start.take()
        && start < pos
    {
        writer.write_all(&data[start..pos]).await?;
    }
    Ok(())
}

async fn flush_rewritten_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    body: &[u8],
    label: &str,
) -> Result<(), std::io::Error> {
    let final_body = maybe_inject_tx_pooler_hint(body, label);
    let to_send = final_body.as_deref().unwrap_or(body);
    let mut frame = Vec::with_capacity(5 + to_send.len());
    push_typed_message(&mut frame, b'E', to_send).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "rewritten error frame exceeded PostgreSQL wire limit",
        )
    })?;
    writer.write_all(&frame).await
}
