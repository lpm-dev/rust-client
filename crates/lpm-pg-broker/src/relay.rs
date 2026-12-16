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
//!   demand and shrunk back to 8 KiB after spikes to stay within §14's
//!   <= 64 KiB idle connection budget), with backend message-boundary tracking
//!   for 6543 transaction-pooler hint injection and clean mid-stream revocation.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::checks::{
    EndCheckCircuitBreaker, EndCheckOutcome, RolePrivilegeReport, SessionSnapshot,
    TouchedDatabases, capture_opening_inspection, capture_snapshot, evaluate_end_check_result,
};
use crate::connect::{
    CancelTarget, DEFAULT_CONNECT_TIMEOUT, UpstreamTransport, dial_cancel_target, dial_upstream,
};
use crate::scram::{
    ChannelBinding, DEFAULT_LOCAL_SCRAM_ITERATIONS, MECH_SCRAM_SHA_256, MECH_SCRAM_SHA_256_PLUS,
    ScramClient, ScramServer, ScramVerifier,
};
use crate::standin::{PgStandInEnv, build_standin_env, generate_session_token};
use crate::tls::{
    build_ephemeral_local_tls_config, build_upstream_tls_config, tls_server_end_point_hash,
};
use crate::wire::{
    AuthMessage, ErrorFields, InitialPacket, MAX_STARTUP_MESSAGE_BYTES, PROTOCOL_V3_0,
    PROTOCOL_V3_2, WireError, decode_auth_message, decode_backend_key_data,
    decode_sasl_initial_response, encode_auth_ok, encode_auth_sasl, encode_auth_sasl_continue,
    encode_auth_sasl_final, encode_backend_key_data, encode_cancel_request, encode_error_response,
    encode_negotiate_protocol_version, encode_sasl_initial_response, encode_ssl_request,
    encode_startup_message, filter_startup_params, maybe_inject_tx_pooler_hint, preserved_sqlstate,
    read_initial_packet, read_typed_message, send_fatal, write_typed_message,
};

/// Initial per-direction relay buffer size (Appendix D: 8 KiB to meet <= 64 KiB idle budget).
pub const INITIAL_RELAY_BUF_BYTES: usize = 8 * 1024;
/// Peak per-direction relay buffer size during large bursts; shrunk back afterward.
pub const MAX_RELAY_BUF_BYTES: usize = 64 * 1024;
/// Maximum handshake duration from TCP accept to ReadyForQuery (v1 §6: 10 s).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Wait time for a per-session connection slot before returning 53300 (v1 §6: 5 s).
pub const CONNECTION_SLOT_WAIT: Duration = Duration::from_secs(5);
/// Maximum cancel requests accepted per second per session.
const MAX_CANCELS_PER_SECOND: u32 = 32;
/// Maximum failed local SCRAM attempts before short backoff throttle engages.
const AUTH_THROTTLE_THRESHOLD: u32 = 3;
/// Maximum simultaneous accepted sockets waiting in handshake (accept cap).
const MAX_PENDING_HANDSHAKES: usize = 64;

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
    /// Maximum concurrent client connections for this session (default 32).
    pub max_connections: u32,
    /// Local SCRAM-SHA-256 iteration count (default 4096).
    pub local_scram_iterations: u32,
    /// Upstream connect timeout (default 10 s).
    pub connect_timeout: Duration,
    /// When true, captures opening privilege report + catalog snapshot on the
    /// first upstream connection for each touched database.
    pub capture_opening_inspection: bool,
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
            max_connections: 32,
            local_scram_iterations: DEFAULT_LOCAL_SCRAM_ITERATIONS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            capture_opening_inspection: true,
        }
    }
}

#[derive(Clone)]
struct ActiveCancelEntry {
    conn_id: u64,
    local_pid: i32,
    local_secret: Vec<u8>,
    upstream_pid: i32,
    upstream_secret: Vec<u8>,
    target: CancelTarget,
}

struct CancelRateLimiter {
    window_start: Instant,
    count: u32,
}

struct SessionShared {
    binding_label: String,
    binding: PostgresqlBinding,
    upstream_password: Zeroizing<Vec<u8>>,
    verifier: ScramVerifier,
    upstream_tls: Option<Arc<ClientConfig>>,
    local_tls: Mutex<Option<Arc<ServerConfig>>>,
    max_connections: u32,
    conn_semaphore: Arc<Semaphore>,
    handshake_semaphore: Arc<Semaphore>,
    connect_timeout: Duration,
    capture_opening_inspection: bool,
    /// Set once the upstream has authenticated with SCRAM-SHA-256-PLUS; refuses
    /// any subsequent downgrade to plain SCRAM (Appendix D).
    seen_scram_plus: AtomicBool,
    /// Set once upstream advertises `server_version` >= 18 so future connections
    /// negotiate protocol 3.2 upstream (Appendix D).
    upstream_supports_v3_2: AtomicBool,
    revoked: AtomicBool,
    revoke_tx: watch::Sender<bool>,
    failed_auth_count: AtomicU32,
    next_conn_id: AtomicU64,
    active_cancels: Mutex<Vec<ActiveCancelEntry>>,
    cancel_rate: Mutex<CancelRateLimiter>,
    touched_databases: Mutex<TouchedDatabases>,
    privilege_report: Mutex<Option<RolePrivilegeReport>>,
    opening_snapshots: Mutex<BTreeMap<String, SessionSnapshot>>,
    circuit_breaker: Mutex<EndCheckCircuitBreaker>,
}

impl SessionShared {
    fn local_tls_config(&self) -> Result<Arc<ServerConfig>, crate::tls::TlsConfigError> {
        let mut guard = self.local_tls.lock();
        if let Some(cfg) = guard.as_ref() {
            return Ok(Arc::clone(cfg));
        }
        let cfg = build_ephemeral_local_tls_config()?;
        *guard = Some(Arc::clone(&cfg));
        Ok(cfg)
    }

    fn uses_upstream_tls(&self) -> bool {
        !self.binding.plaintext_loopback
            && !self.binding.allow_local_vm_bridge_plaintext
            && self.binding.unix_socket_path.is_none()
    }

    fn register_cancel(&self, entry: ActiveCancelEntry) {
        self.active_cancels.lock().push(entry);
    }

    fn unregister_cancel(&self, conn_id: u64) {
        self.active_cancels.lock().retain(|e| e.conn_id != conn_id);
    }

    fn lookup_cancel_constant_time(&self, pid: i32, secret: &[u8]) -> Option<ActiveCancelEntry> {
        {
            let mut limiter = self.cancel_rate.lock();
            if limiter.window_start.elapsed() >= Duration::from_secs(1) {
                limiter.window_start = Instant::now();
                limiter.count = 0;
            }
            if limiter.count >= MAX_CANCELS_PER_SECOND {
                return None;
            }
            limiter.count += 1;
        }
        let entries = self.active_cancels.lock();
        let mut matched: Option<ActiveCancelEntry> = None;
        for entry in entries.iter() {
            let pid_eq = entry.local_pid.to_be_bytes().ct_eq(&pid.to_be_bytes());
            let secret_eq = if entry.local_secret.len() == secret.len() {
                entry.local_secret.as_slice().ct_eq(secret)
            } else {
                subtle::Choice::from(0)
            };
            if (pid_eq & secret_eq).unwrap_u8() == 1 {
                matched = Some(entry.clone());
            }
        }
        matched
    }
}

/// Live brokered PostgreSQL session handle.
pub struct PgBrokerSession {
    port: u16,
    standin: PgStandInEnv,
    session_token: Zeroizing<String>,
    shared: Arc<SessionShared>,
    accept_task: Option<JoinHandle<()>>,
}

impl PgBrokerSession {
    /// Starts a new brokered PostgreSQL session listening on `127.0.0.1:<port>`
    /// inside the frozen broker port block (`23552..=23615`).
    pub async fn start(config: PgSessionConfig) -> Result<Self, RelayError> {
        let listener = bind_in_port_block(config.listen_port).await?;
        let port = listener.local_addr()?.port();

        let session_token = generate_session_token();
        let verifier = ScramVerifier::from_token(&session_token, config.local_scram_iterations)?;
        let standin = build_standin_env(&config.binding, port, &session_token);

        let uses_tls = !config.binding.plaintext_loopback
            && !config.binding.allow_local_vm_bridge_plaintext
            && config.binding.unix_socket_path.is_none();
        let upstream_tls = if uses_tls {
            Some(build_upstream_tls_config(&config.binding.trust)?)
        } else {
            None
        };

        let upstream_v3_2 = config
            .binding
            .server_version_major
            .is_some_and(|major| major >= 18);
        let max_conns = config.max_connections.clamp(1, 256);
        let (revoke_tx, _revoke_rx) = watch::channel(false);

        let shared = Arc::new(SessionShared {
            binding_label: config.binding_label,
            binding: config.binding,
            upstream_password: config.upstream_password,
            verifier,
            upstream_tls,
            local_tls: Mutex::new(None),
            max_connections: max_conns,
            conn_semaphore: Arc::new(Semaphore::new(max_conns as usize)),
            handshake_semaphore: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            connect_timeout: config.connect_timeout,
            capture_opening_inspection: config.capture_opening_inspection,
            seen_scram_plus: AtomicBool::new(false),
            upstream_supports_v3_2: AtomicBool::new(upstream_v3_2),
            revoked: AtomicBool::new(false),
            revoke_tx,
            failed_auth_count: AtomicU32::new(0),
            next_conn_id: AtomicU64::new(1),
            active_cancels: Mutex::new(Vec::new()),
            cancel_rate: Mutex::new(CancelRateLimiter {
                window_start: Instant::now(),
                count: 0,
            }),
            touched_databases: Mutex::new(TouchedDatabases::default()),
            privilege_report: Mutex::new(None),
            opening_snapshots: Mutex::new(BTreeMap::new()),
            circuit_breaker: Mutex::new(EndCheckCircuitBreaker::new()),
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
            accept_task: Some(accept_task),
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

    /// Revokes the session immediately:
    /// 1. Marks the session revoked and wakes all active relays to send FATAL
    ///    `57P01` at the next message boundary and close.
    /// 2. Sends upstream `CancelRequest` for every active connection so running
    ///    queries terminate promptly (within §14's <= 100 ms revoke budget).
    /// 3. Stops accepting new connections.
    pub async fn revoke(&mut self) -> usize {
        self.shared.revoked.store(true, Ordering::Release);
        let _ = self.shared.revoke_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
        let entries: Vec<ActiveCancelEntry> = self.shared.active_cancels.lock().clone();
        let mut cancel_tasks = tokio::task::JoinSet::new();
        for entry in entries {
            let shared = Arc::clone(&self.shared);
            cancel_tasks.spawn(async move {
                let _ = forward_upstream_cancel(&shared, &entry).await;
            });
        }
        let mut sent = 0usize;
        while cancel_tasks.join_next().await.is_some() {
            sent += 1;
        }
        sent
    }

    /// Runs the hardened end-of-session check off the CLI exit path against every
    /// database touched during this session (using the opening snapshot), honoring
    /// the per-credential-group single-failure circuit breaker.
    pub async fn run_end_check(&self) -> BTreeMap<String, EndCheckOutcome> {
        let snapshots = self.opening_snapshots();
        let mut outcomes = BTreeMap::new();
        for (db, before) in snapshots {
            if self.shared.circuit_breaker.lock().is_tripped() {
                outcomes.insert(
                    db,
                    EndCheckOutcome::Unverified {
                        reason: "end-check circuit breaker tripped after prior 28P01 rejection"
                            .to_owned(),
                    },
                );
                continue;
            }
            let (rejected_28p01, after_res) =
                connect_and_capture_end_snapshot(&self.shared, &db, before.readability).await;
            let mut cb = self.shared.circuit_breaker.lock();
            let outcome = evaluate_end_check_result(&mut cb, rejected_28p01, &before, after_res);
            outcomes.insert(db, outcome);
        }
        outcomes
    }
}

impl Drop for PgBrokerSession {
    fn drop(&mut self) {
        self.shared.revoked.store(true, Ordering::Release);
        let _ = self.shared.revoke_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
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

async fn accept_loop(listener: TcpListener, shared: Arc<SessionShared>) {
    let mut revoke_rx = shared.revoke_tx.subscribe();
    loop {
        tokio::select! {
            _ = revoke_rx.changed() => {
                if *revoke_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    break;
                };
                if shared.revoked.load(Ordering::Acquire) {
                    let mut s = stream;
                    let _ = send_fatal(&mut s, "57P01", "LPM Vault: session ended", None).await;
                    continue;
                }
                let Ok(hs_permit) = Arc::clone(&shared.handshake_semaphore).try_acquire_owned() else {
                    let mut s = stream;
                    let _ = send_fatal(
                        &mut s,
                        "53300",
                        "LPM Vault: too many concurrent PostgreSQL handshakes",
                        None,
                    ).await;
                    continue;
                };
                let conn_shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    handle_local_connection(stream, conn_shared, hs_permit).await;
                });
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

    async fn read_initial(&mut self, first_byte: Option<u8>) -> Result<InitialPacket, WireError> {
        match self {
            Self::Plain(s) => read_initial_packet(s, first_byte).await,
            Self::Tls(s) => read_initial_packet(s, first_byte).await,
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

    async fn read_initial(&mut self, first_byte: Option<u8>) -> Result<InitialPacket, WireError> {
        match self {
            Self::Plain(s) => read_initial_packet(s, first_byte).await,
            Self::Tls(s) => read_initial_packet(s, first_byte).await,
            Self::DirectTls(s) => read_initial_packet(s, first_byte).await,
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

impl AsyncRead for LocalStreamAny {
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

impl AsyncWrite for LocalStreamAny {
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

async fn handle_local_connection(
    mut tcp: TcpStream,
    shared: Arc<SessionShared>,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
) {
    // 1. Read first byte to distinguish direct TLS (0x16) from PostgreSQL startup packet.
    let first_byte = match timeout(HANDSHAKE_TIMEOUT, tcp.read_u8()).await {
        Ok(Ok(b)) => b,
        _ => return,
    };

    let mut local = if first_byte == 0x16 {
        let Ok(cfg) = shared.local_tls_config() else {
            return;
        };
        let acceptor = TlsAcceptor::from(cfg);
        let prefixed = PrefixedStream {
            prefix: Some(first_byte),
            inner: tcp,
        };
        match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(prefixed)).await {
            Ok(Ok(tls)) => {
                // Direct TLS requires ALPN `postgresql` per PostgreSQL 17+ spec.
                if tls.get_ref().1.alpn_protocol() != Some(crate::tls::PG_ALPN) {
                    return;
                }
                LocalStreamAny::DirectTls(Box::new(tls))
            }
            _ => return,
        }
    } else {
        match negotiate_local_initial_loop(tcp, first_byte, &shared).await {
            Ok((stream, packet)) => {
                if let InitialPacket::CancelRequest { pid, secret } = packet {
                    handle_local_cancel(stream, &shared, pid, &secret).await;
                    return;
                }
                let InitialPacket::Startup {
                    protocol_version,
                    params,
                } = packet
                else {
                    return;
                };
                finish_local_startup(stream, shared, handshake_permit, protocol_version, params)
                    .await;
                return;
            }
            Err(()) => return,
        }
    };

    // Direct TLS path: read the StartupMessage or CancelRequest inside TLS.
    let packet = match timeout(HANDSHAKE_TIMEOUT, local.read_initial(None)).await {
        Ok(Ok(pkt)) => pkt,
        _ => return,
    };
    match packet {
        InitialPacket::CancelRequest { pid, secret } => {
            handle_local_cancel(local, &shared, pid, &secret).await;
        }
        InitialPacket::Startup {
            protocol_version,
            params,
        } => {
            finish_local_startup(local, shared, handshake_permit, protocol_version, params).await;
        }
        InitialPacket::SslRequest | InitialPacket::GssEncRequest => {
            let _ = local
                .send_fatal(
                    "08P01",
                    "LPM Vault: unexpected TLS/GSS negotiation inside TLS stream",
                    None,
                )
                .await;
        }
    }
}

async fn negotiate_local_initial_loop(
    tcp: TcpStream,
    first_byte: u8,
    shared: &SessionShared,
) -> Result<(LocalStreamAny, InitialPacket), ()> {
    let mut pending_first = Some(first_byte);
    let mut local = LocalStream::Plain(tcp);
    // Allow at most 2 preamble probes (e.g., GSSENCRequest then SSLRequest).
    for _ in 0..3 {
        let pkt = match timeout(HANDSHAKE_TIMEOUT, local.read_initial(pending_first.take())).await {
            Ok(Ok(pkt)) => pkt,
            _ => return Err(()),
        };
        match pkt {
            InitialPacket::GssEncRequest => {
                if local.is_tls() {
                    return Err(());
                }
                if let LocalStream::Plain(ref mut s) = local
                    && (s.write_all(b"N").await.is_err() || s.flush().await.is_err())
                {
                    return Err(());
                }
            }
            InitialPacket::SslRequest => {
                if local.is_tls() {
                    return Err(());
                }
                let LocalStream::Plain(mut s) = local else {
                    return Err(());
                };
                let Ok(cfg) = shared.local_tls_config() else {
                    let _ = s.write_all(b"N").await;
                    return Err(());
                };
                if s.write_all(b"S").await.is_err() || s.flush().await.is_err() {
                    return Err(());
                }
                let acceptor = TlsAcceptor::from(cfg);
                let tls = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(s)).await {
                    Ok(Ok(tls)) => tls,
                    _ => return Err(()),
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
    pid: i32,
    secret: &[u8],
) {
    if let Some(entry) = shared.lookup_cancel_constant_time(pid, secret) {
        let _ = forward_upstream_cancel(shared, &entry).await;
    }
    // Appendix D: when a cancel arrives inside local TLS (libpq 17+ PQcancelCreate),
    // forward upstream first, then close cleanly with TLS `close_notify`.
    if local.is_tls() {
        local.shutdown_cleanly().await;
    }
}

async fn finish_local_startup(
    mut local: LocalStreamAny,
    shared: Arc<SessionShared>,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
    local_protocol_version: u32,
    client_params: Vec<(String, String)>,
) {
    if shared.revoked.load(Ordering::Acquire) {
        let _ = local
            .send_fatal("57P01", "LPM Vault: session ended", None)
            .await;
        return;
    }

    // 1. Validate startup parameters (reject replication, enforce user, filter params).
    let filtered = match filter_startup_params(
        &client_params,
        &shared.binding.user,
        &shared.binding.database,
        shared.binding.routing_options.as_deref(),
    ) {
        Ok(f) => f,
        Err((sqlstate, message)) => {
            let _ = local.send_fatal(&sqlstate, &message, None).await;
            return;
        }
    };

    // 2. Authenticate client locally via SCRAM-SHA-256 (4096 iter) against session verifier.
    let auth_res = timeout(
        HANDSHAKE_TIMEOUT,
        authenticate_local_scram(&mut local, &shared),
    )
    .await;
    match auth_res {
        Ok(Ok(())) => {
            shared.failed_auth_count.store(0, Ordering::Relaxed);
        }
        Ok(Err(msg)) => {
            let fails = shared.failed_auth_count.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= AUTH_THROTTLE_THRESHOLD {
                let backoff_ms =
                    50u64.saturating_mul(1u64 << (fails - AUTH_THROTTLE_THRESHOLD).min(5));
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
            let _ = local.send_fatal("28P01", &msg, None).await;
            return;
        }
        Err(_) => {
            let _ = local
                .send_fatal("08P01", "LPM Vault: local authentication timed out", None)
                .await;
            return;
        }
    }

    // 3. Acquire per-session connection slot (wait up to 5 s, then 53300 naming the limit).
    let conn_permit = match timeout(
        CONNECTION_SLOT_WAIT,
        Arc::clone(&shared.conn_semaphore).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        _ => {
            let _ = local
                .send_fatal(
                    "53300",
                    &format!(
                        "LPM Vault ({}): session reached its maxConnections limit ({})",
                        shared.binding_label, shared.max_connections
                    ),
                    None,
                )
                .await;
            return;
        }
    };

    // Handshake limit is only for unauthenticated/in-progress handshakes; drop now.
    drop(handshake_permit);

    // 4. Connect and authenticate upstream.
    let upstream_conn =
        match connect_and_auth_upstream(&shared, &filtered.database, &filtered.upstream_params)
            .await
        {
            Ok(conn) => conn,
            Err((sqlstate, message)) => {
                let _ = local.send_fatal(&sqlstate, &message, None).await;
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

    // 5. Record touched database and run opening privilege report + snapshot on first connection.
    let first_for_db = shared.touched_databases.lock().record(&filtered.database);
    if first_for_db && shared.capture_opening_inspection {
        match capture_opening_inspection(&mut upstream, &filtered.database).await {
            Ok((report, snapshot)) => {
                let mut priv_guard = shared.privilege_report.lock();
                if priv_guard.is_none() {
                    *priv_guard = Some(report);
                }
                drop(priv_guard);
                shared
                    .opening_snapshots
                    .lock()
                    .insert(filtered.database.clone(), snapshot);
            }
            Err(err) => {
                tracing::warn!(
                    binding = %shared.binding_label,
                    database = %filtered.database,
                    error = %err,
                    "opening PostgreSQL session inspection failed"
                );
            }
        }
    }

    // 6. Send local AuthenticationOk, negotiated startup parameters, rewritten BackendKeyData,
    // and ReadyForQuery.
    if local.write_msg(b'R', &encode_auth_ok()).await.is_err() {
        return;
    }

    let conn_id = shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let mut registered_cancel = false;

    for (tag, body) in buffered_startup_msgs {
        if tag == b'K' {
            if let Some((up_pid, up_secret)) = upstream_key_data.as_ref() {
                // Fresh random local cancel key: 4 bytes for 3.0 clients, 32 bytes for 3.2 clients.
                let local_key_len = if local_protocol_version >= PROTOCOL_V3_2 {
                    32
                } else {
                    4
                };
                let mut local_secret = vec![0u8; local_key_len];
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
                if local.write_msg(b'K', &rewritten).await.is_err() {
                    shared.unregister_cancel(conn_id);
                    return;
                }
                continue;
            }
        } else if tag == b'v' {
            // Only forward NegotiateProtocolVersion if client actually asked > 3.0.
            if local_protocol_version == PROTOCOL_V3_0 {
                continue;
            }
        }
        if local.write_msg(tag, &body).await.is_err() {
            if registered_cancel {
                shared.unregister_cancel(conn_id);
            }
            return;
        }
    }

    // If local client requested 3.2 and we chose 3.0 on a path where backend did
    // not send NegotiateProtocolVersion (or we already negotiated 3.0), note that
    // our rewritten BackendKeyData already matched `local_protocol_version`.
    let _ = encode_negotiate_protocol_version;

    if local.write_msg(b'Z', &ready_for_query_body).await.is_err() {
        if registered_cancel {
            shared.unregister_cancel(conn_id);
        }
        return;
    }

    // 7. Post-startup bidirectional relay with 8 KiB initial buffers & boundary tracking.
    relay_bidirectional(local, upstream, &shared).await;

    if registered_cancel {
        shared.unregister_cancel(conn_id);
    }
    drop(conn_permit);
}

async fn authenticate_local_scram(
    local: &mut LocalStreamAny,
    shared: &SessionShared,
) -> Result<(), String> {
    local
        .write_msg(b'R', &encode_auth_sasl(&[MECH_SCRAM_SHA_256]))
        .await
        .map_err(|_| "LPM Vault: client disconnected during authentication".to_owned())?;

    let (tag, body) = local
        .read_msg(MAX_STARTUP_MESSAGE_BYTES)
        .await
        .map_err(|_| "LPM Vault: malformed SCRAM initial response".to_owned())?;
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

    let (tag2, client_final) = local
        .read_msg(MAX_STARTUP_MESSAGE_BYTES)
        .await
        .map_err(|_| "LPM Vault: malformed SCRAM client-final message".to_owned())?;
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
    Option<(i32, Vec<u8>)>,
    Vec<(u8, Vec<u8>)>,
    Vec<u8>,
);

async fn connect_and_auth_upstream(
    shared: &SessionShared,
    database: &str,
    upstream_params: &[(String, String)],
) -> Result<UpstreamAuthOutput, (String, String)> {
    let label = &shared.binding_label;
    let transport = dial_upstream(&shared.binding, shared.connect_timeout)
        .await
        .map_err(|e| ("08006".to_owned(), e.to_string()))?;
    let cancel_target = transport.cancel_target();

    let (mut upstream, tls_cb_hash) = upgrade_upstream_transport(transport, shared)
        .await
        .map_err(|e| ("08006".to_owned(), format!("LPM Vault ({label}): {e}")))?;

    let upstream_proto = if shared.upstream_supports_v3_2.load(Ordering::Relaxed) {
        PROTOCOL_V3_2
    } else {
        PROTOCOL_V3_0
    };
    let startup_bytes = encode_startup_message(upstream_proto, upstream_params).map_err(|e| {
        (
            "08P01".to_owned(),
            format!("LPM Vault ({label}): failed to encode upstream startup: {e}"),
        )
    })?;
    upstream.write_all(&startup_bytes).await.map_err(|e| {
        (
            "08006".to_owned(),
            format!("LPM Vault ({label}): failed sending upstream startup: {e}"),
        )
    })?;
    upstream.flush().await.map_err(|e| {
        (
            "08006".to_owned(),
            format!("LPM Vault ({label}): failed flushing upstream startup: {e}"),
        )
    })?;

    // Drive upstream authentication phase.
    let mut challenged = false;
    let mut buffered_msgs: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut key_data: Option<(i32, Vec<u8>)> = None;
    let mut scram_client: Option<ScramClient> = None;
    let mut scram_server_verified = false;
    let mut used_scram_plus = false;

    loop {
        let (tag, body) = timeout(
            HANDSHAKE_TIMEOUT,
            read_typed_message(&mut upstream, MAX_STARTUP_MESSAGE_BYTES),
        )
        .await
        .map_err(|_| {
            (
                "08006".to_owned(),
                format!("LPM Vault ({label}): upstream authentication timed out"),
            )
        })?
        .map_err(|e| {
            (
                "08006".to_owned(),
                format!("LPM Vault ({label}): upstream closed during startup: {e}"),
            )
        })?;

        match tag {
            b'R' => {
                let auth = decode_auth_message(&body).map_err(|e| {
                    (
                        "08P01".to_owned(),
                        format!("LPM Vault ({label}): malformed upstream auth message: {e}"),
                    )
                })?;
                match auth {
                    AuthMessage::Ok => {
                        if !challenged {
                            return Err((
                                "28000".to_owned(),
                                format!(
                                    "LPM Vault ({label}): upstream server never asked for a password (trust auth); nothing to hide"
                                ),
                            ));
                        }
                        if scram_client.is_some() && !scram_server_verified {
                            return Err((
                                "28000".to_owned(),
                                format!(
                                    "LPM Vault ({label}): upstream sent AuthenticationOk without verifying SCRAM server signature"
                                ),
                            ));
                        }
                        if used_scram_plus {
                            shared.seen_scram_plus.store(true, Ordering::Release);
                        }
                    }
                    AuthMessage::Md5Password(_) => {
                        return Err((
                            "28000".to_owned(),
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
                        if !shared.uses_upstream_tls()
                            || shared.binding.upstream_auth != PgUpstreamAuth::CleartextOverTls
                            || !allowed_trust
                        {
                            return Err((
                                "28000".to_owned(),
                                format!(
                                    "LPM Vault ({label}): upstream requested cleartext password, which is only permitted over verify-full TLS with a provider preset or custom CA"
                                ),
                            ));
                        }
                        challenged = true;
                        let mut pw_body =
                            Zeroizing::new(Vec::with_capacity(shared.upstream_password.len() + 1));
                        pw_body.extend_from_slice(&shared.upstream_password);
                        pw_body.push(0);
                        write_typed_message(&mut upstream, b'p', &pw_body)
                            .await
                            .map_err(|e| {
                                (
                                    "08006".to_owned(),
                                    format!(
                                        "LPM Vault ({label}): failed sending upstream auth: {e}"
                                    ),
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
                                return Err((
                                    "28000".to_owned(),
                                    format!(
                                        "LPM Vault ({label}): upstream did not offer SCRAM-SHA-256-PLUS required by channel binding / downgrade pin"
                                    ),
                                ));
                            } else if has_plain {
                                ChannelBinding::SupportedNotUsed
                            } else {
                                return Err((
                                    "28000".to_owned(),
                                    format!(
                                        "LPM Vault ({label}): upstream offered no supported SCRAM-SHA-256 mechanism"
                                    ),
                                ));
                            }
                        } else if must_use_plus {
                            return Err((
                                "28000".to_owned(),
                                format!("LPM Vault ({label}): SCRAM-SHA-256-PLUS requires TLS"),
                            ));
                        } else if has_plain {
                            ChannelBinding::None
                        } else {
                            return Err((
                                "28000".to_owned(),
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
                        write_typed_message(&mut upstream, b'p', &init_body)
                            .await
                            .map_err(|e| {
                                (
                                    "08006".to_owned(),
                                    format!("LPM Vault ({label}): failed sending SASL init: {e}"),
                                )
                            })?;
                    }
                    AuthMessage::SaslContinue(data) => {
                        let Some(client) = scram_client.as_mut() else {
                            return Err((
                                "08P01".to_owned(),
                                format!("LPM Vault ({label}): unexpected SASLContinue"),
                            ));
                        };
                        let client_final = client.handle_server_first(&data).map_err(|e| {
                            (
                                "28000".to_owned(),
                                format!("LPM Vault ({label}): SCRAM challenge failed: {e}"),
                            )
                        })?;
                        write_typed_message(&mut upstream, b'p', client_final.as_bytes())
                            .await
                            .map_err(|e| {
                                (
                                    "08006".to_owned(),
                                    format!("LPM Vault ({label}): failed sending SCRAM final: {e}"),
                                )
                            })?;
                    }
                    AuthMessage::SaslFinal(data) => {
                        let Some(client) = scram_client.as_ref() else {
                            return Err((
                                "08P01".to_owned(),
                                format!("LPM Vault ({label}): unexpected SASLFinal"),
                            ));
                        };
                        client.verify_server_final(&data).map_err(|e| {
                            (
                                "28000".to_owned(),
                                format!(
                                    "LPM Vault ({label}): upstream SCRAM verification failed: {e}"
                                ),
                            )
                        })?;
                        scram_server_verified = true;
                    }
                    AuthMessage::Unsupported(code) => {
                        return Err((
                            "28000".to_owned(),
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
                let safe_msg = format!(
                    "LPM Vault ({label}): upstream `{}:{}/{database}` rejected startup (SQLSTATE {sqlstate})",
                    shared.binding.host, shared.binding.port
                );
                return Err((sqlstate, safe_msg));
            }
            b'K' => {
                let parsed = decode_backend_key_data(&body).map_err(|e| {
                    (
                        "08P01".to_owned(),
                        format!("LPM Vault ({label}): invalid upstream BackendKeyData: {e}"),
                    )
                })?;
                key_data = Some(parsed);
                buffered_msgs.push((tag, body));
            }
            b'S' => {
                if let Some(ver) = parse_server_version_major(&body)
                    && ver >= 18
                {
                    shared.upstream_supports_v3_2.store(true, Ordering::Relaxed);
                }
                buffered_msgs.push((tag, body));
            }
            b'Z' => {
                return Ok((upstream, cancel_target, key_data, buffered_msgs, body));
            }
            _ => {
                buffered_msgs.push((tag, body));
            }
        }
    }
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
            let ssl_req = encode_ssl_request();
            stream
                .write_all(&ssl_req)
                .await
                .map_err(|e| format!("failed sending upstream SSLRequest: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("failed flushing upstream SSLRequest: {e}"))?;
            let reply = timeout(HANDSHAKE_TIMEOUT, stream.read_u8())
                .await
                .map_err(|_| "upstream timed out answering SSLRequest".to_owned())?
                .map_err(|e| format!("upstream closed after SSLRequest: {e}"))?;
            if reply != b'S' {
                return Err(
                    "upstream server refused TLS (answered 'N' to SSLRequest); plaintext is disabled for this binding"
                        .to_owned(),
                );
            }
            let server_name = ServerName::try_from(shared.binding.host.clone())
                .map_err(|_| format!("invalid TLS server name `{}`", shared.binding.host))?;
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let tls_stream = timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, stream))
                .await
                .map_err(|_| "upstream TLS handshake timed out".to_owned())?
                .map_err(|e| format!("upstream TLS verification failed: {e}"))?;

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
    let transport = dial_cancel_target(&entry.target, shared.connect_timeout)
        .await
        .map_err(|e| e.to_string())?;
    let (mut upstream, _) = upgrade_upstream_transport(transport, shared).await?;
    let wire = encode_cancel_request(entry.upstream_pid, &entry.upstream_secret)
        .map_err(|e| e.to_string())?;
    upstream.write_all(&wire).await.map_err(|e| e.to_string())?;
    let _ = upstream.flush().await;
    let _ = upstream.shutdown().await;
    Ok(())
}

async fn connect_and_capture_end_snapshot(
    shared: &SessionShared,
    database: &str,
    readability: crate::checks::CatalogReadability,
) -> (bool, Result<SessionSnapshot, String>) {
    let params = vec![
        ("user".to_owned(), shared.binding.user.clone()),
        ("database".to_owned(), database.to_owned()),
    ];
    let params = match shared.binding.routing_options.as_deref() {
        Some(routing) if !routing.trim().is_empty() => {
            let mut p = params;
            p.push(("options".to_owned(), routing.trim().to_owned()));
            p
        }
        _ => params,
    };
    match connect_and_auth_upstream(shared, database, &params).await {
        Ok((mut upstream, _, _, _, _)) => {
            let snap = capture_snapshot(&mut upstream, database, readability).await;
            let _ = write_typed_message(&mut upstream, b'X', &[]).await;
            let _ = upstream.shutdown().await;
            (false, snap)
        }
        Err((sqlstate, msg)) => {
            let rejected = sqlstate == "28P01" && shared.uses_upstream_tls();
            (rejected, Err(msg))
        }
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
/// 64 KiB under load and shrunk back to 8 KiB after spikes), backend
/// message-boundary tracking for 6543 transaction-pooler hint injection, and
/// clean mid-stream revocation (`FATAL 57P01`).
async fn relay_bidirectional(
    local: LocalStreamAny,
    upstream: UpstreamStream,
    shared: &SessionShared,
) {
    let (mut local_r, mut local_w) = tokio::io::split(local);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);

    let mut revoke_rx_c2s = shared.revoke_tx.subscribe();
    let mut revoke_rx_s2c = shared.revoke_tx.subscribe();
    let is_tx_pooler = shared.binding.mode == PgConnectionMode::TransactionPooler;
    let label = shared.binding_label.clone();

    let c2s = async {
        let mut buf = vec![0u8; INITIAL_RELAY_BUF_BYTES];
        loop {
            tokio::select! {
                _ = revoke_rx_c2s.changed() => {
                    if *revoke_rx_c2s.borrow() {
                        break;
                    }
                }
                read = local_r.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if up_w.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            adjust_relay_buffer(&mut buf, n);
                        }
                    }
                }
            }
        }
        let _ = up_w.shutdown().await;
    };

    let s2c = async {
        let mut read_buf = vec![0u8; INITIAL_RELAY_BUF_BYTES];
        let mut state = BackendBoundaryState::Header {
            hdr: [0u8; 5],
            filled: 0,
        };
        let mut revoked = false;
        loop {
            tokio::select! {
                _ = revoke_rx_s2c.changed(), if !revoked => {
                    if *revoke_rx_s2c.borrow() {
                        revoked = true;
                        if state.is_at_boundary() {
                            let _ = send_revoked_fatal(&mut local_w, &label).await;
                            break;
                        }
                    }
                }
                read = up_r.read(&mut read_buf) => {
                    match read {
                        Ok(0) | Err(_) => {
                            if revoked && state.is_at_boundary() {
                                let _ = send_revoked_fatal(&mut local_w, &label).await;
                            }
                            break;
                        }
                        Ok(n) => {
                            if forward_backend_chunk(
                                &read_buf[..n],
                                &mut state,
                                &mut local_w,
                                is_tx_pooler,
                                &label,
                                revoked,
                            ).await.is_err() {
                                break;
                            }
                            if revoked && state.is_at_boundary() {
                                let _ = send_revoked_fatal(&mut local_w, &label).await;
                                break;
                            }
                            adjust_relay_buffer(&mut read_buf, n);
                        }
                    }
                }
            }
        }
        let _ = local_w.shutdown().await;
    };

    tokio::join!(c2s, s2c);
}

fn adjust_relay_buffer(buf: &mut Vec<u8>, last_read: usize) {
    if last_read == buf.len() && buf.len() < MAX_RELAY_BUF_BYTES {
        let next = (buf.len() * 2).min(MAX_RELAY_BUF_BYTES);
        buf.resize(next, 0);
    } else if last_read < INITIAL_RELAY_BUF_BYTES / 2 && buf.len() > INITIAL_RELAY_BUF_BYTES {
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

async fn forward_backend_chunk<W: AsyncWrite + Unpin>(
    mut data: &[u8],
    state: &mut BackendBoundaryState,
    writer: &mut W,
    is_tx_pooler: bool,
    label: &str,
    stop_at_boundary: bool,
) -> Result<(), std::io::Error> {
    while !data.is_empty() {
        match state {
            BackendBoundaryState::Header { hdr, filled } => {
                let need = 5 - *filled;
                let take = need.min(data.len());
                hdr[*filled..*filled + take].copy_from_slice(&data[..take]);
                *filled += take;
                data = &data[take..];
                if *filled == 5 {
                    let tag = hdr[0];
                    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let payload_len = len.saturating_sub(4);
                    if is_tx_pooler && tag == b'E' && payload_len <= 16 * 1024 {
                        *state = BackendBoundaryState::BufferError {
                            body: Vec::with_capacity(payload_len),
                            remaining: payload_len,
                        };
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
                let take = (*remaining).min(data.len());
                writer.write_all(&data[..take]).await?;
                data = &data[take..];
                *remaining -= take;
                if *remaining == 0 {
                    *state = BackendBoundaryState::Header {
                        hdr: [0u8; 5],
                        filled: 0,
                    };
                    if stop_at_boundary {
                        return Ok(());
                    }
                }
            }
            BackendBoundaryState::BufferError { body, remaining } => {
                let take = (*remaining).min(data.len());
                body.extend_from_slice(&data[..take]);
                data = &data[take..];
                *remaining -= take;
                if *remaining == 0 {
                    let final_body = maybe_inject_tx_pooler_hint(body, label);
                    let to_send = final_body.as_deref().unwrap_or(body.as_slice());
                    let new_len = (to_send.len() + 4) as u32;
                    let mut out_hdr = [0u8; 5];
                    out_hdr[0] = b'E';
                    out_hdr[1..5].copy_from_slice(&new_len.to_be_bytes());
                    writer.write_all(&out_hdr).await?;
                    writer.write_all(to_send).await?;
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
    Ok(())
}
