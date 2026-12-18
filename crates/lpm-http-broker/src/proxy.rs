//! Shared loopback HTTPS CONNECT broker server supporting HTTP/1.1, HTTP/2,
//! SSE, gRPC trailers, WebSockets, ClientHello fingerprint passthrough,
//! chained corporate CONNECT proxies, and <= 100 ms session revocation.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST,
    HeaderName, HeaderValue, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, UPGRADE,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lpm_env_companion::brokered::{HttpBinding, HttpPlacement, HttpUpstreamTrust};
use parking_lot::{Mutex, RwLock};
use rand::RngExt;
use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::ca::{CaError, SessionCa, SessionCaMaterial, build_upstream_client_config_pair};
use crate::catalog::{effective_redact_fields, is_admin_class_secret_shape};
use crate::client_hello::{
    ClientHelloParseResult, FingerprintTable, MAX_CLIENT_HELLO_PEEK_BYTES,
    POST_HANDSHAKE_CLOSE_WINDOW, PassthroughFailureEvent, parse_client_hello,
};
use crate::decode::{
    ContentEncoding, DecodeCaps, DecoderBudget, ResponseDecoder, parse_content_encoding,
};
use crate::matching::{
    ActiveHttpBinding, BROKER_PORT_BLOCK_END, BROKER_PORT_BLOCK_START, FormOverrideScanner,
    MultipartOverrideScanner, RequestRejection, StandinScanner, binding_matches_host,
    content_type_may_carry_method_override, extract_media_type,
    inspect_and_substitute_request_with_scanner, is_multipart_media_type, normalize_host,
    validate_chained_proxy_target, validate_connect_target, validate_resolved_chained_proxy_addr,
    validate_resolved_connect_addr,
};
use crate::placeholder::{InjectedForms, PlaceholderError, generate_placeholder};
use crate::scrub::{CompiledJsonRedactor, JsonRedactError, ResponseScrubber, StreamScrubber};
use crate::session_log::{
    SessionLog, SessionLogCursor, SessionLogDelta, SessionLogSnapshot, SessionOutcome,
};
use crate::ws::{broker_ws_config, relay_websocket};

const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;
const CONNECT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_CONNECTIONS: usize = 512;
const DEFAULT_MAX_DECRYPTED_CONNECTIONS: usize = 256;
const MAX_JSON_REDACT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_JSON_REDACTIONS: usize = 16;
const JSON_REDACT_BYTE_UNIT: usize = 64 * 1024;
const JSON_REDACT_TOTAL_BYTE_UNITS: usize = (8 * 1024 * 1024) / JSON_REDACT_BYTE_UNIT;
const JSON_REDACT_WAIT_TIMEOUT: Duration = Duration::from_millis(250);
const JSON_REDACT_BLOCKING_THRESHOLD: usize = 128 * 1024;
const MAX_STREAM_REDACT_LINE_BYTES: usize = 256 * 1024;
const MIN_SUPPLIED_STANDIN_LEN: usize = 16;
const MAX_INSPECT_REQ_BODY_BYTES: usize = 256 * 1024;
const MAX_DYNAMIC_SCRUB_FORMS: usize = 128;
const RUSTLS_BUFFER_LIMIT_BYTES: usize = 16 * 1024;
const H1_MAX_BUF_SIZE: usize = 64 * 1024;
const H2_INITIAL_STREAM_WINDOW: u32 = 64 * 1024;
const H2_INITIAL_CONN_WINDOW: u32 = 128 * 1024;
const H2_MAX_CONCURRENT_STREAMS: u32 = 64;
const BOUND_HTTPS_PORT: u16 = 443;

#[derive(Debug, Error)]
pub enum HttpBrokerError {
    #[error("failed to bind HTTP broker listener in port block: {0}")]
    BindFailed(String),
    #[error("invalid session binding {env_key:?}: {reason}")]
    InvalidBinding { env_key: String, reason: String },
    #[error("session CA error: {0}")]
    Ca(#[from] CaError),
    #[error("placeholder generation error: {0}")]
    Placeholder(#[from] PlaceholderError),
    #[error("invalid chained upstream proxy configuration: {0}")]
    InvalidChainedProxy(String),
    #[error("session {0:?} already exists")]
    DuplicateSession(String),
}

/// Optional chained corporate HTTPS proxy (`HTTP CONNECT` upstream).
#[derive(Clone)]
pub struct ChainedUpstreamProxy {
    pub host: String,
    pub port: u16,
    /// Optional `Basic ...` or raw `Proxy-Authorization` value (zeroized on drop).
    pub proxy_authorization: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ChainedUpstreamProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainedUpstreamProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "proxy_authorization",
                &self.proxy_authorization.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Optional deterministic dial override compiled ONLY under tests / `test-hooks`
/// to route bound hostnames to in-process fake-TLS upstreams.
#[cfg(any(test, feature = "test-hooks"))]
pub type UpstreamDialOverride =
    Arc<dyn Fn(&str, u16) -> Option<SocketAddr> + Send + Sync + 'static>;

/// Configuration for the shared `HttpBrokerServer`.
#[derive(Clone)]
pub struct HttpBrokerConfig {
    /// Specific loopback port to bind; when `None`, picks the first available
    /// port in `23552..=23615`.
    pub bind_port: Option<u16>,
    pub max_connections: usize,
    pub max_decrypted_connections: usize,
    pub idle_timeout: Duration,
    pub decode_caps: DecodeCaps,
    pub decoder_budget: Arc<DecoderBudget>,
    pub chained_proxy: Option<ChainedUpstreamProxy>,
    /// Test-only dial override mapping `(host, port) -> SocketAddr`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub upstream_dial_override: Option<UpstreamDialOverride>,
}

impl Default for HttpBrokerConfig {
    fn default() -> Self {
        Self {
            bind_port: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_decrypted_connections: DEFAULT_MAX_DECRYPTED_CONNECTIONS,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            decode_caps: DecodeCaps::default(),
            decoder_budget: Arc::new(DecoderBudget::default()),
            chained_proxy: None,
            #[cfg(any(test, feature = "test-hooks"))]
            upstream_dial_override: None,
        }
    }
}

/// Input specification for one HTTP credential binding in a session.
#[derive(Clone)]
pub struct HttpBindingGrant {
    pub env_key: String,
    pub binding: HttpBinding,
    pub real_secret: Zeroizing<Vec<u8>>,
    /// Optional pre-generated stand-in (used when resuming a session on Relay
    /// restart). When `None`, a fresh per-session stand-in is generated.
    pub standin: Option<String>,
}

/// Specification for registering a session on `HttpBrokerServer`.
pub struct HttpSessionSpec {
    pub session_id: String,
    pub bindings: Vec<HttpBindingGrant>,
    pub lifetime: Duration,
    /// Optional pre-generated proxy auth token (64 lowercase hex chars = 256 bits).
    pub proxy_token: Option<Zeroizing<String>>,
    /// Optional existing session CA material (for Relay restart continuity).
    pub ca_material: Option<SessionCaMaterial>,
    /// Optional per-session chained corporate HTTPS proxy (overrides any server
    /// default so sessions with different `HTTPS_PROXY` settings share one
    /// loopback listener without leaking proxy credentials across sessions).
    pub chained_proxy: Option<ChainedUpstreamProxy>,
}

/// Handle returned when a session is registered on `HttpBrokerServer`.
#[derive(Clone)]
pub struct HttpSessionInfo {
    pub session_id: String,
    pub proxy_url: Zeroizing<String>,
    pub proxy_token: Zeroizing<String>,
    pub root_cert_pem: String,
    pub ca_material: SessionCaMaterial,
    /// Mapping `env_key -> standin` to inject into the child environment.
    pub standins: HashMap<String, String>,
}

struct ActiveSession {
    proxy_token: Zeroizing<String>,
    chained_proxy: Option<ChainedUpstreamProxy>,
    ca: Arc<SessionCa>,
    bindings: Arc<Vec<ActiveHttpBinding>>,
    standin_scanner: Arc<StandinScanner>,
    scrubber: RwLock<Arc<ResponseScrubber>>,
    dynamic_forms_added: AtomicUsize,
    fingerprints: Arc<FingerprintTable>,
    log: Arc<SessionLog>,
    upstream_tls_h2: HashMap<String, Arc<rustls::ClientConfig>>,
    upstream_tls_h1: HashMap<String, Arc<rustls::ClientConfig>>,
    default_upstream_tls_h2: Arc<rustls::ClientConfig>,
    default_upstream_tls_h1: Arc<rustls::ClientConfig>,
    redact_fields_by_host: HashMap<String, Arc<CompiledJsonRedactor>>,
    revoked: AtomicBool,
    revoke_tx: watch::Sender<bool>,
    next_task_id: AtomicU64,
    active_tasks: Mutex<HashMap<u64, AbortHandle>>,
    active_count: AtomicU64,
    drained: Notify,
}

impl ActiveSession {
    fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    fn matches_token(&self, presented: &[u8]) -> bool {
        let expected = self.proxy_token.as_bytes();
        expected.len() == presented.len() && bool::from(expected.ct_eq(presented))
    }

    fn is_bound_host(&self, host: &str) -> bool {
        self.bindings
            .iter()
            .any(|b| binding_matches_host(&b.binding, host))
    }

    fn env_keys_for_host(&self, host: &str) -> Vec<String> {
        self.bindings
            .iter()
            .filter(|b| binding_matches_host(&b.binding, host))
            .map(|b| b.env_key.clone())
            .collect()
    }

    fn upstream_tls_for_host(&self, host: &str, h2: bool) -> Arc<rustls::ClientConfig> {
        let norm = normalize_host(host);
        let map = if h2 {
            &self.upstream_tls_h2
        } else {
            &self.upstream_tls_h1
        };
        if let Some(cfg) = map.get(&norm) {
            return Arc::clone(cfg);
        }
        for active in self.bindings.iter() {
            if binding_matches_host(&active.binding, &norm)
                && let Some(first_host) = active.binding.hosts.first()
                && let Some(cfg) = map.get(&normalize_host(first_host))
            {
                return Arc::clone(cfg);
            }
        }
        if h2 {
            Arc::clone(&self.default_upstream_tls_h2)
        } else {
            Arc::clone(&self.default_upstream_tls_h1)
        }
    }

    fn redact_fields_for_host(&self, host: &str) -> Option<Arc<CompiledJsonRedactor>> {
        let norm = normalize_host(host);
        if let Some(cached) = self.redact_fields_by_host.get(&norm) {
            return (!cached.is_empty()).then(|| Arc::clone(cached));
        }
        let mut fields = Vec::new();
        for active in self.bindings.iter() {
            if !binding_matches_host(&active.binding, &norm) {
                continue;
            }
            for f in effective_redact_fields(
                active.binding.preset_id.as_deref(),
                &active.binding.redact_response_fields,
            ) {
                if !fields.iter().any(|existing| existing == &f) {
                    fields.push(f);
                }
            }
        }
        (!fields.is_empty()).then(|| Arc::new(CompiledJsonRedactor::new(fields)))
    }

    /// Adds dynamic Basic-auth scrub forms only when not already present,
    /// enforcing a hard per-session cap so random usernames cannot grow the
    /// automaton without bound.
    fn try_add_extra_scrub_forms(&self, extra: &[Zeroizing<Vec<u8>>]) -> Result<(), ()> {
        if extra.is_empty() {
            return Ok(());
        }
        // Fast read-lock check: zero write lock / rebuild when all forms already exist.
        {
            let guard = self.scrubber.read();
            if extra.iter().all(|f| guard.contains_form(f.as_slice())) {
                return Ok(());
            }
        }
        let mut guard = self.scrubber.write();
        let novel: Vec<Zeroizing<Vec<u8>>> = extra
            .iter()
            .filter(|f| !guard.contains_form(f.as_slice()))
            .cloned()
            .collect();
        if novel.is_empty() {
            return Ok(());
        }
        let current_dyn = self.dynamic_forms_added.load(Ordering::Acquire);
        if current_dyn.saturating_add(novel.len()) > MAX_DYNAMIC_SCRUB_FORMS {
            return Err(());
        }
        self.dynamic_forms_added
            .fetch_add(novel.len(), Ordering::AcqRel);
        let next = Arc::new(guard.with_extra_forms(&novel));
        *guard = next;
        Ok(())
    }

    fn current_scrubber(&self) -> Arc<ResponseScrubber> {
        Arc::clone(&self.scrubber.read())
    }

    async fn revoke_and_drain(&self) {
        self.revoked.store(true, Ordering::Release);
        let _ = self.revoke_tx.send(true);
        let handles = std::mem::take(&mut *self.active_tasks.lock());
        for (_, h) in handles {
            h.abort();
        }
        let deadline = Duration::from_millis(80);
        let _ = timeout(deadline, async {
            while self.active_count.load(Ordering::Acquire) > 0 {
                self.drained.notified().await;
            }
        })
        .await;
    }
}

struct SessionTaskGuard {
    session: Arc<ActiveSession>,
    task_id: u64,
}

impl SessionTaskGuard {
    fn enter(session: &Arc<ActiveSession>, task_id: u64) -> Self {
        session.active_count.fetch_add(1, Ordering::AcqRel);
        Self {
            session: Arc::clone(session),
            task_id,
        }
    }
}

impl Drop for SessionTaskGuard {
    fn drop(&mut self) {
        self.session.active_tasks.lock().remove(&self.task_id);
        if self.session.active_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.session.drained.notify_waiters();
        }
    }
}

/// Spawns a session-tracked Tokio task using a deadlock-free oneshot handoff
/// for `SessionTaskGuard` so `revoke_and_drain()` aborts and drains it cleanly
/// and an inline future drop during runtime shutdown cannot self-deadlock.
fn spawn_tracked_session_task<F>(session: &Arc<ActiveSession>, fut: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if session.is_revoked() {
        return false;
    }
    let task_id = session.next_task_id.fetch_add(1, Ordering::Relaxed);
    let (guard_tx, guard_rx) = tokio::sync::oneshot::channel::<SessionTaskGuard>();
    let handle = tokio::spawn(async move {
        let Ok(_guard) = guard_rx.await else {
            return;
        };
        fut.await;
    });
    let guard = {
        let mut tasks = session.active_tasks.lock();
        if session.is_revoked() {
            handle.abort();
            return false;
        }
        if handle.is_finished() {
            return false;
        }
        tasks.insert(task_id, handle.abort_handle());
        SessionTaskGuard::enter(session, task_id)
    };
    let _ = guard_tx.send(guard);
    true
}

struct ServerShared {
    listen_addr: SocketAddr,
    config: HttpBrokerConfig,
    sessions: RwLock<HashMap<String, Arc<ActiveSession>>>,
    conn_semaphore: Arc<Semaphore>,
    decrypted_semaphore: Arc<Semaphore>,
    json_redact_semaphore: Arc<Semaphore>,
    json_redact_byte_budget: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
}

impl ServerShared {
    fn authenticate_proxy_token(&self, raw_header: Option<&str>) -> Option<Arc<ActiveSession>> {
        let header = raw_header?.trim();
        let (scheme, rest) = header.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = Zeroizing::new(STANDARD.decode(rest.trim().as_bytes()).ok()?);
        let decoded_str = std::str::from_utf8(decoded.as_slice()).ok()?;
        let (user, token) = decoded_str.split_once(':')?;
        if user != "lpm" || token.is_empty() {
            return None;
        }
        let sessions = self.sessions.read();
        let mut matched: Option<Arc<ActiveSession>> = None;
        for sess in sessions.values() {
            if !sess.is_revoked() && sess.matches_token(token.as_bytes()) {
                matched = Some(Arc::clone(sess));
            }
        }
        matched
    }
}

/// Shared loopback HTTPS CONNECT credential broker server.
pub struct HttpBrokerServer {
    shared: Arc<ServerShared>,
    accept_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl HttpBrokerServer {
    /// Starts the shared loopback listener in the broker port block (`23552..=23615`)
    /// or on `config.bind_port`, with no address-reuse options.
    pub async fn start(config: HttpBrokerConfig) -> Result<Self, HttpBrokerError> {
        Self::start_with_listener(config, None).await
    }

    /// Starts the shared loopback listener using an optional pre-bound loopback
    /// socket passed from the Agent (for example via `xpc_fd_create`).
    pub async fn start_with_listener(
        config: HttpBrokerConfig,
        prebound_listener: Option<std::net::TcpListener>,
    ) -> Result<Self, HttpBrokerError> {
        let (listener, listen_addr) = match prebound_listener {
            Some(std_listener) => {
                let addr = std_listener
                    .local_addr()
                    .map_err(|e| HttpBrokerError::BindFailed(e.to_string()))?;
                if !addr.ip().is_loopback() {
                    return Err(HttpBrokerError::BindFailed(format!(
                        "prebound HTTP listener {addr} is not loopback"
                    )));
                }
                if !(BROKER_PORT_BLOCK_START..=BROKER_PORT_BLOCK_END).contains(&addr.port()) {
                    return Err(HttpBrokerError::BindFailed(format!(
                        "prebound HTTP listener port {} outside broker port block",
                        addr.port()
                    )));
                }
                if let Some(expected) = config.bind_port
                    && addr.port() != expected
                {
                    return Err(HttpBrokerError::BindFailed(format!(
                        "prebound HTTP listener port {} does not match granted port {expected}",
                        addr.port()
                    )));
                }
                std_listener
                    .set_nonblocking(true)
                    .map_err(|e| HttpBrokerError::BindFailed(e.to_string()))?;
                let tokio_listener = TcpListener::from_std(std_listener)
                    .map_err(|e| HttpBrokerError::BindFailed(e.to_string()))?;
                (tokio_listener, addr)
            }
            None => bind_loopback_listener(config.bind_port)?,
        };
        if let Some(chain) = &config.chained_proxy {
            validate_chained_proxy_target(&chain.host, chain.port, listen_addr)
                .map_err(|msg| HttpBrokerError::InvalidChainedProxy(msg.to_owned()))?;
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(ServerShared {
            listen_addr,
            conn_semaphore: Arc::new(Semaphore::new(config.max_connections.max(1))),
            decrypted_semaphore: Arc::new(Semaphore::new(config.max_decrypted_connections.max(1))),
            json_redact_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_JSON_REDACTIONS)),
            json_redact_byte_budget: Arc::new(Semaphore::new(JSON_REDACT_TOTAL_BYTE_UNITS)),
            config,
            sessions: RwLock::new(HashMap::new()),
            shutdown_tx,
        });
        let accept_shared = Arc::clone(&shared);
        let handle = tokio::spawn(async move {
            accept_loop(listener, accept_shared, shutdown_rx).await;
        });
        Ok(Self {
            shared,
            accept_task: Mutex::new(Some(handle)),
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.shared.listen_addr
    }

    /// Async wrapper around `add_session` that offloads blocking OS trust-store
    /// loads (`SystemTrustedCerts`) to Tokio's blocking pool so worker threads
    /// never stall.
    pub async fn add_session_async(
        &self,
        spec: HttpSessionSpec,
    ) -> Result<HttpSessionInfo, HttpBrokerError> {
        let needs_blocking = spec.bindings.iter().any(|g| {
            matches!(
                g.binding.upstream_trust,
                HttpUpstreamTrust::SystemTrustedCerts {}
            )
        });
        if !needs_blocking {
            return self.add_session(spec);
        }
        let shared = Arc::clone(&self.shared);
        tokio::task::spawn_blocking(move || add_session_impl(&shared, spec))
            .await
            .map_err(|e| HttpBrokerError::BindFailed(format!("session open task failed: {e}")))?
    }

    /// Registers a new brokered HTTPS session and returns its proxy URL, root CA
    /// PEM, portable CA material, and per-key stand-in map.
    pub fn add_session(&self, spec: HttpSessionSpec) -> Result<HttpSessionInfo, HttpBrokerError> {
        add_session_impl(&self.shared, spec)
    }

    /// Returns a snapshot of the session's structured log, observed hosts, and
    /// binding usage counts.
    pub fn session_log(&self, session_id: &str) -> Option<SessionLogSnapshot> {
        let sessions = self.shared.sessions.read();
        sessions.get(session_id).map(|s| s.log.snapshot())
    }

    /// Returns only the structured log entries, observed hosts, and passthrough
    /// events recorded strictly after `cursor` without cloning older history.
    pub fn session_log_since(
        &self,
        session_id: &str,
        cursor: SessionLogCursor,
    ) -> Option<SessionLogDelta> {
        let sessions = self.shared.sessions.read();
        sessions
            .get(session_id)
            .map(|s| s.log.snapshot_since(cursor))
    }

    pub fn active_session_ids(&self) -> Vec<String> {
        self.shared.sessions.read().keys().cloned().collect()
    }

    /// Immediately revokes a session, terminating all active tunnels, HTTP/1.1
    /// & HTTP/2 connections, SSE streams, and WebSockets within `<= 100 ms`.
    pub async fn revoke_session(&self, session_id: &str) -> Option<SessionLogSnapshot> {
        let session = self.shared.sessions.write().remove(session_id)?;
        session.revoke_and_drain().await;
        Some(session.log.snapshot())
    }

    /// Immediately revokes a session and returns only the events recorded
    /// strictly after `cursor`.
    pub async fn revoke_session_since(
        &self,
        session_id: &str,
        cursor: SessionLogCursor,
    ) -> Option<SessionLogDelta> {
        let session = self.shared.sessions.write().remove(session_id)?;
        session.revoke_and_drain().await;
        Some(session.log.snapshot_since(cursor))
    }

    /// Shuts down the shared listener and revokes all active sessions concurrently.
    pub async fn shutdown(&self) {
        let _ = self.shared.shutdown_tx.send(true);
        // Drain and signal currently active sessions synchronously BEFORE
        // awaiting the accept task so live tunnels observe revocation
        // immediately even if an outer timeout drops `shutdown()`.
        let mut all: Vec<Arc<ActiveSession>> = {
            let mut guard = self.shared.sessions.write();
            guard.drain().map(|(_, s)| s).collect()
        };
        for s in &all {
            s.revoked.store(true, Ordering::Release);
            let _ = s.revoke_tx.send(true);
        }
        let handle = self.accept_task.lock().take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.await;
        }
        let stragglers: Vec<Arc<ActiveSession>> = {
            let mut guard = self.shared.sessions.write();
            guard.drain().map(|(_, s)| s).collect()
        };
        for s in &stragglers {
            s.revoked.store(true, Ordering::Release);
            let _ = s.revoke_tx.send(true);
        }
        all.extend(stragglers);
        let mut join = tokio::task::JoinSet::new();
        for s in all {
            join.spawn(async move {
                s.revoke_and_drain().await;
            });
        }
        while join.join_next().await.is_some() {}
    }
}

impl Drop for HttpBrokerServer {
    fn drop(&mut self) {
        let _ = self.shared.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.lock().take() {
            handle.abort();
        }
        let sessions = self.shared.sessions.read();
        for s in sessions.values() {
            s.revoked.store(true, Ordering::Release);
            let _ = s.revoke_tx.send(true);
            let handles = std::mem::take(&mut *s.active_tasks.lock());
            for (_, h) in handles {
                h.abort();
            }
        }
    }
}

fn add_session_impl(
    shared: &ServerShared,
    spec: HttpSessionSpec,
) -> Result<HttpSessionInfo, HttpBrokerError> {
    if shared.sessions.read().contains_key(&spec.session_id) {
        return Err(HttpBrokerError::DuplicateSession(spec.session_id));
    }

    let mut active_bindings = Vec::with_capacity(spec.bindings.len());
    let mut all_hosts = Vec::new();
    let mut all_scrub_forms: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut standins = HashMap::with_capacity(spec.bindings.len());
    let mut upstream_tls_h2 = HashMap::new();
    let mut upstream_tls_h1 = HashMap::new();

    // Deduplicate upstream TLS configs within this session so 10 bindings sharing
    // BundledRoots, SystemTrustedCerts, or an identical CustomCa load roots ONCE.
    let (default_upstream_tls_h2, default_upstream_tls_h1) =
        build_upstream_client_config_pair(&HttpUpstreamTrust::BundledRoots {})?;
    let mut cached_system_tls: Option<(Arc<rustls::ClientConfig>, Arc<rustls::ClientConfig>)> =
        None;
    let mut cached_custom_tls: HashMap<
        String,
        (Arc<rustls::ClientConfig>, Arc<rustls::ClientConfig>),
    > = HashMap::new();

    for grant in spec.bindings {
        grant
            .binding
            .validate()
            .map_err(|e| HttpBrokerError::InvalidBinding {
                env_key: grant.env_key.clone(),
                reason: e.to_string(),
            })?;

        if is_admin_class_secret_shape(&grant.real_secret)
            && !matches!(
                grant.binding.path_policy,
                lpm_env_companion::brokered::HttpPathPolicy::AllowList { .. }
            )
        {
            return Err(HttpBrokerError::InvalidBinding {
                env_key: grant.env_key,
                reason: "admin-class credential shape requires an explicit allow-list path policy"
                    .to_owned(),
            });
        }

        let basic_users: Vec<String> = grant
            .binding
            .placements
            .iter()
            .filter_map(|p| match p {
                HttpPlacement::BasicPassword { username: Some(u) } => Some(u.clone()),
                _ => None,
            })
            .collect();
        let has_basic_user = grant
            .binding
            .placements
            .iter()
            .any(|p| matches!(p, HttpPlacement::BasicUsername {}));

        let forms = InjectedForms::from_secret(&grant.real_secret, &basic_users, has_basic_user);

        let standin = match grant.standin {
            Some(s) => {
                let s_bytes = s.as_bytes();
                let overlaps_any_form = forms.forms().iter().any(|form| {
                    let f = form.as_slice();
                    (!f.is_empty()
                        && s_bytes.len() >= f.len()
                        && s_bytes.windows(f.len()).any(|w| w == f))
                        || (!s_bytes.is_empty()
                            && f.len() >= s_bytes.len()
                            && f.windows(s_bytes.len()).any(|w| w == s_bytes))
                });
                if s.len() < MIN_SUPPLIED_STANDIN_LEN
                    || overlaps_any_form
                    || s_bytes.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
                {
                    return Err(HttpBrokerError::InvalidBinding {
                        env_key: grant.env_key,
                        reason: "supplied stand-in must be at least 16 bytes, contain no control bytes, and not overlap with any encoded form of the real secret"
                            .to_owned(),
                    });
                }
                s
            }
            None => generate_placeholder(&grant.binding.placeholder, &grant.real_secret)?,
        };

        all_scrub_forms.extend(forms.forms().iter().cloned());

        let (cfg_h2, cfg_h1) = match &grant.binding.upstream_trust {
            HttpUpstreamTrust::BundledRoots {} => (
                Arc::clone(&default_upstream_tls_h2),
                Arc::clone(&default_upstream_tls_h1),
            ),
            HttpUpstreamTrust::SystemTrustedCerts {} => {
                if let Some((ref h2, ref h1)) = cached_system_tls {
                    (Arc::clone(h2), Arc::clone(h1))
                } else {
                    let pair = build_upstream_client_config_pair(
                        &HttpUpstreamTrust::SystemTrustedCerts {},
                    )?;
                    cached_system_tls = Some((Arc::clone(&pair.0), Arc::clone(&pair.1)));
                    pair
                }
            }
            HttpUpstreamTrust::CustomCa { ca_pem } => {
                if let Some((h2, h1)) = cached_custom_tls.get(ca_pem) {
                    (Arc::clone(h2), Arc::clone(h1))
                } else {
                    let pair = build_upstream_client_config_pair(&grant.binding.upstream_trust)?;
                    cached_custom_tls
                        .insert(ca_pem.clone(), (Arc::clone(&pair.0), Arc::clone(&pair.1)));
                    pair
                }
            }
        };

        for h in &grant.binding.hosts {
            let norm = normalize_host(h);
            upstream_tls_h2.insert(norm.clone(), Arc::clone(&cfg_h2));
            upstream_tls_h1.insert(norm, Arc::clone(&cfg_h1));
            all_hosts.push(h.clone());
        }

        standins.insert(grant.env_key.clone(), standin.clone());
        active_bindings.push(ActiveHttpBinding {
            env_key: grant.env_key,
            binding: grant.binding,
            standin,
            real_secret: grant.real_secret,
        });
    }

    // Ensure every session stand-in is distinct from all other stand-ins and
    // does not collide with any other binding's real secret.
    for (i, left) in active_bindings.iter().enumerate() {
        let lb = left.standin.as_bytes();
        for (j, right) in active_bindings.iter().enumerate() {
            if i == j {
                continue;
            }
            let rb = right.standin.as_bytes();
            let rs = right.real_secret.as_slice();
            let collides_standin = lb == rb
                || (lb.len() >= rb.len()
                    && !rb.is_empty()
                    && lb.windows(rb.len()).any(|w| w == rb));
            let collides_secret = lb == rs
                || (!rs.is_empty()
                    && lb.len() >= rs.len()
                    && lb.windows(rs.len()).any(|w| w == rs))
                || (!lb.is_empty()
                    && rs.len() >= lb.len()
                    && rs.windows(lb.len()).any(|w| w == lb));
            if collides_standin || collides_secret {
                return Err(HttpBrokerError::InvalidBinding {
                    env_key: left.env_key.clone(),
                    reason: "session stand-ins must be mutually distinct and disjoint from all session secrets".to_owned(),
                });
            }
        }
    }

    let standin_scanner = Arc::new(StandinScanner::new(&active_bindings).map_err(|reason| {
        HttpBrokerError::InvalidBinding {
            env_key: active_bindings
                .first()
                .map_or_else(String::new, |b| b.env_key.clone()),
            reason,
        }
    })?);

    let ca = match spec.ca_material {
        Some(mat) => {
            let restored = SessionCa::from_material(mat)?;
            if !restored.covers_hosts(&all_hosts) {
                return Err(HttpBrokerError::Ca(CaError::InvalidHost(
                    "restored session CA permitted hosts do not cover all session bindings"
                        .to_owned(),
                )));
            }
            Arc::new(restored)
        }
        None => Arc::new(SessionCa::generate(&all_hosts, spec.lifetime)?),
    };

    // Pre-compute effective response JSON redaction field lists per bound exact host.
    let mut redact_fields_by_host: HashMap<String, Arc<CompiledJsonRedactor>> = HashMap::new();
    for host in &all_hosts {
        let norm = normalize_host(host);
        if norm.starts_with("*.") {
            continue;
        }
        let mut fields = Vec::new();
        for active in &active_bindings {
            if !binding_matches_host(&active.binding, &norm) {
                continue;
            }
            for f in effective_redact_fields(
                active.binding.preset_id.as_deref(),
                &active.binding.redact_response_fields,
            ) {
                if !fields.iter().any(|existing| existing == &f) {
                    fields.push(f);
                }
            }
        }
        redact_fields_by_host.insert(norm, Arc::new(CompiledJsonRedactor::new(fields)));
    }

    let proxy_token = spec.proxy_token.unwrap_or_else(generate_256bit_hex_token);
    let proxy_url = Zeroizing::new(format!(
        "http://lpm:{}@127.0.0.1:{}",
        proxy_token.as_str(),
        shared.listen_addr.port()
    ));

    let (revoke_tx, _) = watch::channel(false);
    let root_cert_pem = ca.root_cert_pem().to_owned();
    let ca_material = ca.material().clone();

    if let Some(chain) = &spec.chained_proxy {
        validate_chained_proxy_target(&chain.host, chain.port, shared.listen_addr)
            .map_err(|msg| HttpBrokerError::InvalidChainedProxy(msg.to_owned()))?;
    }

    let session = Arc::new(ActiveSession {
        proxy_token: proxy_token.clone(),
        chained_proxy: spec.chained_proxy,
        ca,
        bindings: Arc::new(active_bindings),
        standin_scanner,
        scrubber: RwLock::new(Arc::new(ResponseScrubber::new(all_scrub_forms))),
        dynamic_forms_added: AtomicUsize::new(0),
        fingerprints: Arc::new(FingerprintTable::new()),
        log: Arc::new(SessionLog::new()),
        upstream_tls_h2,
        upstream_tls_h1,
        default_upstream_tls_h2,
        default_upstream_tls_h1,
        redact_fields_by_host,
        revoked: AtomicBool::new(false),
        revoke_tx,
        next_task_id: AtomicU64::new(1),
        active_tasks: Mutex::new(HashMap::new()),
        active_count: AtomicU64::new(0),
        drained: Notify::new(),
    });

    {
        let mut map = shared.sessions.write();
        if map.contains_key(&spec.session_id) {
            return Err(HttpBrokerError::DuplicateSession(spec.session_id));
        }
        map.insert(spec.session_id.clone(), session);
    }

    Ok(HttpSessionInfo {
        session_id: spec.session_id,
        proxy_url,
        proxy_token,
        root_cert_pem,
        ca_material,
        standins,
    })
}

fn generate_256bit_hex_token() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rng().fill(bytes.as_mut());
    Zeroizing::new(hex::encode(bytes.as_ref()))
}

fn bind_loopback_listener(
    explicit_port: Option<u16>,
) -> Result<(TcpListener, SocketAddr), HttpBrokerError> {
    let ports: Vec<u16> = match explicit_port {
        Some(p) => vec![p],
        None => (BROKER_PORT_BLOCK_START..=BROKER_PORT_BLOCK_END).collect(),
    };
    let mut last_err = None;
    for port in ports {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        match bind_single_tcp(addr) {
            Ok(listener) => {
                let bound = listener
                    .local_addr()
                    .map_err(|e| HttpBrokerError::BindFailed(e.to_string()))?;
                return Ok((listener, bound));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(HttpBrokerError::BindFailed(last_err.map_or_else(
        || "no free port in broker port block".to_owned(),
        |e| e.to_string(),
    )))
}

fn bind_single_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    // Intentionally leave `SO_REUSEADDR` / `SO_REUSEPORT` unset so port-block
    // scanning never steals an occupied loopback listener port.
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

async fn accept_loop(
    listener: TcpListener,
    shared: Arc<ServerShared>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    continue;
                };
                let Ok(conn_permit) = Arc::clone(&shared.conn_semaphore).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let srv = Arc::clone(&shared);
                tokio::spawn(async move {
                    handle_client_tcp(stream, conn_permit, srv).await;
                });
            }
        }
    }
}

async fn handle_client_tcp(
    mut stream: TcpStream,
    conn_permit: OwnedSemaphorePermit,
    shared: Arc<ServerShared>,
) {
    let mut buf = Vec::with_capacity(1024);
    let header_end = match timeout(
        CONNECT_HEADER_TIMEOUT,
        read_http_head(&mut stream, &mut buf),
    )
    .await
    {
        Ok(Ok(Some(end))) => end,
        _ => return,
    };

    let head = &buf[..header_end];
    let leftover = buf[header_end..].to_vec();

    let mut headers_storage = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_storage);
    let parsed = matches!(req.parse(head), Ok(httparse::Status::Complete(_)));
    if !parsed {
        let _ = write_raw_status(&mut stream, 400, "Bad Request", &[], "malformed request").await;
        return;
    }

    let method = req.method.unwrap_or("");
    let path = req.path.unwrap_or("");

    // Refuse origin-form / absolute-form non-CONNECT requests (browsers, DNS rebinding).
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = write_raw_status(
            &mut stream,
            405,
            "Method Not Allowed",
            &[("Allow", "CONNECT")],
            "CONNECT required",
        )
        .await;
        return;
    }

    let mut proxy_auth_header: Option<&str> = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case(PROXY_AUTHORIZATION.as_str()) {
            proxy_auth_header = std::str::from_utf8(h.value).ok();
            break;
        }
    }

    let Some(session) = shared.authenticate_proxy_token(proxy_auth_header) else {
        let _ = write_raw_status(
            &mut stream,
            407,
            "Proxy Authentication Required",
            &[(PROXY_AUTHENTICATE.as_str(), r#"Basic realm="LPM Vault""#)],
            "proxy authentication required",
        )
        .await;
        return;
    };

    let Some((target_host, target_port)) = parse_connect_authority(path) else {
        let _ = write_raw_status(
            &mut stream,
            400,
            "Bad Request",
            &[],
            "invalid CONNECT target",
        )
        .await;
        return;
    };

    if let Err(reason) = validate_connect_target(&target_host, target_port, shared.listen_addr) {
        let _ = write_raw_status(&mut stream, 403, "Forbidden", &[], reason).await;
        return;
    }

    // Enforce exact port (443) for bound HTTPS API hosts so an unrelated service
    // on another port of the same hostname can never receive brokered credentials.
    if session.is_bound_host(&target_host) && target_port != BOUND_HTTPS_PORT {
        let _ = write_raw_status(
            &mut stream,
            403,
            "Forbidden",
            &[],
            "CONNECT to bound HTTPS host requires port 443",
        )
        .await;
        return;
    }

    session.log.record_observed_host(&target_host);

    if session.is_revoked() {
        let _ = write_raw_status(
            &mut stream,
            407,
            "Proxy Authentication Required",
            &[(PROXY_AUTHENTICATE.as_str(), r#"Basic realm="LPM Vault""#)],
            "session revoked",
        )
        .await;
        return;
    }

    // Transfer `conn_permit` into the tracked session task so `max_connections`
    // holds for the full lifetime of the tunnel / decrypted connection / WebSocket.
    let task_session = Arc::clone(&session);
    let task_shared = Arc::clone(&shared);
    spawn_tracked_session_task(&session, async move {
        handle_authenticated_connect(
            stream,
            conn_permit,
            leftover,
            target_host,
            target_port,
            task_session,
            task_shared,
        )
        .await;
    });
}

async fn handle_authenticated_connect(
    mut client_stream: TcpStream,
    conn_permit: OwnedSemaphorePermit,
    leftover: Vec<u8>,
    target_host: String,
    target_port: u16,
    session: Arc<ActiveSession>,
    shared: Arc<ServerShared>,
) {
    let is_bound = session.is_bound_host(&target_host);
    let revoke_rx = session.revoke_tx.subscribe();

    let effective_chain = session
        .chained_proxy
        .as_ref()
        .or(shared.config.chained_proxy.as_ref());

    if !is_bound {
        let _keep_conn_permit = conn_permit;
        let upstream = match dial_upstream_tcp(
            &target_host,
            target_port,
            &shared,
            effective_chain,
            Some(&mut client_stream),
        )
        .await
        {
            Ok(s) => s,
            Err(DialFailure::ChainedStatusRelayed) => return,
            Err(DialFailure::Error(status, msg)) => {
                let _ = write_raw_status(
                    &mut client_stream,
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("Error"),
                    &[],
                    &msg,
                )
                .await;
                return;
            }
        };
        if write_connect_ok(&mut client_stream).await.is_err() {
            return;
        }
        let started = Instant::now();
        let bytes = tunnel_bidirectional_idle(
            PrefixedIo::new(leftover, client_stream),
            upstream,
            shared.config.idle_timeout,
            revoke_rx,
        )
        .await;
        session.log.record_request(
            None,
            &target_host,
            "CONNECT",
            "/",
            Some(200),
            bytes,
            started.elapsed().as_millis() as u64,
            SessionOutcome::Passthrough,
        );
        return;
    }

    // Dial any chained corporate proxy before answering 200 so upstream proxy
    // errors (e.g. 407/403/502) are relayed verbatim.
    let pre_dialed_chain: Option<TcpStream> = if effective_chain.is_some() {
        match dial_upstream_tcp(
            &target_host,
            target_port,
            &shared,
            effective_chain,
            Some(&mut client_stream),
        )
        .await
        {
            Ok(s) => Some(s),
            Err(DialFailure::ChainedStatusRelayed) => return,
            Err(DialFailure::Error(status, msg)) => {
                let _ = write_raw_status(
                    &mut client_stream,
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("Error"),
                    &[],
                    &msg,
                )
                .await;
                return;
            }
        }
    } else {
        None
    };

    let Ok(dec_permit) = Arc::clone(&shared.decrypted_semaphore).try_acquire_owned() else {
        let _ = write_raw_status(
            &mut client_stream,
            503,
            "Service Unavailable",
            &[],
            "decrypted connection limit reached",
        )
        .await;
        return;
    };

    if write_connect_ok(&mut client_stream).await.is_err() {
        return;
    }

    // Peek TLS ClientHello before deciding passthrough vs TLS termination.
    let (peeked_bytes, parsed_ch) =
        match peek_client_hello(&mut client_stream, leftover, &revoke_rx).await {
            Ok(v) => v,
            Err(()) => return,
        };

    let Some(ch) = parsed_ch else {
        return;
    };

    // Fingerprint passthrough check.
    let now = Instant::now();
    if session
        .fingerprints
        .should_passthrough(&target_host, ch.fingerprint, now)
    {
        drop(dec_permit);
        let _keep_conn_permit = conn_permit;
        let upstream = match pre_dialed_chain {
            Some(s) => s,
            None => {
                match dial_upstream_tcp(&target_host, target_port, &shared, effective_chain, None)
                    .await
                {
                    Ok(s) => s,
                    Err(_) => return,
                }
            }
        };
        let started = Instant::now();
        let bytes = tunnel_bidirectional_idle(
            PrefixedIo::new(peeked_bytes, client_stream),
            upstream,
            shared.config.idle_timeout,
            revoke_rx,
        )
        .await;
        session.log.record_request(
            None,
            &target_host,
            "CONNECT",
            "/",
            Some(200),
            bytes,
            started.elapsed().as_millis() as u64,
            SessionOutcome::Passthrough,
        );
        return;
    }

    // Enforce exact SNI == CONNECT host strictly BEFORE TLS accept so missing or
    // mismatched SNI closes immediately without being misclassified as CA rejection.
    let Some(ref sni) = ch.sni else {
        return;
    };
    if normalize_host(sni) != normalize_host(&target_host) {
        return;
    }

    let allow_h2 = ch.alpn.iter().any(|p| p == b"h2");
    let server_cfg = match session
        .ca
        .cached_server_config_for_host(&target_host, allow_h2)
    {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            let ca = Arc::clone(&session.ca);
            let host = target_host.clone();
            match tokio::task::spawn_blocking(move || ca.server_config_for_host(&host, allow_h2))
                .await
            {
                Ok(Ok(cfg)) => cfg,
                _ => return,
            }
        }
        Err(_) => return,
    };
    let acceptor = TlsAcceptor::from(server_cfg);
    let prefixed = PrefixedIo::new(peeked_bytes, client_stream);

    let accept_res = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(prefixed)).await;
    let mut tls_stream = match accept_res {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            let first = session.fingerprints.record_tls_failure(
                &target_host,
                ch.fingerprint,
                Instant::now(),
            );
            if first {
                session
                    .log
                    .record_passthrough_failure(PassthroughFailureEvent {
                        host: target_host.clone(),
                        affected_keys: session.env_keys_for_host(&target_host),
                        fingerprint_hex: ch.fingerprint.to_hex(),
                        reason: format!("TLS handshake rejected session CA: {err}"),
                    });
            }
            return;
        }
        Err(_) => return,
    };

    tls_stream
        .get_mut()
        .1
        .set_buffer_limit(Some(RUSTLS_BUFFER_LIMIT_BYTES));

    let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

    // Wait for the first decrypted byte before promoting this fingerprint to
    // known-good. A close without application data within 2 s counts as CA rejection.
    let handshake_done_at = Instant::now();
    let mut first_buf = [0u8; 1];
    let mut first_revoke = revoke_rx.clone();
    let first_read = tokio::select! {
        biased;
        _ = wait_revoked(&mut first_revoke) => return,
        res = timeout(shared.config.idle_timeout, tls_stream.read(&mut first_buf)) => res,
    };
    let first_bytes = match first_read {
        Ok(Ok(0)) | Ok(Err(_)) => {
            if handshake_done_at.elapsed() <= POST_HANDSHAKE_CLOSE_WINDOW {
                let first = session.fingerprints.record_tls_failure(
                    &target_host,
                    ch.fingerprint,
                    Instant::now(),
                );
                if first {
                    session
                        .log
                        .record_passthrough_failure(PassthroughFailureEvent {
                            host: target_host.clone(),
                            affected_keys: session.env_keys_for_host(&target_host),
                            fingerprint_hex: ch.fingerprint.to_hex(),
                            reason: "client closed TLS connection before sending application data"
                                .to_owned(),
                        });
                }
            }
            return;
        }
        Err(_) => return,
        Ok(Ok(n)) => first_buf[..n].to_vec(),
    };

    session.fingerprints.mark_known_good(ch.fingerprint);

    let tracked_io = TokioIo::new(PrefixedIo::new(first_bytes, tls_stream));
    let conn_ctx = Arc::new(BoundConnectionContext {
        connect_host: target_host,
        connect_port: target_port,
        is_http2: negotiated_h2,
        session: Arc::clone(&session),
        shared: Arc::clone(&shared),
        pre_dialed_chain: tokio::sync::Mutex::new(pre_dialed_chain),
        h2_dial_lock: tokio::sync::Mutex::new(()),
        upstream_h2: Mutex::new(None),
        upstream_h1: Mutex::new(None),
        in_flight: AtomicUsize::new(0),
        activity_epoch: Instant::now(),
        last_activity_ms: AtomicU64::new(0),
        permits: Mutex::new(Some((conn_permit, dec_permit))),
    });

    let idle_timeout = shared.config.idle_timeout;
    let mut conn_revoke = revoke_rx.clone();

    if negotiated_h2 {
        let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
        let svc_ctx = Arc::clone(&conn_ctx);
        let conn = builder.serve_connection(
            tracked_io,
            service_fn(move |req| {
                let ctx = Arc::clone(&svc_ctx);
                async move { handle_bound_http_request(req, ctx).await }
            }),
        );
        tokio::pin!(conn);
        loop {
            let sleep_until = next_idle_deadline(&conn_ctx, idle_timeout);
            tokio::select! {
                biased;
                _ = wait_revoked(&mut conn_revoke) => {
                    conn.as_mut().graceful_shutdown();
                    break;
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(sleep_until)) => {
                    // Never expire while any request/stream is still in flight.
                    if conn_ctx.in_flight.load(Ordering::Acquire) == 0
                        && conn_ctx.idle_elapsed() >= idle_timeout
                    {
                        break;
                    }
                }
                _ = &mut conn => break,
            }
        }
    } else {
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder.keep_alive(true).max_buf_size(H1_MAX_BUF_SIZE);
        let svc_ctx = Arc::clone(&conn_ctx);
        let conn = builder
            .serve_connection(
                tracked_io,
                service_fn(move |req| {
                    let ctx = Arc::clone(&svc_ctx);
                    async move { handle_bound_http_request(req, ctx).await }
                }),
            )
            .with_upgrades();
        tokio::pin!(conn);
        loop {
            let sleep_until = next_idle_deadline(&conn_ctx, idle_timeout);
            tokio::select! {
                biased;
                _ = wait_revoked(&mut conn_revoke) => {
                    conn.as_mut().graceful_shutdown();
                    break;
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(sleep_until)) => {
                    if conn_ctx.in_flight.load(Ordering::Acquire) == 0
                        && conn_ctx.idle_elapsed() >= idle_timeout
                    {
                        break;
                    }
                }
                _ = &mut conn => break,
            }
        }
    }
}

fn next_idle_deadline(ctx: &BoundConnectionContext, idle_timeout: Duration) -> Instant {
    if ctx.in_flight.load(Ordering::Acquire) > 0 {
        Instant::now() + idle_timeout
    } else {
        let last = ctx.last_activity_instant();
        let target = last + idle_timeout;
        let now = Instant::now();
        if target > now { target } else { now }
    }
}

struct BoundConnectionContext {
    connect_host: String,
    connect_port: u16,
    is_http2: bool,
    session: Arc<ActiveSession>,
    shared: Arc<ServerShared>,
    pre_dialed_chain: tokio::sync::Mutex<Option<TcpStream>>,
    h2_dial_lock: tokio::sync::Mutex<()>,
    upstream_h2: Mutex<Option<hyper::client::conn::http2::SendRequest<UpstreamReqBody>>>,
    upstream_h1: Mutex<Option<hyper::client::conn::http1::SendRequest<UpstreamReqBody>>>,
    in_flight: AtomicUsize,
    activity_epoch: Instant,
    last_activity_ms: AtomicU64,
    /// Connection & decrypted-connection permits, transferred into WebSocket relay
    /// tasks on upgrade so upgraded WebSockets stay counted against global caps.
    permits: Mutex<Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>>,
}

impl BoundConnectionContext {
    #[inline]
    fn touch_activity(&self) {
        let elapsed_ms = self.activity_epoch.elapsed().as_millis() as u64;
        self.last_activity_ms
            .fetch_max(elapsed_ms, Ordering::AcqRel);
    }

    #[inline]
    fn last_activity_instant(&self) -> Instant {
        self.activity_epoch + Duration::from_millis(self.last_activity_ms.load(Ordering::Acquire))
    }

    #[inline]
    fn idle_elapsed(&self) -> Duration {
        self.last_activity_instant().elapsed()
    }
}

struct InFlightGuard {
    ctx: Arc<BoundConnectionContext>,
}

impl InFlightGuard {
    fn enter(ctx: &Arc<BoundConnectionContext>) -> Self {
        ctx.in_flight.fetch_add(1, Ordering::AcqRel);
        ctx.touch_activity();
        Self {
            ctx: Arc::clone(ctx),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.ctx.touch_activity();
        self.ctx.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

struct StreamingReqBody {
    prefix: Option<Bytes>,
    inner: Incoming,
    tail: Vec<u8>,
    seam_buf: Vec<u8>,
    form_scanner: Option<FormOverrideScanner>,
    mp_scanner: Option<MultipartOverrideScanner>,
    scanner: Arc<StandinScanner>,
    bindings: Arc<Vec<ActiveHttpBinding>>,
    connect_host: String,
    rejection: Arc<Mutex<Option<RequestRejection>>>,
    ctx: Arc<BoundConnectionContext>,
}

/// Request body forwarded to upstream after pre-checking the first 256 KiB for
/// stand-in leakage and streaming any remaining bytes through chunk scanners.
enum UpstreamReqBody {
    Empty,
    Buffered(Option<Bytes>),
    Streaming(Box<StreamingReqBody>),
}

impl Body for UpstreamReqBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Buffered(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            Self::Streaming(st) => {
                let StreamingReqBody {
                    prefix,
                    inner,
                    tail,
                    seam_buf,
                    form_scanner,
                    mp_scanner,
                    scanner,
                    bindings,
                    connect_host,
                    rejection,
                    ctx,
                } = st.as_mut();
                if let Some(p) = prefix.take()
                    && !p.is_empty()
                {
                    return Poll::Ready(Some(Ok(Frame::data(p))));
                }
                match Pin::new(inner).poll_frame(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(None) => {
                        let override_eof = form_scanner.as_mut().is_some_and(|fs| fs.finish())
                            || mp_scanner.as_mut().is_some_and(|ms| ms.finish());
                        if override_eof {
                            let rej = RequestRejection::new(
                                StatusCode::BAD_REQUEST,
                                "credential_method_override_refused",
                                "_method form parameter is refused on authenticated requests",
                                None,
                            );
                            let code = rej.code;
                            *rejection.lock() = Some(rej);
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                code,
                            ))));
                        }
                        Poll::Ready(None)
                    }
                    Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(io::Error::other(e)))),
                    Poll::Ready(Some(Ok(frame))) => {
                        ctx.touch_activity();
                        if let Some(data) = frame.data_ref()
                            && !data.is_empty()
                        {
                            let standin_overlap = scanner.max_standin_len().saturating_sub(1);
                            if !tail.is_empty() && standin_overlap > 0 {
                                seam_buf.clear();
                                seam_buf.extend_from_slice(tail);
                                let head_len = data.len().min(standin_overlap);
                                seam_buf.extend_from_slice(&data[..head_len]);
                                if let Err(rej) =
                                    scanner.check_bytes(seam_buf, connect_host, bindings)
                                {
                                    let code = rej.code;
                                    *rejection.lock() = Some(rej);
                                    return Poll::Ready(Some(Err(io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        code,
                                    ))));
                                }
                            }
                            if let Err(rej) = scanner.check_bytes(data, connect_host, bindings) {
                                let code = rej.code;
                                *rejection.lock() = Some(rej);
                                return Poll::Ready(Some(Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    code,
                                ))));
                            }
                            if standin_overlap > 0 {
                                if data.len() >= standin_overlap {
                                    tail.clear();
                                    tail.extend_from_slice(&data[data.len() - standin_overlap..]);
                                } else {
                                    let total = tail.len() + data.len();
                                    if total > standin_overlap {
                                        let drop_n = total - standin_overlap;
                                        tail.drain(..drop_n);
                                    }
                                    tail.extend_from_slice(data);
                                }
                            }

                            let override_hit =
                                form_scanner.as_mut().is_some_and(|fs| fs.push(data))
                                    || mp_scanner.as_mut().is_some_and(|ms| ms.push(data));
                            if override_hit {
                                let rej = RequestRejection::new(
                                    StatusCode::BAD_REQUEST,
                                    "credential_method_override_refused",
                                    "_method form parameter is refused on authenticated requests",
                                    None,
                                );
                                let code = rej.code;
                                *rejection.lock() = Some(rej);
                                return Poll::Ready(Some(Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    code,
                                ))));
                            }
                        }
                        Poll::Ready(Some(Ok(frame)))
                    }
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty => SizeHint::with_exact(0),
            Self::Buffered(Some(b)) => SizeHint::with_exact(b.len() as u64),
            Self::Buffered(None) => SizeHint::with_exact(0),
            Self::Streaming(_) => SizeHint::default(),
        }
    }
}

type ProxyBody = http_body_util::combinators::BoxBody<Bytes, io::Error>;

fn full_body(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn json_error_response(status: StatusCode, code: &str, message: &str) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        }
    });
    let body_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(full_body(body_bytes))
        .expect("valid error response")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedactionMode {
    /// Parse and re-serialize a single JSON document (fail closed on JSONP,
    /// text/plain, HTML, XML, NDJSON-as-JSON, or missing Content-Type).
    SingleJsonDocument,
    /// Stream NDJSON / JSONL line by line, redacting each non-empty line fail-closed.
    StreamingNdjson,
    /// Stream SSE (`text/event-stream`), redacting JSON `data:` lines fail-closed.
    StreamingSse,
    /// True binary media types (audio, image, video, font, octet-stream, pdf, zip,
    /// gzip, wasm): stream through the decoder + byte scrubber.
    BinaryByteScrub,
}

fn classify_redaction_mode(headers: &HeaderMap) -> RedactionMode {
    let Some(raw_ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return RedactionMode::SingleJsonDocument;
    };
    let mt = raw_ct
        .split([';', ','])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mt == "text/event-stream" {
        return RedactionMode::StreamingSse;
    }
    if matches!(
        mt.as_str(),
        "application/x-ndjson" | "application/ndjson" | "application/jsonl"
    ) {
        return RedactionMode::StreamingNdjson;
    }
    // Only unambiguous non-JSON binary formats use `BinaryByteScrub` (with an
    // additional first-byte JSON sniff guard). `application/octet-stream` and
    // `image/svg+xml` stay on `SingleJsonDocument` so JSON/text downloads cannot
    // bypass mandatory field redaction.
    if (mt.starts_with("image/") && mt != "image/svg+xml")
        || mt.starts_with("audio/")
        || mt.starts_with("video/")
        || mt.starts_with("font/")
        || matches!(
            mt.as_str(),
            "application/pdf" | "application/zip" | "application/gzip" | "application/wasm"
        )
    {
        return RedactionMode::BinaryByteScrub;
    }
    RedactionMode::SingleJsonDocument
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamLineMode {
    Ndjson,
    Sse,
    /// Verifies the first non-whitespace/non-BOM bytes of a binary response on a
    /// redaction-required host do not begin a JSON value (`{`, `[`, `"`), then
    /// switches to zero-copy passthrough.
    BinaryGuard,
}

/// Fail-closed streaming guard / line-by-line JSON field redactor for NDJSON,
/// SSE, and binary responses on redaction-required hosts.
struct StreamLineRedactor {
    mode: StreamLineMode,
    redact_fields: Arc<CompiledJsonRedactor>,
    pending: Vec<u8>,
    bom_buf: Vec<u8>,
    bom_checked: bool,
    pending_cr: bool,
    binary_verified: bool,
}

impl StreamLineRedactor {
    fn new(mode: StreamLineMode, redact_fields: Arc<CompiledJsonRedactor>) -> Self {
        Self {
            mode,
            redact_fields,
            pending: Vec::new(),
            bom_buf: Vec::new(),
            bom_checked: false,
            pending_cr: false,
            binary_verified: false,
        }
    }

    #[inline]
    fn is_zero_copy_passthrough(&self) -> bool {
        self.mode == StreamLineMode::BinaryGuard && self.binary_verified
    }

    fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), io::Error> {
        if chunk.is_empty() {
            return Ok(());
        }
        if self.mode == StreamLineMode::BinaryGuard {
            if self.binary_verified {
                out.extend_from_slice(chunk);
                return Ok(());
            }
            if !self.bom_checked {
                self.bom_buf.extend_from_slice(chunk);
                if self.bom_buf.len() < 3 && b"\xEF\xBB\xBF".starts_with(&self.bom_buf) {
                    return Ok(());
                }
                self.bom_checked = true;
                let buf = std::mem::take(&mut self.bom_buf);
                let after_bom = buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&buf);
                if let Some(&first_non_ws) = after_bom.iter().find(|&&b| !b.is_ascii_whitespace()) {
                    if matches!(first_non_ws, b'{' | b'[' | b'"') {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "binary response on redaction-required host begins with JSON token",
                        ));
                    }
                    self.binary_verified = true;
                    out.extend_from_slice(&buf);
                } else {
                    self.pending.extend_from_slice(&buf);
                    if self.pending.len() > MAX_STREAM_REDACT_LINE_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "leading whitespace on binary response exceeded cap",
                        ));
                    }
                }
                return Ok(());
            }
            if let Some(&first_non_ws) = chunk.iter().find(|&&b| !b.is_ascii_whitespace()) {
                if matches!(first_non_ws, b'{' | b'[' | b'"') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "binary response on redaction-required host begins with JSON token",
                    ));
                }
                self.binary_verified = true;
                if !self.pending.is_empty() {
                    out.extend_from_slice(&self.pending);
                    self.pending.clear();
                }
                out.extend_from_slice(chunk);
            } else {
                self.pending.extend_from_slice(chunk);
                if self.pending.len() > MAX_STREAM_REDACT_LINE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "leading whitespace on binary response exceeded cap",
                    ));
                }
            }
            return Ok(());
        }

        // Strip optional UTF-8 BOM at start of SSE streams per the WHATWG EventSource spec.
        let owned_first: Vec<u8>;
        let mut rest: &[u8] = if self.mode == StreamLineMode::Sse && !self.bom_checked {
            self.bom_buf.extend_from_slice(chunk);
            if self.bom_buf.len() < 3 && b"\xEF\xBB\xBF".starts_with(&self.bom_buf) {
                return Ok(());
            }
            self.bom_checked = true;
            owned_first = std::mem::take(&mut self.bom_buf);
            owned_first
                .strip_prefix(b"\xEF\xBB\xBF")
                .unwrap_or(&owned_first)
        } else {
            chunk
        };

        if self.mode == StreamLineMode::Sse {
            // Handle a trailing `\r` from the previous chunk: `\r\n` is one CRLF
            // terminator; `\r` followed by anything else ends the line immediately.
            if self.pending_cr {
                self.pending_cr = false;
                if let Some(after_lf) = rest.strip_prefix(b"\n") {
                    self.flush_pending_line(b"\r\n", out)?;
                    rest = after_lf;
                } else {
                    self.flush_pending_line(b"\r", out)?;
                }
            }
            while let Some(pos) = rest.iter().position(|&b| b == b'\n' || b == b'\r') {
                let line_part = &rest[..pos];
                if self.pending.len().saturating_add(line_part.len()) > MAX_STREAM_REDACT_LINE_BYTES
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "streaming JSON redaction line exceeded 256 KiB cap",
                    ));
                }
                if rest[pos] == b'\r' {
                    if pos + 1 == rest.len() {
                        self.pending.extend_from_slice(line_part);
                        self.pending_cr = true;
                        return Ok(());
                    }
                    let (ending, advance): (&[u8], usize) = if rest[pos + 1] == b'\n' {
                        (b"\r\n", pos + 2)
                    } else {
                        (b"\r", pos + 1)
                    };
                    if self.pending.is_empty() {
                        self.process_line_content(line_part, ending, out)?;
                    } else {
                        self.pending.extend_from_slice(line_part);
                        self.flush_pending_line(ending, out)?;
                    }
                    rest = &rest[advance..];
                } else {
                    if self.pending.is_empty() {
                        self.process_line_content(line_part, b"\n", out)?;
                    } else {
                        self.pending.extend_from_slice(line_part);
                        self.flush_pending_line(b"\n", out)?;
                    }
                    rest = &rest[pos + 1..];
                }
            }
        } else {
            while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
                let line_part = &rest[..nl];
                if self.pending.len().saturating_add(line_part.len()) > MAX_STREAM_REDACT_LINE_BYTES
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "streaming JSON redaction line exceeded 256 KiB cap",
                    ));
                }
                let (content, ending): (&[u8], &[u8]) =
                    if let Some(stripped) = line_part.strip_suffix(b"\r") {
                        (stripped, b"\r\n")
                    } else {
                        (line_part, b"\n")
                    };
                if self.pending.is_empty() {
                    self.process_line_content(content, ending, out)?;
                } else {
                    self.pending.extend_from_slice(line_part);
                    let had_cr = self.pending.last() == Some(&b'\r');
                    if had_cr {
                        self.pending.pop();
                        self.flush_pending_line(b"\r\n", out)?;
                    } else {
                        self.flush_pending_line(b"\n", out)?;
                    }
                }
                rest = &rest[nl + 1..];
            }
        }

        if !rest.is_empty() {
            if self.pending.len().saturating_add(rest.len()) > MAX_STREAM_REDACT_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "streaming JSON redaction line exceeded 256 KiB cap",
                ));
            }
            self.pending.extend_from_slice(rest);
        }
        Ok(())
    }

    fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), io::Error> {
        if self.mode == StreamLineMode::BinaryGuard {
            if !self.bom_buf.is_empty() {
                let buf = std::mem::take(&mut self.bom_buf);
                let after_bom = buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&buf);
                if let Some(&first_non_ws) = after_bom.iter().find(|&&b| !b.is_ascii_whitespace())
                    && matches!(first_non_ws, b'{' | b'[' | b'"')
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "binary response on redaction-required host begins with JSON token",
                    ));
                }
                out.extend_from_slice(&buf);
            }
            if !self.pending.is_empty() {
                out.extend_from_slice(&self.pending);
                self.pending.clear();
            }
            return Ok(());
        }
        if !self.bom_buf.is_empty() {
            let buf = std::mem::take(&mut self.bom_buf);
            self.bom_checked = true;
            let after_bom = buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&buf);
            self.pending.extend_from_slice(after_bom);
        }
        if self.pending_cr {
            self.pending_cr = false;
            return self.flush_pending_line(b"\r", out);
        }
        if self.pending.is_empty() {
            return Ok(());
        }
        self.flush_pending_line(b"", out)
    }

    fn flush_pending_line(&mut self, ending: &[u8], out: &mut Vec<u8>) -> Result<(), io::Error> {
        let res = Self::process_line_content_inner(
            self.mode,
            &self.redact_fields,
            &self.pending,
            ending,
            out,
        );
        self.pending.clear();
        res
    }

    fn process_line_content(
        &self,
        content: &[u8],
        ending: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), io::Error> {
        Self::process_line_content_inner(self.mode, &self.redact_fields, content, ending, out)
    }

    fn process_line_content_inner(
        mode: StreamLineMode,
        redact_fields: &CompiledJsonRedactor,
        content: &[u8],
        ending: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), io::Error> {
        match mode {
            StreamLineMode::Ndjson => {
                let trimmed = trim_ws(content);
                if trimmed.is_empty() {
                    out.extend_from_slice(content);
                    out.extend_from_slice(ending);
                    return Ok(());
                }
                match redact_fields.redact(trimmed) {
                    Ok(Some(redacted)) => {
                        out.extend_from_slice(&redacted);
                        out.extend_from_slice(ending);
                        Ok(())
                    }
                    Ok(None) => {
                        out.extend_from_slice(content);
                        out.extend_from_slice(ending);
                        Ok(())
                    }
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "NDJSON line could not be parsed for mandatory field redaction",
                    )),
                }
            }
            StreamLineMode::Sse => {
                if content.is_empty() || content.starts_with(b":") {
                    out.extend_from_slice(content);
                    out.extend_from_slice(ending);
                    return Ok(());
                }
                if let Some(payload) = content.strip_prefix(b"data:") {
                    let trimmed = trim_ws(payload);
                    if trimmed.is_empty() || trimmed == b"[DONE]" {
                        out.extend_from_slice(content);
                        out.extend_from_slice(ending);
                        return Ok(());
                    }
                    return match redact_fields.redact(trimmed) {
                        Ok(Some(redacted)) => {
                            out.extend_from_slice(b"data: ");
                            out.extend_from_slice(&redacted);
                            out.extend_from_slice(ending);
                            Ok(())
                        }
                        Ok(None) => {
                            out.extend_from_slice(content);
                            out.extend_from_slice(ending);
                            Ok(())
                        }
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SSE data line could not be parsed as JSON for mandatory field redaction",
                        )),
                    };
                }
                // Strict SSE grammar: only known EventSource metadata fields
                // are allowed; `retry:` must be digits only and `event:` / `id:`
                // values must not embed JSON tokens (`{`, `[`, `"`).
                let is_sse_meta = if let Some(val) = content.strip_prefix(b"retry:") {
                    let t = trim_ws(val);
                    !t.is_empty() && t.iter().all(|b| b.is_ascii_digit())
                } else if let Some(val) = content
                    .strip_prefix(b"event:")
                    .or_else(|| content.strip_prefix(b"id:"))
                {
                    !val.iter().any(|&b| matches!(b, b'{' | b'[' | b'"'))
                } else {
                    matches!(content, b"data" | b"event" | b"id" | b"retry")
                };
                if is_sse_meta {
                    out.extend_from_slice(content);
                    out.extend_from_slice(ending);
                    return Ok(());
                }
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-SSE line rejected on redaction-required host",
                ))
            }
            StreamLineMode::BinaryGuard => unreachable!("handled in push/finish"),
        }
    }
}

fn trim_ws(mut b: &[u8]) -> &[u8] {
    while let Some((&f, rest)) = b.split_first() {
        if f.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&l, rest)) = b.split_last() {
        if l.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

/// Inline streaming `http_body::Body` wrapper performing decoding, prefiltered
/// scrubbing (zero-copy on clean identity chunks), optional streaming line
/// redaction (NDJSON/SSE), trailer scrubbing, H1 sender return on EOF, in-flight
/// accounting, and session logging without spawning a per-response task.
struct ScrubbedResponseBody {
    initial_frames: VecDeque<Frame<Bytes>>,
    up_body: Option<Incoming>,
    decoder: Option<ResponseDecoder>,
    stream_scrubber: StreamScrubber,
    line_redactor: Option<StreamLineRedactor>,
    scrubber: Arc<ResponseScrubber>,
    deferred_trailers: Option<HeaderMap>,
    decode_buf: Vec<u8>,
    total_bytes: u64,
    finished: bool,
    log_ctx: Option<ResponseLogCtx>,
    stream_rejection: Option<Arc<Mutex<Option<RequestRejection>>>>,
    _in_flight: InFlightGuard,
    return_h1: Option<(
        Arc<BoundConnectionContext>,
        hyper::client::conn::http1::SendRequest<UpstreamReqBody>,
    )>,
    revoke_rx: watch::Receiver<bool>,
}

struct ResponseLogCtx {
    ctx: Arc<BoundConnectionContext>,
    binding_key: Option<String>,
    method: String,
    canonical_path: String,
    status: u16,
    started: Instant,
    outcome: SessionOutcome,
}

impl ScrubbedResponseBody {
    fn check_stream_rejection(&mut self) -> Option<RequestRejection> {
        let rej = self
            .stream_rejection
            .as_ref()
            .and_then(|slot| slot.lock().take())?;
        if let Some(ref mut info) = self.log_ctx {
            info.outcome = rejection_to_outcome(&rej);
            info.status = rej.status.as_u16();
            if rej.binding_key.is_some() {
                info.binding_key = rej.binding_key.clone();
            }
        }
        Some(rej)
    }

    fn emit_log(&mut self) {
        let _ = self.check_stream_rejection();
        if let Some(info) = self.log_ctx.take() {
            info.ctx.session.log.record_request(
                info.binding_key,
                &info.ctx.connect_host,
                &info.method,
                &info.canonical_path,
                Some(info.status),
                self.total_bytes,
                info.started.elapsed().as_millis() as u64,
                info.outcome,
            );
        }
    }

    fn return_h1_if_reusable(&mut self) {
        if let Some((ctx, sender)) = self.return_h1.take()
            && !sender.is_closed()
        {
            *ctx.upstream_h1.lock() = Some(sender);
        }
    }
}

impl Drop for ScrubbedResponseBody {
    fn drop(&mut self) {
        self.emit_log();
    }
}

impl Body for ScrubbedResponseBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // SAFETY: all fields are `Unpin` (`Incoming` is `Unpin` in hyper 1).
        let this = self.get_mut();

        if *this.revoke_rx.borrow() {
            this.finished = true;
            this.up_body = None;
            this.decoder = None;
            this.return_h1 = None;
            this.emit_log();
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "session revoked",
            ))));
        }

        if let Some(rej) = this.check_stream_rejection() {
            this.finished = true;
            this.up_body = None;
            this.decoder = None;
            this.return_h1 = None;
            this.emit_log();
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                rej.code,
            ))));
        }

        if let Some(frame) = this.initial_frames.pop_front() {
            if let Some(d) = frame.data_ref() {
                this.total_bytes = this.total_bytes.saturating_add(d.len() as u64);
            }
            return Poll::Ready(Some(Ok(frame)));
        }

        if this.finished {
            if let Some(tr) = this.deferred_trailers.take() {
                return Poll::Ready(Some(Ok(Frame::trailers(tr))));
            }
            return Poll::Ready(None);
        }

        loop {
            let Some(ref mut up_body) = this.up_body else {
                this.finished = true;
                break;
            };
            match Pin::new(up_body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => {
                    this.finished = true;
                    this.up_body = None;
                    this.decoder = None;
                    this.return_h1 = None;
                    this.emit_log();
                    return Poll::Ready(Some(Err(io::Error::other(e))));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    this._in_flight.ctx.touch_activity();
                    match frame.into_data() {
                        Ok(data) => {
                            if data.is_empty() {
                                continue;
                            }
                            let is_identity = this
                                .decoder
                                .as_ref()
                                .is_none_or(ResponseDecoder::is_identity);
                            let scrubbed_opt = if is_identity {
                                this.stream_scrubber.push_bytes(data)
                            } else {
                                this.decode_buf.clear();
                                if let Some(ref mut dec) = this.decoder
                                    && let Err(e) = dec.push(&data, &mut this.decode_buf)
                                {
                                    this.finished = true;
                                    this.up_body = None;
                                    this.decoder = None;
                                    this.return_h1 = None;
                                    this.emit_log();
                                    return Poll::Ready(Some(Err(io::Error::other(e.to_string()))));
                                }
                                if !this.decode_buf.is_empty() {
                                    let decoded_bytes =
                                        Bytes::from(std::mem::take(&mut this.decode_buf));
                                    this.stream_scrubber.push_bytes(decoded_bytes)
                                } else {
                                    None
                                }
                            };
                            if let Some(scrubbed_bytes) = scrubbed_opt {
                                if let Some(ref mut lr) = this.line_redactor
                                    && !lr.is_zero_copy_passthrough()
                                {
                                    let mut redacted_out = Vec::new();
                                    if let Err(e) = lr.push(&scrubbed_bytes, &mut redacted_out) {
                                        this.finished = true;
                                        this.up_body = None;
                                        this.decoder = None;
                                        this.return_h1 = None;
                                        if let Some(ref mut info) = this.log_ctx {
                                            info.outcome = SessionOutcome::DecodeRefused;
                                            info.status = 502;
                                        }
                                        this.emit_log();
                                        return Poll::Ready(Some(Err(e)));
                                    }
                                    if !redacted_out.is_empty() {
                                        this.total_bytes = this
                                            .total_bytes
                                            .saturating_add(redacted_out.len() as u64);
                                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(
                                            redacted_out,
                                        )))));
                                    }
                                    continue;
                                }
                                this.total_bytes =
                                    this.total_bytes.saturating_add(scrubbed_bytes.len() as u64);
                                return Poll::Ready(Some(Ok(Frame::data(scrubbed_bytes))));
                            }
                            continue;
                        }
                        Err(frame) => {
                            if let Ok(mut tr) = frame.into_trailers() {
                                this.scrubber.scrub_headers(&mut tr);
                                this.deferred_trailers = Some(tr);
                            }
                            continue;
                        }
                    }
                }
                Poll::Ready(None) => {
                    this.up_body = None;
                    this.finished = true;
                    // Upstream body is completely drained; safe to return H1 keep-alive sender.
                    this.return_h1_if_reusable();
                    break;
                }
            }
        }

        // Flush remaining decoder tail, scrubber holdback, and optional line redactor
        // before emitting trailers.
        this.decode_buf.clear();
        if let Some(dec) = this.decoder.take()
            && let Err(e) = dec.finish(&mut this.decode_buf)
        {
            this.emit_log();
            return Poll::Ready(Some(Err(io::Error::other(e.to_string()))));
        }
        let scrubbed_final = if !this.decode_buf.is_empty() {
            let mut out = Vec::with_capacity(this.decode_buf.len());
            this.stream_scrubber.push(&this.decode_buf, &mut out);
            this.stream_scrubber.finish(&mut out);
            (!out.is_empty()).then(|| Bytes::from(out))
        } else {
            this.stream_scrubber.finish_bytes()
        };

        let final_bytes = if let Some(ref mut lr) = this.line_redactor {
            let mut out = Vec::new();
            if let Some(bytes) = scrubbed_final
                && let Err(e) = lr.push(&bytes, &mut out)
            {
                if let Some(ref mut info) = this.log_ctx {
                    info.outcome = SessionOutcome::DecodeRefused;
                    info.status = 502;
                }
                this.emit_log();
                return Poll::Ready(Some(Err(e)));
            }
            if let Err(e) = lr.finish(&mut out) {
                if let Some(ref mut info) = this.log_ctx {
                    info.outcome = SessionOutcome::DecodeRefused;
                    info.status = 502;
                }
                this.emit_log();
                return Poll::Ready(Some(Err(e)));
            }
            (!out.is_empty()).then(|| Bytes::from(out))
        } else {
            scrubbed_final
        };

        if let Some(bytes) = final_bytes {
            this.total_bytes = this.total_bytes.saturating_add(bytes.len() as u64);
            this.emit_log();
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        this.emit_log();
        if let Some(tr) = this.deferred_trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(tr))));
        }
        Poll::Ready(None)
    }
}

async fn handle_bound_http_request(
    req: Request<Incoming>,
    ctx: Arc<BoundConnectionContext>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let in_flight = InFlightGuard::enter(&ctx);
    if ctx.session.is_revoked() {
        return Ok(json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "session_revoked",
            "broker session has been revoked",
        ));
    }

    let started = Instant::now();
    let (mut parts, body) = req.into_parts();
    let method = parts.method.clone();
    // RFC 6455: only GET requests can upgrade to WebSocket; never let a non-GET
    // method carrying Upgrade headers bypass method-scoped deny rules.
    let is_ws_upgrade =
        !ctx.is_http2 && method == Method::GET && is_websocket_upgrade_request(&parts.headers);

    let sub_outcome = match inspect_and_substitute_request_with_scanner(
        &method,
        &mut parts.uri,
        &mut parts.headers,
        ctx.is_http2,
        &ctx.connect_host,
        ctx.connect_port,
        &ctx.session.bindings,
        Some(&ctx.session.standin_scanner),
    ) {
        Ok(out) => out,
        Err(rej) => {
            let outcome = rejection_to_outcome(&rej);
            ctx.session.log.record_request(
                rej.binding_key.clone(),
                &ctx.connect_host,
                method.as_str(),
                parts.uri.path(),
                Some(rej.status.as_u16()),
                0,
                started.elapsed().as_millis() as u64,
                outcome,
            );
            return Ok(json_error_response(rej.status, rej.code, &rej.message));
        }
    };

    let primary_binding_key = sub_outcome.substituted_keys.first().cloned();

    if is_ws_upgrade {
        if ctx
            .session
            .redact_fields_for_host(&ctx.connect_host)
            .is_some()
        {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                "GET",
                &sub_outcome.canonical_path,
                Some(403),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::PathMismatch,
            );
            return Ok(json_error_response(
                StatusCode::FORBIDDEN,
                "websocket_not_allowed_on_redacted_host",
                "WebSocket upgrades are refused on hosts requiring response field redaction",
            ));
        }
        let has_nonzero_cl = parts
            .headers
            .get_all(CONTENT_LENGTH)
            .iter()
            .any(|v| v.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) != Some(0));
        if has_nonzero_cl || parts.headers.contains_key("transfer-encoding") {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                "GET",
                &sub_outcome.canonical_path,
                Some(400),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::PathRejected,
            );
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_websocket_upgrade",
                "WebSocket upgrade request must not carry a request body",
            ));
        }
        if !sub_outcome.extra_scrub_forms.is_empty()
            && ctx
                .session
                .try_add_extra_scrub_forms(&sub_outcome.extra_scrub_forms)
                .is_err()
        {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                "GET",
                &sub_outcome.canonical_path,
                Some(403),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::PlacementMismatch,
            );
            return Ok(json_error_response(
                StatusCode::FORBIDDEN,
                "credential_placement_mismatch",
                "session dynamic Basic username limit reached",
            ));
        }
        for key in &sub_outcome.substituted_keys {
            ctx.session.log.record_binding_use(key);
        }
        let req = Request::from_parts(parts, body);
        return Ok(handle_websocket_upgrade(
            req,
            ctx,
            sub_outcome.canonical_path,
            primary_binding_key,
            started,
        )
        .await);
    }

    // Refuse duplicate, non-ASCII/obs-text, comma-joined, or space-suffixed
    // `Content-Type` headers on authenticated requests so a malformed header
    // cannot hide form/multipart `_method` overrides from body inspection.
    if !sub_outcome.substituted_keys.is_empty() {
        let ct_values: Vec<&HeaderValue> = parts.headers.get_all(CONTENT_TYPE).iter().collect();
        let bad_ct = ct_values.len() > 1
            || ct_values.first().is_some_and(|hv| {
                let raw = hv.as_bytes();
                if raw.iter().any(|&b| !(0x20..0x7f).contains(&b) || b == b',') {
                    return true;
                }
                let before_semi = raw.split(|&b| b == b';').next().unwrap_or(raw);
                let trimmed = before_semi.trim_ascii();
                trimmed.iter().any(|&b| b == b' ' || b == b'\t')
            });
        if bad_ct {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(400),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::MethodOverrideRefused,
            );
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                "credential_method_override_refused",
                "ambiguous or non-ASCII Content-Type header is refused on authenticated requests",
            ));
        }
    }

    // Inspect request body BEFORE registering dynamic Basic scrub forms or
    // recording binding usage so rejected requests leave zero session side effects.
    let mut revoke_rx = ctx.session.revoke_tx.subscribe();
    let req_content_type = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let (up_body_req, stream_rejection) = match prepare_inspected_request_body(
        &method,
        req_content_type,
        !sub_outcome.substituted_keys.is_empty(),
        body,
        &ctx,
        &mut revoke_rx,
    )
    .await
    {
        Ok(b) => b,
        Err(BodyPrepError::Rejected(rej)) => {
            let outcome = rejection_to_outcome(&rej);
            ctx.session.log.record_request(
                rej.binding_key.clone().or(primary_binding_key),
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(rej.status.as_u16()),
                0,
                started.elapsed().as_millis() as u64,
                outcome,
            );
            return Ok(json_error_response(rej.status, rej.code, &rej.message));
        }
        Err(BodyPrepError::Revoked) => {
            return Ok(json_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "session_revoked",
                "broker session revoked",
            ));
        }
        Err(BodyPrepError::ReadError(msg)) => {
            return Ok(json_error_response(
                StatusCode::BAD_REQUEST,
                "request_body_error",
                &msg,
            ));
        }
    };

    if !sub_outcome.extra_scrub_forms.is_empty()
        && ctx
            .session
            .try_add_extra_scrub_forms(&sub_outcome.extra_scrub_forms)
            .is_err()
    {
        ctx.session.log.record_request(
            primary_binding_key,
            &ctx.connect_host,
            method.as_str(),
            &sub_outcome.canonical_path,
            Some(403),
            0,
            started.elapsed().as_millis() as u64,
            SessionOutcome::PlacementMismatch,
        );
        return Ok(json_error_response(
            StatusCode::FORBIDDEN,
            "credential_placement_mismatch",
            "session dynamic Basic username limit reached",
        ));
    }

    for key in &sub_outcome.substituted_keys {
        ctx.session.log.record_binding_use(key);
    }

    let scrubber = ctx.session.current_scrubber();

    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();
    let mut up_headers = parts.headers;
    sanitize_request_headers(&mut up_headers, &ctx.connect_host, ctx.connect_port);

    let (up_resp, return_h1) =
        match forward_upstream_request(&ctx, &method, &path_and_query, up_headers, up_body_req)
            .await
        {
            Ok(v) => {
                if let Some(rej) = stream_rejection.as_ref().and_then(|s| s.lock().take()) {
                    let outcome = rejection_to_outcome(&rej);
                    ctx.session.log.record_request(
                        rej.binding_key.clone().or(primary_binding_key),
                        &ctx.connect_host,
                        method.as_str(),
                        &sub_outcome.canonical_path,
                        Some(rej.status.as_u16()),
                        0,
                        started.elapsed().as_millis() as u64,
                        outcome,
                    );
                    return Ok(json_error_response(rej.status, rej.code, &rej.message));
                }
                v
            }
            Err((code, msg)) => {
                if let Some(rej) = stream_rejection.as_ref().and_then(|s| s.lock().take()) {
                    let outcome = rejection_to_outcome(&rej);
                    ctx.session.log.record_request(
                        rej.binding_key.clone().or(primary_binding_key),
                        &ctx.connect_host,
                        method.as_str(),
                        &sub_outcome.canonical_path,
                        Some(rej.status.as_u16()),
                        0,
                        started.elapsed().as_millis() as u64,
                        outcome,
                    );
                    return Ok(json_error_response(rej.status, rej.code, &rej.message));
                }
                ctx.session.log.record_request(
                    primary_binding_key,
                    &ctx.connect_host,
                    method.as_str(),
                    &sub_outcome.canonical_path,
                    Some(502),
                    0,
                    started.elapsed().as_millis() as u64,
                    SessionOutcome::UpstreamError,
                );
                return Ok(json_error_response(StatusCode::BAD_GATEWAY, code, &msg));
            }
        };

    let (resp_parts, mut up_body) = up_resp.into_parts();
    let status = resp_parts.status;
    let mut resp_headers = resp_parts.headers;
    strip_hop_by_hop_response_headers(&mut resp_headers);
    scrubber.scrub_headers(&mut resp_headers);

    let outcome = if sub_outcome.substituted_keys.is_empty() {
        SessionOutcome::Forwarded
    } else {
        SessionOutcome::Substituted
    };

    // Never decode HEAD, 204, 304, or 1xx responses.
    if method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational()
    {
        if let Some(sender) = return_h1
            && !sender.is_closed()
        {
            *ctx.upstream_h1.lock() = Some(sender);
        }
        ctx.session.log.record_request(
            primary_binding_key,
            &ctx.connect_host,
            method.as_str(),
            &sub_outcome.canonical_path,
            Some(status.as_u16()),
            0,
            started.elapsed().as_millis() as u64,
            outcome,
        );
        let mut resp = Response::builder()
            .status(status)
            .body(full_body(Bytes::new()))
            .unwrap();
        *resp.headers_mut() = resp_headers;
        return Ok(resp);
    }

    let encoding = match parse_content_encoding(
        resp_headers
            .get_all(CONTENT_ENCODING)
            .iter()
            .map(|v| v.as_bytes()),
    ) {
        Ok(enc) => enc,
        Err(e) => {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::DecodeRefused,
            );
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "response_encoding_refused",
                &e.to_string(),
            ));
        }
    };

    let redact_fields = ctx.session.redact_fields_for_host(&ctx.connect_host);
    let redaction_mode = redact_fields
        .as_ref()
        .map(|_| classify_redaction_mode(&resp_headers));

    // Fail-closed, slot- and byte-budget-bounded JSON document redaction path for
    // JSON, JSONP, text, XML, or untyped responses on redaction-required hosts.
    if let Some(ref redact_list) = redact_fields
        && redaction_mode == Some(RedactionMode::SingleJsonDocument)
    {
        let json_permit_res =
            match Arc::clone(&ctx.shared.json_redact_semaphore).try_acquire_owned() {
                Ok(p) => Ok(p),
                Err(_) => {
                    let sem = Arc::clone(&ctx.shared.json_redact_semaphore);
                    tokio::select! {
                        biased;
                        _ = wait_revoked(&mut revoke_rx) => {
                            return Ok(json_error_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "session_revoked",
                                "broker session revoked",
                            ));
                        }
                        res = timeout(JSON_REDACT_WAIT_TIMEOUT, sem.acquire_owned()) => {
                            match res {
                                Ok(Ok(p)) => Ok(p),
                                _ => Err(()),
                            }
                        }
                    }
                }
            };
        let Ok(json_permit) = json_permit_res else {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::DecodeRefused,
            );
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "json_redaction_budget_exhausted",
                "concurrent JSON redaction budget exhausted",
            ));
        };
        let initial_byte_permit =
            match Arc::clone(&ctx.shared.json_redact_byte_budget).try_acquire_owned() {
                Ok(p) => Ok(p),
                Err(_) => {
                    let sem = Arc::clone(&ctx.shared.json_redact_byte_budget);
                    tokio::select! {
                        biased;
                        _ = wait_revoked(&mut revoke_rx) => {
                            return Ok(json_error_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "session_revoked",
                                "broker session revoked",
                            ));
                        }
                        res = timeout(JSON_REDACT_WAIT_TIMEOUT, sem.acquire_owned()) => {
                            match res {
                                Ok(Ok(p)) => Ok(p),
                                _ => Err(()),
                            }
                        }
                    }
                }
            };
        let Ok(first_unit) = initial_byte_permit else {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::DecodeRefused,
            );
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "json_redaction_budget_exhausted",
                "JSON redaction memory budget exhausted",
            ));
        };
        let mut held_byte_permit = first_unit;
        let mut reserved_units: usize = 1;

        let json_caps = DecodeCaps {
            max_decoded_bytes: MAX_JSON_REDACT_BYTES as u64,
            max_expansion_ratio: ctx.shared.config.decode_caps.max_expansion_ratio,
        };
        let mut decoder =
            match ResponseDecoder::new(encoding, &ctx.shared.config.decoder_budget, json_caps) {
                Ok(d) => d,
                Err(e) => {
                    ctx.session.log.record_request(
                        primary_binding_key,
                        &ctx.connect_host,
                        method.as_str(),
                        &sub_outcome.canonical_path,
                        Some(502),
                        0,
                        started.elapsed().as_millis() as u64,
                        SessionOutcome::DecodeRefused,
                    );
                    return Ok(json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "decoder_budget_exhausted",
                        &e.to_string(),
                    ));
                }
            };

        let mut decoded_all = Vec::new();
        let mut trailers_opt: Option<HeaderMap> = None;
        let idle_timeout = ctx.shared.config.idle_timeout;
        loop {
            let next_frame = tokio::select! {
                biased;
                _ = wait_revoked(&mut revoke_rx) => {
                    return Ok(json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "session_revoked",
                        "broker session revoked",
                    ));
                }
                res = timeout(idle_timeout, up_body.frame()) => match res {
                    Ok(f) => f,
                    Err(_) => {
                        ctx.session.log.record_request(
                            primary_binding_key,
                            &ctx.connect_host,
                            method.as_str(),
                            &sub_outcome.canonical_path,
                            Some(502),
                            0,
                            started.elapsed().as_millis() as u64,
                            SessionOutcome::UpstreamError,
                        );
                        return Ok(json_error_response(
                            StatusCode::BAD_GATEWAY,
                            "upstream_body_timeout",
                            "upstream stalled while buffering response for JSON redaction",
                        ));
                    }
                },
            };
            match next_frame {
                Some(Ok(frame)) => {
                    ctx.touch_activity();
                    if let Some(data) = frame.data_ref() {
                        // Pre-check Identity chunks before extending `decoded_all` to avoid
                        // `Vec` doubling overshoot right before returning 502.
                        if encoding == ContentEncoding::Identity
                            && decoded_all.len().saturating_add(data.len()) > MAX_JSON_REDACT_BYTES
                        {
                            ctx.session.log.record_request(
                                primary_binding_key,
                                &ctx.connect_host,
                                method.as_str(),
                                &sub_outcome.canonical_path,
                                Some(502),
                                0,
                                started.elapsed().as_millis() as u64,
                                SessionOutcome::DecodeRefused,
                            );
                            return Ok(json_error_response(
                                StatusCode::BAD_GATEWAY,
                                "response_too_large_for_redaction",
                                "JSON response exceeded redaction size cap",
                            ));
                        }
                        if let Err(e) = decoder.push(data, &mut decoded_all) {
                            ctx.session.log.record_request(
                                primary_binding_key,
                                &ctx.connect_host,
                                method.as_str(),
                                &sub_outcome.canonical_path,
                                Some(502),
                                0,
                                started.elapsed().as_millis() as u64,
                                SessionOutcome::DecodeRefused,
                            );
                            return Ok(json_error_response(
                                StatusCode::BAD_GATEWAY,
                                "response_decode_failed",
                                &e.to_string(),
                            ));
                        }
                        if decoded_all.len() > MAX_JSON_REDACT_BYTES {
                            ctx.session.log.record_request(
                                primary_binding_key,
                                &ctx.connect_host,
                                method.as_str(),
                                &sub_outcome.canonical_path,
                                Some(502),
                                0,
                                started.elapsed().as_millis() as u64,
                                SessionOutcome::DecodeRefused,
                            );
                            return Ok(json_error_response(
                                StatusCode::BAD_GATEWAY,
                                "response_too_large_for_redaction",
                                "JSON response exceeded redaction size cap",
                            ));
                        }
                        let needed_units = decoded_all.len().div_ceil(JSON_REDACT_BYTE_UNIT).max(1);
                        if needed_units > reserved_units {
                            let extra =
                                u32::try_from(needed_units - reserved_units).unwrap_or(u32::MAX);
                            match Arc::clone(&ctx.shared.json_redact_byte_budget)
                                .try_acquire_many_owned(extra)
                            {
                                Ok(p) => {
                                    held_byte_permit.merge(p);
                                    reserved_units = needed_units;
                                }
                                Err(_) => {
                                    ctx.session.log.record_request(
                                        primary_binding_key,
                                        &ctx.connect_host,
                                        method.as_str(),
                                        &sub_outcome.canonical_path,
                                        Some(502),
                                        0,
                                        started.elapsed().as_millis() as u64,
                                        SessionOutcome::DecodeRefused,
                                    );
                                    return Ok(json_error_response(
                                        StatusCode::BAD_GATEWAY,
                                        "json_redaction_budget_exhausted",
                                        "JSON redaction memory budget exhausted",
                                    ));
                                }
                            }
                        }
                    } else if let Ok(mut tr) = frame.into_trailers() {
                        scrubber.scrub_headers(&mut tr);
                        trailers_opt = Some(tr);
                    }
                }
                Some(Err(e)) => {
                    ctx.session.log.record_request(
                        primary_binding_key,
                        &ctx.connect_host,
                        method.as_str(),
                        &sub_outcome.canonical_path,
                        Some(502),
                        0,
                        started.elapsed().as_millis() as u64,
                        SessionOutcome::UpstreamError,
                    );
                    return Ok(json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream_body_error",
                        &e.to_string(),
                    ));
                }
                None => break,
            }
        }
        if let Err(e) = decoder.finish(&mut decoded_all) {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::DecodeRefused,
            );
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "response_decode_failed",
                &e.to_string(),
            ));
        }
        if decoded_all.len() > MAX_JSON_REDACT_BYTES {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::DecodeRefused,
            );
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "response_too_large_for_redaction",
                "JSON response exceeded redaction size cap",
            ));
        }
        if let Some(sender) = return_h1
            && !sender.is_closed()
        {
            *ctx.upstream_h1.lock() = Some(sender);
        }

        // Scrub without allocating on clean bodies; drop `decoded_all` early when replaced.
        let scrubbed_buf = match scrubber.scrub_slice_cow(&decoded_all) {
            (Cow::Borrowed(_), _) => decoded_all,
            (Cow::Owned(owned), _) => {
                drop(decoded_all);
                owned
            }
        };

        let redact_res = if scrubbed_buf.len() >= JSON_REDACT_BLOCKING_THRESHOLD {
            let fields = Arc::clone(redact_list);
            tokio::task::spawn_blocking(move || {
                // Keep permits owned on the blocking thread so client disconnect
                // cancellation cannot free the budget while DOM parsing is still live.
                let _hold = (json_permit, held_byte_permit);
                fields
                    .redact(&scrubbed_buf)
                    .map(|opt| opt.unwrap_or(scrubbed_buf))
            })
            .await
            .unwrap_or(Err(JsonRedactError::SerializeFailed))
        } else {
            let res = redact_list
                .redact(&scrubbed_buf)
                .map(|opt| opt.unwrap_or(scrubbed_buf));
            drop((json_permit, held_byte_permit));
            res
        };

        let final_bytes = match redact_res {
            Ok(bytes) => bytes,
            Err(JsonRedactError::InvalidJson | JsonRedactError::SerializeFailed) => {
                // Fail closed when a redaction-required JSON response cannot be parsed.
                ctx.session.log.record_request(
                    primary_binding_key,
                    &ctx.connect_host,
                    method.as_str(),
                    &sub_outcome.canonical_path,
                    Some(502),
                    0,
                    started.elapsed().as_millis() as u64,
                    SessionOutcome::DecodeRefused,
                );
                return Ok(json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "response_redaction_failed",
                    "JSON response could not be parsed for mandatory field redaction",
                ));
            }
        };

        resp_headers.remove(CONTENT_ENCODING);
        resp_headers.remove(CONTENT_LENGTH);
        weaken_strong_etag(&mut resp_headers);

        let mut initial = VecDeque::with_capacity(2);
        if !final_bytes.is_empty() {
            initial.push_back(Frame::data(Bytes::from(final_bytes)));
        }
        let body = ScrubbedResponseBody {
            initial_frames: initial,
            up_body: None,
            decoder: None,
            stream_scrubber: scrubber.stream(),
            line_redactor: None,
            scrubber,
            deferred_trailers: trailers_opt,
            decode_buf: Vec::new(),
            total_bytes: 0,
            finished: true,
            log_ctx: Some(ResponseLogCtx {
                ctx: Arc::clone(&ctx),
                binding_key: primary_binding_key,
                method: method.to_string(),
                canonical_path: sub_outcome.canonical_path,
                status: status.as_u16(),
                started,
                outcome,
            }),
            stream_rejection,
            _in_flight: in_flight,
            return_h1: None,
            revoke_rx,
        };
        let mut resp = Response::builder()
            .status(status)
            .body(body.boxed())
            .unwrap();
        *resp.headers_mut() = resp_headers;
        return Ok(resp);
    }

    let mut line_redactor = match (redact_fields, redaction_mode) {
        (Some(fields), Some(RedactionMode::StreamingNdjson)) => {
            Some(StreamLineRedactor::new(StreamLineMode::Ndjson, fields))
        }
        (Some(fields), Some(RedactionMode::StreamingSse)) => {
            Some(StreamLineRedactor::new(StreamLineMode::Sse, fields))
        }
        (Some(fields), Some(RedactionMode::BinaryByteScrub)) => {
            Some(StreamLineRedactor::new(StreamLineMode::BinaryGuard, fields))
        }
        _ => None,
    };

    let mut decoder = match ResponseDecoder::new(
        encoding,
        &ctx.shared.config.decoder_budget,
        ctx.shared.config.decode_caps,
    ) {
        Ok(d) => d,
        Err(e) => {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                method.as_str(),
                &sub_outcome.canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::DecodeRefused,
            );
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "decoder_budget_exhausted",
                &e.to_string(),
            ));
        }
    };

    // Decode first non-empty compressed chunk BEFORE sending response headers so
    // brotli lgwin > 22, zstd window > 23, corrupt streams, or cap breaches return 502.
    let mut stream_scrubber = scrubber.stream();
    let mut initial_frames: VecDeque<Frame<Bytes>> = VecDeque::new();
    let mut deferred_trailers: Option<HeaderMap> = None;
    let mut upstream_eof = false;

    if encoding != ContentEncoding::Identity {
        let mut decoded_first = Vec::new();
        loop {
            let next_frame = tokio::select! {
                biased;
                _ = wait_revoked(&mut revoke_rx) => {
                    return Ok(json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "session_revoked",
                        "broker session revoked",
                    ));
                }
                f = up_body.frame() => f,
            };
            match next_frame {
                Some(Ok(frame)) => {
                    ctx.touch_activity();
                    if let Some(data) = frame.data_ref() {
                        if data.is_empty() {
                            continue;
                        }
                        if let Err(e) = decoder.push(data, &mut decoded_first) {
                            ctx.session.log.record_request(
                                primary_binding_key,
                                &ctx.connect_host,
                                method.as_str(),
                                &sub_outcome.canonical_path,
                                Some(502),
                                0,
                                started.elapsed().as_millis() as u64,
                                SessionOutcome::DecodeRefused,
                            );
                            return Ok(json_error_response(
                                StatusCode::BAD_GATEWAY,
                                "response_decode_failed",
                                &e.to_string(),
                            ));
                        }
                        if !decoded_first.is_empty() {
                            let mut scrubbed_out = Vec::with_capacity(decoded_first.len());
                            stream_scrubber.push(&decoded_first, &mut scrubbed_out);
                            if !scrubbed_out.is_empty() {
                                if let Some(ref mut lr) = line_redactor {
                                    let mut redacted_out = Vec::with_capacity(scrubbed_out.len());
                                    if let Err(e) = lr.push(&scrubbed_out, &mut redacted_out) {
                                        ctx.session.log.record_request(
                                            primary_binding_key,
                                            &ctx.connect_host,
                                            method.as_str(),
                                            &sub_outcome.canonical_path,
                                            Some(502),
                                            0,
                                            started.elapsed().as_millis() as u64,
                                            SessionOutcome::DecodeRefused,
                                        );
                                        return Ok(json_error_response(
                                            StatusCode::BAD_GATEWAY,
                                            "response_redaction_failed",
                                            &e.to_string(),
                                        ));
                                    }
                                    if !redacted_out.is_empty() {
                                        initial_frames
                                            .push_back(Frame::data(Bytes::from(redacted_out)));
                                    }
                                } else {
                                    initial_frames
                                        .push_back(Frame::data(Bytes::from(scrubbed_out)));
                                }
                            }
                            break;
                        }
                    } else if let Ok(mut tr) = frame.into_trailers() {
                        scrubber.scrub_headers(&mut tr);
                        deferred_trailers = Some(tr);
                    }
                }
                Some(Err(e)) => {
                    return Ok(json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream_body_error",
                        &e.to_string(),
                    ));
                }
                None => {
                    upstream_eof = true;
                    break;
                }
            }
        }
        if upstream_eof {
            let mut tail_decoded = Vec::new();
            if let Err(e) = decoder.finish(&mut tail_decoded) {
                ctx.session.log.record_request(
                    primary_binding_key,
                    &ctx.connect_host,
                    method.as_str(),
                    &sub_outcome.canonical_path,
                    Some(502),
                    0,
                    started.elapsed().as_millis() as u64,
                    SessionOutcome::DecodeRefused,
                );
                return Ok(json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "response_decode_failed",
                    &e.to_string(),
                ));
            }
            let mut scrubbed_out = Vec::new();
            if !tail_decoded.is_empty() {
                stream_scrubber.push(&tail_decoded, &mut scrubbed_out);
            }
            stream_scrubber.finish(&mut scrubbed_out);
            if let Some(ref mut lr) = line_redactor {
                let mut redacted_out = Vec::new();
                if !scrubbed_out.is_empty()
                    && let Err(e) = lr.push(&scrubbed_out, &mut redacted_out)
                {
                    ctx.session.log.record_request(
                        primary_binding_key,
                        &ctx.connect_host,
                        method.as_str(),
                        &sub_outcome.canonical_path,
                        Some(502),
                        0,
                        started.elapsed().as_millis() as u64,
                        SessionOutcome::DecodeRefused,
                    );
                    return Ok(json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "response_redaction_failed",
                        &e.to_string(),
                    ));
                }
                if let Err(e) = lr.finish(&mut redacted_out) {
                    ctx.session.log.record_request(
                        primary_binding_key,
                        &ctx.connect_host,
                        method.as_str(),
                        &sub_outcome.canonical_path,
                        Some(502),
                        0,
                        started.elapsed().as_millis() as u64,
                        SessionOutcome::DecodeRefused,
                    );
                    return Ok(json_error_response(
                        StatusCode::BAD_GATEWAY,
                        "response_redaction_failed",
                        &e.to_string(),
                    ));
                }
                if !redacted_out.is_empty() {
                    initial_frames.push_back(Frame::data(Bytes::from(redacted_out)));
                }
            } else if !scrubbed_out.is_empty() {
                initial_frames.push_back(Frame::data(Bytes::from(scrubbed_out)));
            }
            decoder = ResponseDecoder::new(
                ContentEncoding::Identity,
                &ctx.shared.config.decoder_budget,
                ctx.shared.config.decode_caps,
            )
            .expect("identity decoder never fails");
        }
    }

    if encoding != ContentEncoding::Identity || !scrubber.is_empty() || line_redactor.is_some() {
        resp_headers.remove(CONTENT_ENCODING);
        resp_headers.remove(CONTENT_LENGTH);
        weaken_strong_etag(&mut resp_headers);
    }

    let (body_up, body_dec, body_return_h1) = if upstream_eof {
        if let Some(sender) = return_h1
            && !sender.is_closed()
        {
            *ctx.upstream_h1.lock() = Some(sender);
        }
        (None, None, None)
    } else {
        (
            Some(up_body),
            Some(decoder),
            return_h1.map(|s| (Arc::clone(&ctx), s)),
        )
    };

    let body = ScrubbedResponseBody {
        initial_frames,
        up_body: body_up,
        decoder: body_dec,
        stream_scrubber,
        line_redactor,
        scrubber,
        deferred_trailers,
        decode_buf: Vec::new(),
        total_bytes: 0,
        finished: upstream_eof,
        log_ctx: Some(ResponseLogCtx {
            ctx: Arc::clone(&ctx),
            binding_key: primary_binding_key,
            method: method.to_string(),
            canonical_path: sub_outcome.canonical_path,
            status: status.as_u16(),
            started,
            outcome,
        }),
        stream_rejection,
        _in_flight: in_flight,
        return_h1: body_return_h1,
        revoke_rx,
    };

    let mut resp = Response::builder()
        .status(status)
        .body(body.boxed())
        .unwrap();
    *resp.headers_mut() = resp_headers;
    Ok(resp)
}

enum BodyPrepError {
    Rejected(RequestRejection),
    Revoked,
    ReadError(String),
}

async fn prepare_inspected_request_body(
    method: &Method,
    content_type: Option<&str>,
    has_substituted_keys: bool,
    mut body: Incoming,
    ctx: &Arc<BoundConnectionContext>,
    revoke_rx: &mut watch::Receiver<bool>,
) -> Result<
    (
        UpstreamReqBody,
        Option<Arc<Mutex<Option<RequestRejection>>>>,
    ),
    BodyPrepError,
> {
    // Skip body buffering completely when the body is guaranteed empty.
    if body.is_end_stream()
        || (matches!(*method, Method::GET | Method::HEAD) && body.size_hint().upper() == Some(0))
    {
        return Ok((UpstreamReqBody::Empty, None));
    }

    // Stream bidirectional gRPC requests immediately without 256 KiB pre-buffering
    // so full-duplex client/server message exchanges never deadlock.
    let is_grpc = content_type.is_some_and(|ct| {
        let mt = ct.split(';').next().unwrap_or("").trim();
        mt.eq_ignore_ascii_case("application/grpc")
            || mt
                .get(..17)
                .is_some_and(|p| p.eq_ignore_ascii_case("application/grpc+"))
    });
    if is_grpc {
        let max_len = ctx.session.standin_scanner.max_standin_len();
        let rejection = Arc::new(Mutex::new(None));
        return Ok((
            UpstreamReqBody::Streaming(Box::new(StreamingReqBody {
                prefix: None,
                inner: body,
                tail: Vec::with_capacity(max_len),
                seam_buf: Vec::with_capacity(max_len.saturating_mul(2)),
                form_scanner: None,
                mp_scanner: None,
                scanner: Arc::clone(&ctx.session.standin_scanner),
                bindings: Arc::clone(&ctx.session.bindings),
                connect_host: ctx.connect_host.clone(),
                rejection: Arc::clone(&rejection),
                ctx: Arc::clone(ctx),
            })),
            Some(rejection),
        ));
    }

    let mut prefix = Vec::new();
    let mut eof = false;
    let idle_timeout = ctx.shared.config.idle_timeout;

    while prefix.len() < MAX_INSPECT_REQ_BODY_BYTES {
        let next = tokio::select! {
            biased;
            _ = wait_revoked(revoke_rx) => return Err(BodyPrepError::Revoked),
            res = timeout(idle_timeout, body.frame()) => match res {
                Ok(f) => f,
                Err(_) => return Err(BodyPrepError::ReadError("request body read timed out".to_owned())),
            },
        };
        match next {
            Some(Ok(frame)) => {
                ctx.touch_activity();
                if let Some(data) = frame.data_ref() {
                    prefix.extend_from_slice(data);
                }
            }
            Some(Err(e)) => return Err(BodyPrepError::ReadError(e.to_string())),
            None => {
                eof = true;
                break;
            }
        }
    }

    ctx.session
        .standin_scanner
        .check_bytes(&prefix, &ctx.connect_host, &ctx.session.bindings)
        .map_err(BodyPrepError::Rejected)?;

    let mut form_scanner = None;
    let mut mp_scanner = None;
    if has_substituted_keys && content_type_may_carry_method_override(content_type) {
        let mt = extract_media_type(content_type);
        let check_form =
            mt.is_empty() || mt.eq_ignore_ascii_case("application/x-www-form-urlencoded");
        let check_mp = mt.is_empty() || is_multipart_media_type(mt);
        let mut override_hit = false;
        if check_form {
            let mut fs = FormOverrideScanner::new();
            override_hit |= fs.push(&prefix) || (eof && fs.finish());
            if !eof {
                form_scanner = Some(fs);
            }
        }
        if !override_hit && check_mp {
            let mut ms = MultipartOverrideScanner::new();
            override_hit |= ms.push(&prefix) || (eof && ms.finish());
            if !eof {
                mp_scanner = Some(ms);
            }
        }
        if override_hit {
            return Err(BodyPrepError::Rejected(RequestRejection::new(
                StatusCode::BAD_REQUEST,
                "credential_method_override_refused",
                "_method form parameter is refused on authenticated requests",
                None,
            )));
        }
    }

    if eof {
        if prefix.is_empty() {
            Ok((UpstreamReqBody::Empty, None))
        } else {
            Ok((UpstreamReqBody::Buffered(Some(Bytes::from(prefix))), None))
        }
    } else {
        let max_standin_len = ctx.session.standin_scanner.max_standin_len();
        let keep = max_standin_len.saturating_sub(1).min(prefix.len());
        let tail = prefix[prefix.len() - keep..].to_vec();
        let rejection = Arc::new(Mutex::new(None));
        Ok((
            UpstreamReqBody::Streaming(Box::new(StreamingReqBody {
                prefix: Some(Bytes::from(prefix)),
                inner: body,
                tail,
                seam_buf: Vec::with_capacity(max_standin_len.saturating_mul(2)),
                form_scanner,
                mp_scanner,
                scanner: Arc::clone(&ctx.session.standin_scanner),
                bindings: Arc::clone(&ctx.session.bindings),
                connect_host: ctx.connect_host.clone(),
                rejection: Arc::clone(&rejection),
                ctx: Arc::clone(ctx),
            })),
            Some(rejection),
        ))
    }
}

async fn handle_websocket_upgrade(
    mut req: Request<Incoming>,
    ctx: Arc<BoundConnectionContext>,
    canonical_path: String,
    primary_binding_key: Option<String>,
    started: Instant,
) -> Response<ProxyBody> {
    let client_sec_ws_key = match req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
    {
        Some(k) => k.to_owned(),
        None => {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                "GET",
                &canonical_path,
                Some(400),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::UpstreamError,
            );
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_websocket_upgrade",
                "missing Sec-WebSocket-Key",
            );
        }
    };

    let path_and_query = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
    let ws_url = format!(
        "wss://{}:{}{}",
        ctx.connect_host, ctx.connect_port, path_and_query
    );

    let mut up_ws_req = match tungstenite::client::IntoClientRequest::into_client_request(ws_url) {
        Ok(r) => r,
        Err(e) => {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                "GET",
                &canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::UpstreamError,
            );
            return json_error_response(
                StatusCode::BAD_GATEWAY,
                "upstream_ws_failed",
                &e.to_string(),
            );
        }
    };

    let extra_hop: Vec<String> = req
        .headers()
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // Strip Sec-WebSocket-Extensions (disables permessage-deflate), Accept-Encoding,
    // Range/If-Range, and all proxy/hop-by-hop headers before forwarding the upgrade.
    for (name, val) in req.headers() {
        let n = name.as_str();
        if n.eq_ignore_ascii_case("sec-websocket-extensions")
            || n.eq_ignore_ascii_case("sec-websocket-key")
            || n.eq_ignore_ascii_case("sec-websocket-version")
            || n.eq_ignore_ascii_case("connection")
            || n.eq_ignore_ascii_case("upgrade")
            || n.eq_ignore_ascii_case("host")
            || n.eq_ignore_ascii_case("proxy-authorization")
            || n.eq_ignore_ascii_case("proxy-authenticate")
            || n.eq_ignore_ascii_case("proxy-connection")
            || n.eq_ignore_ascii_case("keep-alive")
            || n.eq_ignore_ascii_case("transfer-encoding")
            || n.eq_ignore_ascii_case("te")
            || n.eq_ignore_ascii_case("accept-encoding")
            || n.eq_ignore_ascii_case("range")
            || n.eq_ignore_ascii_case("if-range")
            || extra_hop.iter().any(|h| h.eq_ignore_ascii_case(n))
        {
            continue;
        }
        up_ws_req.headers_mut().append(name.clone(), val.clone());
    }
    up_ws_req
        .headers_mut()
        .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    let (up_tls, _) = match dial_upstream_tls(&ctx, false).await {
        Ok(v) => v,
        Err(msg) => {
            ctx.session.log.record_request(
                primary_binding_key,
                &ctx.connect_host,
                "GET",
                &canonical_path,
                Some(502),
                0,
                started.elapsed().as_millis() as u64,
                SessionOutcome::UpstreamError,
            );
            return json_error_response(StatusCode::BAD_GATEWAY, "upstream_ws_failed", &msg);
        }
    };

    let ws_cfg = broker_ws_config();
    let (upstream_ws, up_ws_resp) =
        match tokio_tungstenite::client_async_with_config(up_ws_req, up_tls, Some(ws_cfg)).await {
            Ok(v) => v,
            Err(tungstenite::Error::Http(resp)) => {
                // Never forward raw upstream non-101 bodies or entity headers on a
                // failed WebSocket upgrade: they bypass content decoding and mandatory
                // JSON field redaction. Return only a safe synthesized JSON error.
                let raw_status = resp.status();
                let safe_status = if raw_status.is_client_error() || raw_status.is_server_error() {
                    raw_status
                } else {
                    StatusCode::BAD_GATEWAY
                };
                ctx.session.log.record_request(
                    primary_binding_key,
                    &ctx.connect_host,
                    "GET",
                    &canonical_path,
                    Some(safe_status.as_u16()),
                    0,
                    started.elapsed().as_millis() as u64,
                    SessionOutcome::UpstreamError,
                );
                return json_error_response(
                    safe_status,
                    "upstream_ws_rejected",
                    "upstream rejected WebSocket upgrade",
                );
            }
            Err(e) => {
                ctx.session.log.record_request(
                    primary_binding_key,
                    &ctx.connect_host,
                    "GET",
                    &canonical_path,
                    Some(502),
                    0,
                    started.elapsed().as_millis() as u64,
                    SessionOutcome::UpstreamError,
                );
                return json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream_ws_failed",
                    &e.to_string(),
                );
            }
        };

    let scrubber = ctx.session.current_scrubber();
    let accept_key = tungstenite::handshake::derive_accept_key(client_sec_ws_key.as_bytes());
    let selected_protocol = up_ws_resp.headers().get("sec-websocket-protocol").map(|v| {
        let (cow, _) = scrubber.scrub_slice_cow(v.as_bytes());
        HeaderValue::from_bytes(cow.as_ref())
            .unwrap_or_else(|_| HeaderValue::from_static("[redacted]"))
    });
    let on_upgrade = hyper::upgrade::on(&mut req);
    let transferred_permits = ctx.permits.lock().take();

    let relay_ctx = Arc::clone(&ctx);
    let relay_path = canonical_path.clone();
    let relay_binding_key = primary_binding_key;
    let session = Arc::clone(&ctx.session);
    let spawned = spawn_tracked_session_task(&session, async move {
        let _permits = transferred_permits;
        let Ok(upgraded) = on_upgrade.await else {
            return;
        };
        let client_io = TokioIo::new(upgraded);
        let client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            client_io,
            tungstenite::protocol::Role::Server,
            Some(ws_cfg),
        )
        .await;
        let scrubber = relay_ctx.session.current_scrubber();
        let revoke_rx = relay_ctx.session.revoke_tx.subscribe();
        let stats = relay_websocket(
            client_ws,
            upstream_ws,
            relay_ctx.connect_host.clone(),
            relay_path.clone(),
            Arc::clone(&relay_ctx.session.bindings),
            scrubber,
            relay_ctx.shared.config.idle_timeout,
            revoke_rx,
        )
        .await;
        relay_ctx.session.log.record_request(
            relay_binding_key,
            &relay_ctx.connect_host,
            "GET",
            &relay_path,
            Some(101),
            stats.bytes_to_client,
            started.elapsed().as_millis() as u64,
            SessionOutcome::Websocket,
        );
    });
    if !spawned {
        return json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "session_revoked",
            "broker session revoked",
        );
    }

    let mut resp = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header("sec-websocket-accept", accept_key);
    if let Some(proto) = selected_protocol {
        resp = resp.header("sec-websocket-protocol", proto);
    }
    resp.body(full_body(Bytes::new())).unwrap()
}

fn is_websocket_upgrade_request(headers: &HeaderMap) -> bool {
    let has_upgrade = headers
        .get_all(UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.eq_ignore_ascii_case("websocket"));
    let has_conn = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    has_upgrade && has_conn
}

fn sanitize_request_headers(headers: &mut HeaderMap, connect_host: &str, connect_port: u16) {
    let keep_te_trailers = headers
        .get_all(TE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| {
            s.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
        });

    let extra_hop: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "te")
        .collect();

    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "transfer-encoding",
        "upgrade",
        "te",
        "range",
        "if-range",
    ] {
        headers.remove(name);
    }
    for name in extra_hop {
        if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(hn);
        }
    }
    if keep_te_trailers {
        headers.insert(TE, HeaderValue::from_static("trailers"));
    }

    // Rewrite Accept-Encoding to `gzip, deflate`, and force uncompressed gRPC
    // messages so gRPC payloads are always scannable by the response scrubber.
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));
    if headers.contains_key("grpc-accept-encoding") {
        headers.insert(
            HeaderName::from_static("grpc-accept-encoding"),
            HeaderValue::from_static("identity"),
        );
    }

    let host_val = if connect_port == 443 {
        connect_host.to_owned()
    } else {
        format!("{connect_host}:{connect_port}")
    };
    if let Ok(hv) = HeaderValue::from_str(&host_val) {
        headers.insert(HOST, hv);
    }
}

fn strip_hop_by_hop_response_headers(headers: &mut HeaderMap) {
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

fn weaken_strong_etag(headers: &mut HeaderMap) {
    let Some(val) = headers.get(ETAG).and_then(|v| v.to_str().ok()) else {
        return;
    };
    let trimmed = val.trim();
    if trimmed.starts_with('"') && !trimmed.starts_with("W/") {
        let weak = format!("W/{trimmed}");
        if let Ok(hv) = HeaderValue::from_str(&weak) {
            headers.insert(ETAG, hv);
        }
    }
}

fn rejection_to_outcome(rej: &RequestRejection) -> SessionOutcome {
    match rej.code {
        "credential_endpoint_mismatch" => SessionOutcome::EndpointMismatch,
        "credential_placement_mismatch" => SessionOutcome::PlacementMismatch,
        "credential_path_mismatch" => SessionOutcome::PathMismatch,
        "credential_path_rejected" => SessionOutcome::PathRejected,
        "credential_method_override_refused" => SessionOutcome::MethodOverrideRefused,
        "misdirected_request" => SessionOutcome::Misdirected,
        "credential_unusable" => SessionOutcome::CredentialUnusable,
        _ => SessionOutcome::PathMismatch,
    }
}

async fn dial_upstream_tls(
    ctx: &BoundConnectionContext,
    allow_h2: bool,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, bool), String> {
    let tcp = {
        let mut pre = ctx.pre_dialed_chain.lock().await;
        if let Some(s) = pre.take() {
            s
        } else {
            drop(pre);
            let effective_chain = ctx.session.chained_proxy.as_ref().or(ctx
                .shared
                .config
                .chained_proxy
                .as_ref());
            dial_upstream_tcp(
                &ctx.connect_host,
                ctx.connect_port,
                &ctx.shared,
                effective_chain,
                None,
            )
            .await
            .map_err(|e| match e {
                DialFailure::ChainedStatusRelayed => "chained proxy refused CONNECT".to_owned(),
                DialFailure::Error(_, m) => m,
            })?
        }
    };
    let tls_cfg = ctx
        .session
        .upstream_tls_for_host(&ctx.connect_host, allow_h2);
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(normalize_host(&ctx.connect_host))
        .map_err(|_| format!("invalid upstream TLS server name {:?}", ctx.connect_host))?;
    let mut tls = timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "upstream TLS handshake timed out".to_owned())?
        .map_err(|e| format!("upstream TLS handshake failed: {e}"))?;
    tls.get_mut()
        .1
        .set_buffer_limit(Some(RUSTLS_BUFFER_LIMIT_BYTES));
    let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    Ok((tls, is_h2))
}

async fn forward_upstream_request(
    ctx: &Arc<BoundConnectionContext>,
    method: &Method,
    path_and_query: &str,
    up_headers: HeaderMap,
    body: UpstreamReqBody,
) -> Result<
    (
        Response<Incoming>,
        Option<hyper::client::conn::http1::SendRequest<UpstreamReqBody>>,
    ),
    (&'static str, String),
> {
    // 1. Fast check for an already-open multiplexed H2 sender.
    let cached_h2 = ctx.upstream_h2.lock().clone();
    if let Some(mut sender) = cached_h2 {
        if sender.ready().await.is_ok() {
            let req = build_upstream_req(
                method,
                path_and_query,
                &ctx.connect_host,
                ctx.connect_port,
                true,
                up_headers,
                body,
            )?;
            let resp = sender
                .send_request(req)
                .await
                .map_err(classify_upstream_hyper_error)?;
            return Ok((resp, None));
        }
        let mut slot = ctx.upstream_h2.lock();
        if slot.as_ref().is_some_and(|s| s.is_closed()) {
            *slot = None;
        }
    }

    // 2. Try an idle H1 keep-alive sender (only returned to pool after its
    //    previous response body has fully finished draining!).
    let taken_h1 = ctx.upstream_h1.lock().take();
    if let Some(mut sender) = taken_h1
        && sender.ready().await.is_ok()
    {
        let req = build_upstream_req(
            method,
            path_and_query,
            &ctx.connect_host,
            ctx.connect_port,
            false,
            up_headers,
            body,
        )?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(classify_upstream_hyper_error)?;
        return Ok((resp, Some(sender)));
    }

    // 3. Coalesce concurrent cold upstream dials via `h2_dial_lock` so K
    //    concurrent H2 client streams share a single upstream TLS+H2 dial.
    let _dial_guard = ctx.h2_dial_lock.lock().await;
    let rechecked_h2 = ctx.upstream_h2.lock().clone();
    if let Some(mut sender) = rechecked_h2
        && sender.ready().await.is_ok()
    {
        drop(_dial_guard);
        let req = build_upstream_req(
            method,
            path_and_query,
            &ctx.connect_host,
            ctx.connect_port,
            true,
            up_headers,
            body,
        )?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(classify_upstream_hyper_error)?;
        return Ok((resp, None));
    }

    let (up_tls, up_h2) = dial_upstream_tls(ctx, true)
        .await
        .map_err(classify_upstream_tls_error)?;
    let io = TokioIo::new(up_tls);
    let mut revoke_rx = ctx.session.revoke_tx.subscribe();

    if up_h2 {
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder
            .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW);
        let (mut sender, conn) = builder
            .handshake(io)
            .await
            .map_err(classify_upstream_hyper_error)?;
        spawn_tracked_session_task(&ctx.session, async move {
            tokio::select! {
                biased;
                _ = wait_revoked(&mut revoke_rx) => {}
                _ = conn => {}
            }
        });
        *ctx.upstream_h2.lock() = Some(sender.clone());
        drop(_dial_guard);
        let req = build_upstream_req(
            method,
            path_and_query,
            &ctx.connect_host,
            ctx.connect_port,
            true,
            up_headers,
            body,
        )?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(classify_upstream_hyper_error)?;
        Ok((resp, None))
    } else {
        drop(_dial_guard);
        let mut builder = hyper::client::conn::http1::Builder::new();
        builder.max_buf_size(H1_MAX_BUF_SIZE);
        let (mut sender, conn) = builder
            .handshake(io)
            .await
            .map_err(classify_upstream_hyper_error)?;
        spawn_tracked_session_task(&ctx.session, async move {
            tokio::select! {
                biased;
                _ = wait_revoked(&mut revoke_rx) => {}
                _ = conn => {}
            }
        });
        let req = build_upstream_req(
            method,
            path_and_query,
            &ctx.connect_host,
            ctx.connect_port,
            false,
            up_headers,
            body,
        )?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(classify_upstream_hyper_error)?;
        Ok((resp, Some(sender)))
    }
}

fn build_upstream_req(
    method: &Method,
    path_and_query: &str,
    connect_host: &str,
    connect_port: u16,
    up_h2: bool,
    mut up_headers: HeaderMap,
    body: UpstreamReqBody,
) -> Result<Request<UpstreamReqBody>, (&'static str, String)> {
    let up_req_uri: Uri = if up_h2 {
        let authority = if connect_port == 443 {
            connect_host.to_owned()
        } else {
            format!("{connect_host}:{connect_port}")
        };
        format!("https://{authority}{path_and_query}")
            .parse()
            .map_err(|_| {
                (
                    "credential_path_rejected",
                    "invalid upstream URI".to_owned(),
                )
            })?
    } else {
        path_and_query.parse().map_err(|_| {
            (
                "credential_path_rejected",
                "invalid upstream URI".to_owned(),
            )
        })?
    };

    let mut builder = Request::builder().method(method.clone()).uri(up_req_uri);
    if up_h2 {
        builder = builder.version(Version::HTTP_2);
        up_headers.remove(HOST);
    } else {
        builder = builder.version(Version::HTTP_11);
    }
    let mut req = builder
        .body(body)
        .map_err(|e| ("upstream_request_failed", e.to_string()))?;
    *req.headers_mut() = up_headers;
    Ok(req)
}

fn classify_upstream_tls_error(msg: String) -> (&'static str, String) {
    let lc = msg.to_ascii_lowercase();
    if lc.contains("certificaterequired")
        || lc.contains("certificate required")
        || lc.contains("badcertificate")
        || lc.contains("handshakefailure")
    {
        (
            "upstream_mtls_required",
            format!(
                "upstream host requires a client certificate (mTLS) or rejected TLS handshake: {msg}"
            ),
        )
    } else {
        ("upstream_connect_failed", msg)
    }
}

fn classify_upstream_hyper_error(err: hyper::Error) -> (&'static str, String) {
    let msg = err.to_string();
    let lc = msg.to_ascii_lowercase();
    if lc.contains("certificaterequired") || lc.contains("certificate required") {
        (
            "upstream_mtls_required",
            format!("upstream host requires a client certificate (mTLS): {msg}"),
        )
    } else {
        ("upstream_request_failed", msg)
    }
}

enum DialFailure {
    ChainedStatusRelayed,
    Error(StatusCode, String),
}

async fn dial_upstream_tcp(
    host: &str,
    port: u16,
    shared: &ServerShared,
    chained_proxy: Option<&ChainedUpstreamProxy>,
    relay_status_to_client: Option<&mut TcpStream>,
) -> Result<TcpStream, DialFailure> {
    if let Some(chain) = chained_proxy {
        // Resolve chained proxy hostname and validate every resolved address
        // against LPM's own listener and broker port block before dialing.
        let clean_chain_host = chain
            .host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(chain.host.as_str());
        let resolved_addrs = timeout(
            UPSTREAM_DIAL_TIMEOUT,
            tokio::net::lookup_host((clean_chain_host, chain.port)),
        )
        .await
        .map_err(|_| {
            DialFailure::Error(
                StatusCode::BAD_GATEWAY,
                "chained upstream proxy DNS resolution timed out".to_owned(),
            )
        })?
        .map_err(|e| {
            DialFailure::Error(
                StatusCode::BAD_GATEWAY,
                format!("chained upstream proxy DNS resolution failed: {e}"),
            )
        })?;

        let mut valid_chain_addrs = Vec::new();
        for addr in resolved_addrs {
            if let Err(reason) = validate_resolved_chained_proxy_addr(addr, shared.listen_addr) {
                return Err(DialFailure::Error(StatusCode::FORBIDDEN, reason.to_owned()));
            }
            valid_chain_addrs.push(addr);
        }
        if valid_chain_addrs.is_empty() {
            return Err(DialFailure::Error(
                StatusCode::BAD_GATEWAY,
                "chained upstream proxy resolved to no addresses".to_owned(),
            ));
        }

        let mut stream_opt = None;
        let mut last_err = None;
        for addr in valid_chain_addrs {
            match timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    stream_opt = Some(s);
                    break;
                }
                Ok(Err(e)) => last_err = Some(e.to_string()),
                Err(_) => last_err = Some("chained upstream proxy connect timed out".to_owned()),
            }
        }
        let mut stream = stream_opt.ok_or_else(|| {
            DialFailure::Error(
                StatusCode::BAD_GATEWAY,
                last_err.unwrap_or_else(|| "chained upstream proxy connect failed".to_owned()),
            )
        })?;
        let _ = stream.set_nodelay(true);

        let authority = format_authority(host, port);
        let mut connect_req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(auth) = &chain.proxy_authorization {
            connect_req.push_str(&format!("Proxy-Authorization: {}\r\n", auth.as_str()));
        }
        connect_req.push_str("\r\n");
        stream
            .write_all(connect_req.as_bytes())
            .await
            .map_err(|e| {
                DialFailure::Error(
                    StatusCode::BAD_GATEWAY,
                    format!("failed writing chained CONNECT: {e}"),
                )
            })?;

        let mut resp_buf = Vec::with_capacity(512);
        let head_end = timeout(
            CONNECT_HEADER_TIMEOUT,
            read_http_head(&mut stream, &mut resp_buf),
        )
        .await
        .map_err(|_| {
            DialFailure::Error(
                StatusCode::BAD_GATEWAY,
                "chained proxy CONNECT response timed out".to_owned(),
            )
        })?
        .map_err(|e| {
            DialFailure::Error(
                StatusCode::BAD_GATEWAY,
                format!("chained proxy CONNECT response read failed: {e}"),
            )
        })?
        .ok_or_else(|| {
            DialFailure::Error(
                StatusCode::BAD_GATEWAY,
                "chained proxy closed during CONNECT".to_owned(),
            )
        })?;

        let mut headers_storage = [httparse::EMPTY_HEADER; 32];
        let mut resp = httparse::Response::new(&mut headers_storage);
        let code = match resp.parse(&resp_buf[..head_end]) {
            Ok(httparse::Status::Complete(_)) => resp.code.unwrap_or(502),
            _ => 502,
        };
        if !(200..300).contains(&code) {
            if let Some(client) = relay_status_to_client {
                let reason = resp.reason.unwrap_or("Bad Gateway");
                let mut extra_headers = Vec::new();
                for h in resp.headers.iter() {
                    if h.name.eq_ignore_ascii_case(PROXY_AUTHENTICATE.as_str())
                        && let Ok(v) = std::str::from_utf8(h.value)
                    {
                        extra_headers.push((PROXY_AUTHENTICATE.as_str(), v));
                    }
                }
                let _ = write_raw_status(
                    client,
                    code,
                    reason,
                    &extra_headers,
                    "upstream proxy refused CONNECT",
                )
                .await;
                return Err(DialFailure::ChainedStatusRelayed);
            }
            return Err(DialFailure::Error(
                StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY),
                format!("chained upstream proxy returned {code}"),
            ));
        }
        return Ok(stream);
    }

    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(override_fn) = &shared.config.upstream_dial_override
        && let Some(addr) = override_fn(host, port)
    {
        let stream = timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                DialFailure::Error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream connect timed out".to_owned(),
                )
            })?
            .map_err(|e| {
                DialFailure::Error(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream connect failed: {e}"),
                )
            })?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let clean_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let addrs = timeout(
        UPSTREAM_DIAL_TIMEOUT,
        tokio::net::lookup_host((clean_host, port)),
    )
    .await
    .map_err(|_| {
        DialFailure::Error(
            StatusCode::GATEWAY_TIMEOUT,
            "DNS resolution timed out".to_owned(),
        )
    })?
    .map_err(|e| {
        DialFailure::Error(
            StatusCode::BAD_GATEWAY,
            format!("DNS resolution failed: {e}"),
        )
    })?;

    let mut valid_addrs = Vec::new();
    for addr in addrs {
        if let Err(reason) = validate_resolved_connect_addr(addr, shared.listen_addr) {
            return Err(DialFailure::Error(StatusCode::FORBIDDEN, reason.to_owned()));
        }
        valid_addrs.push(addr);
    }
    if valid_addrs.is_empty() {
        return Err(DialFailure::Error(
            StatusCode::BAD_GATEWAY,
            "DNS resolution returned no addresses".to_owned(),
        ));
    }

    let mut last_err = None;
    for addr in valid_addrs {
        match timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(_) => last_err = Some("connect timed out".to_owned()),
        }
    }
    Err(DialFailure::Error(
        StatusCode::BAD_GATEWAY,
        last_err.unwrap_or_else(|| "upstream connect failed".to_owned()),
    ))
}

async fn peek_client_hello(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    revoke_rx: &watch::Receiver<bool>,
) -> Result<(Vec<u8>, Option<crate::client_hello::ParsedClientHello>), ()> {
    let mut tmp = [0u8; 2048];
    let mut rev = revoke_rx.clone();
    loop {
        match parse_client_hello(&buf) {
            ClientHelloParseResult::Parsed(ch) => return Ok((buf, Some(ch))),
            ClientHelloParseResult::NotClientHello => return Ok((buf, None)),
            ClientHelloParseResult::NeedMore => {
                if buf.len() >= MAX_CLIENT_HELLO_PEEK_BYTES {
                    return Ok((buf, None));
                }
                let n = tokio::select! {
                    biased;
                    _ = wait_revoked(&mut rev) => return Err(()),
                    res = timeout(TLS_HANDSHAKE_TIMEOUT, stream.read(&mut tmp)) => {
                        match res {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(()),
                            Ok(Ok(n)) => n,
                        }
                    }
                };
                buf.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

/// Bidirectional tunnel with an activity-resetting idle timeout and revoke handling.
async fn tunnel_bidirectional_idle<A, B>(
    a: A,
    b: B,
    idle_timeout: Duration,
    mut revoke_rx: watch::Receiver<bool>,
) -> u64
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let origin = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let mut tracked_a = ActivityIo {
        inner: a,
        origin,
        last_ms: Arc::clone(&last_activity_ms),
    };
    let mut tracked_b = ActivityIo {
        inner: b,
        origin,
        last_ms: Arc::clone(&last_activity_ms),
    };
    let copy_fut = tokio::io::copy_bidirectional(&mut tracked_a, &mut tracked_b);
    tokio::pin!(copy_fut);

    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    loop {
        let last = last_activity_ms.load(Ordering::Acquire);
        let now = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let remaining = idle_ms.saturating_sub(now.saturating_sub(last)).max(1);
        tokio::select! {
            biased;
            _ = wait_revoked(&mut revoke_rx) => return 0,
            res = &mut copy_fut => {
                return match res {
                    Ok((c2u, u2c)) => c2u.saturating_add(u2c),
                    Err(_) => 0,
                };
            }
            _ = tokio::time::sleep(Duration::from_millis(remaining)) => {
                let latest = last_activity_ms.load(Ordering::Acquire);
                let cur = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                if cur.saturating_sub(latest) >= idle_ms {
                    return 0;
                }
            }
        }
    }
}

struct ActivityIo<T> {
    inner: T,
    origin: Instant,
    last_ms: Arc<AtomicU64>,
}

impl<T> ActivityIo<T> {
    #[inline]
    fn touch(&self) {
        let ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Release);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn wait_revoked(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn read_http_head(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_header_end(buf) {
            return Ok(Some(pos));
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            return Ok(None);
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_connect_authority(target: &str) -> Option<(String, u16)> {
    if target.is_empty() || target.contains('/') || target.contains('@') {
        return None;
    }
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port_str = tail.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        Some((format!("[{host}]"), port))
    } else {
        let (host, port_str) = target.rsplit_once(':')?;
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        Some((host.to_owned(), port))
    }
}

fn format_authority(host: &str, port: u16) -> String {
    if host.starts_with('[') || !host.contains(':') {
        format!("{host}:{port}")
    } else {
        format!("[{host}]:{port}")
    }
}

async fn write_connect_ok(stream: &mut TcpStream) -> io::Result<()> {
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    stream.flush().await
}

async fn write_raw_status(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> io::Result<()> {
    let mut out = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(body);
    stream.write_all(out.as_bytes()).await?;
    stream.flush().await
}

/// AsyncRead/AsyncWrite wrapper that replays an already-peeked prefix before
/// reading from the underlying transport.
struct PrefixedIo<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
