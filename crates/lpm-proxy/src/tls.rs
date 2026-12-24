use super::*;

const TLS_CONNECTION_LIMIT: usize = 64;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Requests one HTTP/2 connection carries at once. A dev server serving
/// unbundled modules gets hundreds of requests per page, which HTTP/1.1
/// spreads over a browser's six connections per host.
const H2_MAX_CONCURRENT_STREAMS: u32 = 256;
/// How often an idle HTTP/2 connection is pinged, and how long the proxy
/// waits for the answer before closing it, so a vanished client doesn't
/// keep one of the connection slots.
const H2_KEEP_ALIVE: Duration = Duration::from_secs(20);
/// Offered in this order: a browser that speaks HTTP/2 takes it, and one that
/// opens a WebSocket opens an HTTP/1.1 connection for it, as the proxy
/// doesn't advertise WebSockets over HTTP/2.
const ALPN_PROTOCOLS: [&[u8]; 2] = [b"h2", b"http/1.1"];

#[derive(Clone, Default)]
pub(crate) struct TlsCertificateStore {
    keys_by_host: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
}

impl TlsCertificateStore {
    pub(crate) fn snapshot(&self) -> Result<HashMap<String, Arc<CertifiedKey>>, ProxyError> {
        self.keys_by_host
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| ProxyError::Tls("TLS certificate store lock is poisoned".to_string()))
    }

    pub(crate) fn replace(
        &self,
        keys_by_host: HashMap<String, Arc<CertifiedKey>>,
    ) -> Result<(), ProxyError> {
        let mut guard = self
            .keys_by_host
            .write()
            .map_err(|_| ProxyError::Tls("TLS certificate store lock is poisoned".to_string()))?;
        *guard = keys_by_host;
        Ok(())
    }

    pub(crate) fn get(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let host = canonical_host_cow(host).ok()?;
        self.keys_by_host.read().ok()?.get(host.as_ref()).cloned()
    }
}

#[derive(Clone)]
struct TlsCertResolver {
    store: TlsCertificateStore,
}

#[derive(Clone)]
struct FixedTlsCertResolver {
    key: Arc<CertifiedKey>,
}

struct LeaseBoundSigningKey {
    inner: Arc<dyn rustls::sign::SigningKey>,
    _lease: lpm_cert::RuntimeCertificateLease,
}

impl fmt::Debug for LeaseBoundSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LeaseBoundSigningKey")
            .finish_non_exhaustive()
    }
}

impl rustls::sign::SigningKey for LeaseBoundSigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        self.inner.choose_scheme(offered)
    }

    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.inner.algorithm()
    }
}

impl fmt::Debug for FixedTlsCertResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FixedTlsCertResolver")
            .finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for FixedTlsCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.key))
    }
}

impl fmt::Debug for TlsCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCertResolver").finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for TlsCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.store.get(client_hello.server_name()?)
    }
}

fn tls_server_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<rustls::ServerConfig, ProxyError> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| ProxyError::Tls(format!("select TLS protocol versions: {err}")))?
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    config.alpn_protocols = ALPN_PROTOCOLS
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    Ok(config)
}

pub(crate) async fn start_tls_proxy(
    registry: Arc<RwLock<RouteRegistry>>,
    cert_store: TlsCertificateStore,
    port: u16,
) -> Result<HttpProxyHandle, ProxyError> {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .map_err(|err| ProxyError::Tls(format_loopback_bind_error("TLS proxy", port, &err)))?;
    start_tls_proxy_on_listener(registry, cert_store, listener)
}

/// Terminate TLS on an already-bound listener and forward to a plain HTTP loopback target.
pub fn start_tls_frontend_on_listener<'fut>(
    listener: tokio::net::TcpListener,
    cert_path: &'fut Path,
    key_path: &'fut Path,
    upstream: lpm_common::LocalTarget,
) -> lpm_common::BoxFuture<'fut, Result<HttpProxyHandle, ProxyError>> {
    Box::pin(async move {
        let upstream = super::http::FrontendUpstream::new(upstream)?;
        let key = load_certified_key(cert_path, key_path)?;
        start_tls_frontend_with_key(listener, key, upstream).await
    })
}

async fn start_tls_frontend_with_key(
    listener: tokio::net::TcpListener,
    key: Arc<CertifiedKey>,
    upstream: super::http::FrontendUpstream,
) -> Result<HttpProxyHandle, ProxyError> {
    let addr = listener
        .local_addr()
        .map_err(|err| ProxyError::Tls(format!("read TLS frontend bind addr: {err}")))?;
    let server_config = tls_server_config(Arc::new(FixedTlsCertResolver { key }))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let state = Arc::new(
        HttpProxyState::for_upstream(upstream.clone(), "https").with_shutdown(shutdown_tx.clone()),
    );

    tokio::spawn(run_tls_listener(listener, acceptor, state, shutdown_rx));

    Ok(HttpProxyHandle {
        addr,
        shutdown: Some(shutdown_tx),
        upstream: Some(upstream),
    })
}

/// Terminate TLS with already verified in-memory PEM material.
pub fn start_tls_frontend_on_listener_with_pem<'fut>(
    listener: tokio::net::TcpListener,
    cert_pem: &'fut [u8],
    key_pem: &'fut [u8],
    upstream: lpm_common::LocalTarget,
) -> lpm_common::BoxFuture<'fut, Result<HttpProxyHandle, ProxyError>> {
    Box::pin(async move {
        let upstream = super::http::FrontendUpstream::new(upstream)?;
        let key = load_certified_key_bytes(cert_pem, key_pem, "project certificate")?;
        start_tls_frontend_with_key(listener, key, upstream).await
    })
}

/// Terminate TLS with verified PEM material and a shared upstream target.
pub fn start_tls_frontend_on_listener_with_pem_and_upstream<'fut>(
    listener: tokio::net::TcpListener,
    cert_pem: &'fut [u8],
    key_pem: &'fut [u8],
    upstream: super::http::FrontendUpstream,
) -> lpm_common::BoxFuture<'fut, Result<HttpProxyHandle, ProxyError>> {
    Box::pin(async move {
        let key = load_certified_key_bytes(cert_pem, key_pem, "project certificate")?;
        start_tls_frontend_with_key(listener, key, upstream).await
    })
}

fn start_tls_proxy_on_listener(
    registry: Arc<RwLock<RouteRegistry>>,
    cert_store: TlsCertificateStore,
    listener: tokio::net::TcpListener,
) -> Result<HttpProxyHandle, ProxyError> {
    let addr = listener
        .local_addr()
        .map_err(|err| ProxyError::Tls(format!("read TLS proxy bind addr: {err}")))?;
    let server_config = tls_server_config(Arc::new(TlsCertResolver { store: cert_store }))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let state = Arc::new(
        HttpProxyState::with_forwarded_proto(registry, "https").with_shutdown(shutdown_tx.clone()),
    );

    tokio::spawn(run_tls_listener(listener, acceptor, state, shutdown_rx));

    Ok(HttpProxyHandle {
        addr,
        shutdown: Some(shutdown_tx),
        upstream: None,
    })
}

async fn run_tls_listener(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    state: Arc<HttpProxyState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let capacity = Arc::new(tokio::sync::Semaphore::new(TLS_CONNECTION_LIMIT));
    let mut connections = tokio::task::JoinSet::new();
    let mut backoff = crate::tcp_forward::AcceptBackoff::new();

    loop {
        while connections.try_join_next().is_some() {}
        let permit = tokio::select! {
            biased;
            _ = super::http::wait_for_shutdown(&mut shutdown) => break,
            permit = Arc::clone(&capacity).acquire_owned() => {
                let Ok(permit) = permit else {
                    break;
                };
                permit
            }
        };
        let accepted = tokio::select! {
            biased;
            _ = super::http::wait_for_shutdown(&mut shutdown) => break,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => {
                backoff.reset();
                accepted
            }
            Err(_) => {
                drop(permit);
                tokio::select! {
                    biased;
                    _ = super::http::wait_for_shutdown(&mut shutdown) => break,
                    () = tokio::time::sleep(backoff.next_delay()) => continue,
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let state = state.clone();
        let mut connection_shutdown = shutdown.clone();
        connections.spawn(async move {
            let _permit = permit;
            tokio::select! {
                biased;
                _ = super::http::wait_for_shutdown(&mut connection_shutdown) => {}
                _ = serve_tls_http_connection(acceptor, stream, peer, state) => {}
            }
        });
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

async fn serve_tls_http_connection(
    acceptor: tokio_rustls::TlsAcceptor,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    state: Arc<HttpProxyState>,
) {
    let Ok(Ok(tls_stream)) =
        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
    else {
        return;
    };
    let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let forwarded_for = super::http::forwarded_for(peer);
    let service =
        hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let state = state.clone();
            let forwarded_for = forwarded_for.clone();
            async move {
                let request = request.map(axum::body::Body::new);
                let response = proxy_http_request_inner(state, request, forwarded_for)
                    .await
                    .unwrap_or_else(|response| response);
                Ok::<_, Infallible>(response)
            }
        });
    if negotiated_h2 {
        let mut builder =
            hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
        builder
            .timer(hyper_util::rt::TokioTimer::new())
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
            .max_header_list_size(u32::try_from(HTTP_HEAD_CAP_BYTES).unwrap_or(u32::MAX))
            .keep_alive_interval(Some(H2_KEEP_ALIVE))
            .keep_alive_timeout(H2_KEEP_ALIVE);
        let _ = builder.serve_connection(io, service).await;
        return;
    }
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(TLS_HTTP_HEADER_TIMEOUT)
        .max_buf_size(HTTP_HEAD_CAP_BYTES);
    let _ = builder.serve_connection(io, service).with_upgrades().await;
}

/// Loads every route's certificate from disk, as a daemon with no current
/// keys would.
#[cfg(all(test, unix, debug_assertions))]
pub(crate) fn refresh_tls_cert_store(
    cert_store: &TlsCertificateStore,
    routes: &[RouteStatus],
) -> Result<(), ProxyError> {
    cert_store.replace(certificate_map_for_routes(&HashMap::new(), routes)?)
}

fn hosts_by_project(routes: &[RouteStatus]) -> BTreeMap<PathBuf, Vec<String>> {
    let mut hosts_by_project = BTreeMap::<PathBuf, Vec<String>>::new();
    for route in routes {
        hosts_by_project
            .entry(route.project_dir.clone())
            .or_default()
            .push(route.host.clone());
    }
    for hosts in hosts_by_project.values_mut() {
        hosts.sort_unstable();
        hosts.dedup();
    }
    hosts_by_project
}

/// The certificate map for `routes`, keeping a project's current key when it
/// already serves every one of the project's hosts. Only a project that
/// gained a host reads its certificate files, so a route change neither
/// waits on every project's files nor fails because another project's files
/// moved, expired or were deleted. A project's restarted session releases
/// its hosts first, so it picks up a renewed certificate.
pub(crate) fn certificate_map_for_routes(
    current_keys: &HashMap<String, Arc<CertifiedKey>>,
    routes: &[RouteStatus],
) -> Result<HashMap<String, Arc<CertifiedKey>>, ProxyError> {
    let mut keys_by_host = HashMap::with_capacity(routes.len());
    for (project_dir, hosts) in hosts_by_project(routes) {
        let key = match served_by_one_key(current_keys, &hosts) {
            Some(key) => key,
            None => {
                let material = lpm_cert::load_project_https_material(&project_dir, &hosts)
                    .map_err(cert_error_to_tls)?;
                load_certified_key_bytes_with_lease(
                    &material.cert_pem,
                    &material.key_pem,
                    &project_dir.display().to_string(),
                    material.runtime_lease,
                )?
            }
        };
        for host in hosts {
            keys_by_host.insert(host, Arc::clone(&key));
        }
    }
    Ok(keys_by_host)
}

fn served_by_one_key(
    current_keys: &HashMap<String, Arc<CertifiedKey>>,
    hosts: &[String],
) -> Option<Arc<CertifiedKey>> {
    let (first, rest) = hosts.split_first()?;
    let key = current_keys.get(first)?;
    rest.iter()
        .all(|host| {
            current_keys
                .get(host)
                .is_some_and(|other| Arc::ptr_eq(key, other))
        })
        .then(|| Arc::clone(key))
}

pub(crate) async fn prepare_tls_certificates_if_enabled(
    tls_cert_store: Option<&TlsCertificateStore>,
    routes: &[Route],
) -> Result<(), ProxyError> {
    if tls_cert_store.is_some() {
        prepare_tls_certificates_for_routes(routes).await?;
    }
    Ok(())
}

async fn prepare_tls_certificates_for_routes(routes: &[Route]) -> Result<(), ProxyError> {
    let groups = group_tls_hosts_by_project(routes)?;
    tokio::task::spawn_blocking(move || prepare_tls_certificates_blocking(groups))
        .await
        .map_err(|err| ProxyError::Tls(format!("prepare TLS certificates: {err}")))?
}

fn group_tls_hosts_by_project(
    routes: &[Route],
) -> Result<BTreeMap<PathBuf, Vec<String>>, ProxyError> {
    if routes.is_empty() {
        return Err(ProxyError::EmptyRouteSet);
    }

    let mut groups: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    let mut seen = HashSet::with_capacity(routes.len());
    for route in routes {
        let host = canonical_host(&route.host)?;
        if !seen.insert(host.clone()) {
            return Err(ProxyError::DuplicateHostInRouteSet { host });
        }
        groups
            .entry(route.project_dir.clone())
            .or_default()
            .push(host);
    }

    for hosts in groups.values_mut() {
        hosts.sort_unstable();
        hosts.dedup();
    }
    Ok(groups)
}

fn prepare_tls_certificates_blocking(
    groups: BTreeMap<PathBuf, Vec<String>>,
) -> Result<(), ProxyError> {
    for (project_dir, hosts) in groups {
        if project_leaf_is_ready_for_hosts(&project_dir, &hosts).unwrap_or(false) {
            continue;
        }
        lpm_cert::ensure_https_with_consent(
            &project_dir,
            &hosts,
            lpm_cert::TrustStoreConsent::Decline,
        )
        .map_err(|err| {
            ProxyError::Tls(format!(
                "prepare project certificate for {}: {err}",
                project_dir.display()
            ))
        })?;
    }
    Ok(())
}

fn project_leaf_is_ready_for_hosts(
    project_dir: &Path,
    hosts: &[String],
) -> Result<bool, ProxyError> {
    let cert_dir = project_dir.join(".lpm").join("certs");
    let cert_path = cert_dir.join("cert.pem");
    let key_path = cert_dir.join("key.pem");
    if !cert_path.is_file() || !key_path.is_file() {
        return Ok(false);
    }
    if !lpm_cert::cert::project_cert_key_matches(&cert_path, &key_path)
        .map_err(cert_error_to_tls)?
    {
        return Ok(false);
    }
    let ca_path = lpm_cert::paths::ca_cert_path().map_err(cert_error_to_tls)?;
    if !ca_path.is_file() {
        return Ok(false);
    }
    Ok(lpm_cert::cert::validate_project_server_chain(&cert_path, &ca_path, hosts).is_ok())
}

fn cert_error_to_tls(err: lpm_common::LpmError) -> ProxyError {
    ProxyError::Tls(err.to_string())
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>, ProxyError> {
    let cert_pem =
        lpm_common::read_file_capped(cert_path, lpm_common::TLS_MATERIAL_FILE_SIZE_CAP_BYTES)
            .map_err(|err| ProxyError::Tls(format!("read {}: {err}", cert_path.display())))?;
    let key_pem =
        lpm_common::read_file_capped(key_path, lpm_common::TLS_MATERIAL_FILE_SIZE_CAP_BYTES)
            .map_err(|err| ProxyError::Tls(format!("read {}: {err}", key_path.display())))?;
    load_certified_key_bytes(&cert_pem, &key_pem, &cert_path.display().to_string())
}

fn load_certified_key_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
) -> Result<Arc<CertifiedKey>, ProxyError> {
    parse_certified_key_bytes(cert_pem, key_pem, label).map(Arc::new)
}

fn load_certified_key_bytes_with_lease(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
    runtime_lease: lpm_cert::RuntimeCertificateLease,
) -> Result<Arc<CertifiedKey>, ProxyError> {
    let mut certified_key = parse_certified_key_bytes(cert_pem, key_pem, label)?;
    certified_key.key = Arc::new(LeaseBoundSigningKey {
        inner: Arc::clone(&certified_key.key),
        _lease: runtime_lease,
    });
    Ok(Arc::new(certified_key))
}

fn parse_certified_key_bytes(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
) -> Result<CertifiedKey, ProxyError> {
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };

    let certs = pem::parse_many(cert_pem)
        .map_err(|err| ProxyError::Tls(format!("parse {label}: {err}")))?
        .into_iter()
        .filter(|pem| pem.tag() == "CERTIFICATE")
        .map(|pem| CertificateDer::from(pem.contents().to_vec()))
        .collect::<Vec<_>>();
    if certs.is_empty() {
        return Err(ProxyError::Tls(format!(
            "{} does not contain a certificate",
            label
        )));
    }
    let key = pem::parse_many(key_pem)
        .map_err(|err| ProxyError::Tls(format!("parse {label} private key: {err}")))?
        .into_iter()
        .find_map(|pem| match pem.tag() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                pem.contents().to_vec(),
            ))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
                pem.contents().to_vec(),
            ))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                pem.contents().to_vec(),
            ))),
            _ => None,
        })
        .ok_or_else(|| {
            ProxyError::Tls(format!(
                "{} does not contain a supported private key",
                label
            ))
        })?;

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified_key = CertifiedKey::from_der(certs, key, &provider)
        .map_err(|err| ProxyError::Tls(format!("load TLS keypair: {err}")))?;
    Ok(certified_key)
}

#[cfg(all(test, unix, debug_assertions))]
pub(crate) fn cert_covers_hostname(cert_path: &Path, host: &str) -> Result<bool, ProxyError> {
    let cert_pem =
        lpm_common::read_file_capped(cert_path, lpm_common::TLS_MATERIAL_FILE_SIZE_CAP_BYTES)
            .map_err(|err| ProxyError::Tls(format!("read {}: {err}", cert_path.display())))?;
    let pem = pem::parse(cert_pem)
        .map_err(|err| ProxyError::Tls(format!("parse {}: {err}", cert_path.display())))?;
    let (_, cert) = x509_parser::parse_x509_certificate(pem.contents())
        .map_err(|err| ProxyError::Tls(format!("parse X.509 {}: {err}", cert_path.display())))?;
    let Some(san) = cert.subject_alternative_name().ok().flatten() else {
        return Ok(false);
    };
    Ok(san.value.general_names.iter().any(|name| {
        matches!(
            name,
            x509_parser::extensions::GeneralName::DNSName(name)
                if name.eq_ignore_ascii_case(host)
        )
    }))
}

#[cfg(test)]
mod renewal_tests {
    use super::*;

    #[test]
    fn expired_project_certificate_is_not_ready_for_tls_publication() {
        let project = tempfile::tempdir().unwrap();
        let cert_dir = project.path().join(".lpm/certs");
        std::fs::create_dir_all(&cert_dir).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["app.localhost".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(cert_dir.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(cert_dir.join("key.pem"), key.serialize_pem()).unwrap();

        let ready = project_leaf_is_ready_for_hosts(project.path(), &["app.localhost".to_string()])
            .unwrap();

        assert!(!ready);
    }
}
