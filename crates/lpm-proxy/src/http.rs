use super::*;

const HTTP_CONNECTION_LIMIT: usize = 64;
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct FrontendUpstream {
    target: Arc<RwLock<lpm_common::LocalTarget>>,
    allowed_hosts: Arc<Vec<String>>,
}

impl FrontendUpstream {
    pub fn new(target: lpm_common::LocalTarget) -> Result<Self, ProxyError> {
        validate_frontend_upstream(&target)?;
        Ok(Self {
            target: Arc::new(RwLock::new(target)),
            allowed_hosts: Arc::new(Vec::new()),
        })
    }

    pub fn with_allowed_hosts(mut self, hosts: impl IntoIterator<Item = String>) -> Self {
        let mut normalized = Vec::new();
        for host in hosts {
            let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if !trimmed.is_empty() && !normalized.contains(&trimmed) {
                normalized.push(trimmed);
            }
        }
        self.allowed_hosts = Arc::new(normalized);
        self
    }

    fn allowed_hosts(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.allowed_hosts)
    }

    pub fn update(&self, target: lpm_common::LocalTarget) -> Result<(), ProxyError> {
        validate_frontend_upstream(&target)?;
        *self
            .target
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = target;
        Ok(())
    }

    fn current(&self) -> lpm_common::LocalTarget {
        self.target
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

#[derive(Clone)]
pub struct HttpProxyState {
    registry: Arc<RwLock<RouteRegistry>>,
    client: hyper_util::client::legacy::Client<
        hyper_util::client::legacy::connect::HttpConnector,
        axum::body::Body,
    >,
    forwarded_proto: &'static str,
    preserve_forwarded_headers: bool,
    fallback_upstream: Option<FrontendUpstream>,
    allowed_hosts: Arc<Vec<String>>,
    upstream_header_timeout: Duration,
    upgrade_capacity: Arc<tokio::sync::Semaphore>,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl HttpProxyState {
    pub fn new(registry: Arc<RwLock<RouteRegistry>>) -> Self {
        Self::with_forwarded_proto(registry, "http")
    }

    pub(crate) fn with_forwarded_proto(
        registry: Arc<RwLock<RouteRegistry>>,
        forwarded_proto: &'static str,
    ) -> Self {
        let mut connector = hyper_util::client::legacy::connect::HttpConnector::new();
        connector.set_connect_timeout(Some(UPSTREAM_CONNECT_TIMEOUT));
        connector.set_nodelay(true);
        let (shutdown, _) = tokio::sync::watch::channel(false);
        Self {
            registry,
            client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build(connector),
            forwarded_proto,
            preserve_forwarded_headers: false,
            fallback_upstream: None,
            allowed_hosts: Arc::new(Vec::new()),
            upstream_header_timeout: Duration::from_secs(10),
            upgrade_capacity: Arc::new(tokio::sync::Semaphore::new(64)),
            shutdown,
        }
    }

    pub(crate) fn for_upstream(upstream: FrontendUpstream, forwarded_proto: &'static str) -> Self {
        let mut state = Self::with_forwarded_proto(
            Arc::new(RwLock::new(RouteRegistry::new())),
            forwarded_proto,
        );
        state.allowed_hosts = upstream.allowed_hosts();
        state.fallback_upstream = Some(upstream);
        state
    }

    pub(crate) fn with_shutdown(mut self, shutdown: tokio::sync::watch::Sender<bool>) -> Self {
        self.shutdown = shutdown;
        self
    }

    pub(crate) fn with_preserve_forwarded_headers(mut self, preserve: bool) -> Self {
        self.preserve_forwarded_headers = preserve;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_limits(
        mut self,
        upstream_header_timeout: Duration,
        upgrades: usize,
    ) -> Self {
        self.upstream_header_timeout = upstream_header_timeout;
        self.upgrade_capacity = Arc::new(tokio::sync::Semaphore::new(upgrades));
        self
    }
}

#[derive(Clone)]
struct HttpRedirectState {
    registry: Arc<RwLock<RouteRegistry>>,
    https_port: u16,
}

#[derive(Clone)]
enum HttpFrontendState {
    Proxy(Arc<HttpProxyState>),
    Redirect(HttpRedirectState),
}

pub struct HttpProxyHandle {
    pub(crate) addr: SocketAddr,
    pub(crate) shutdown: Option<tokio::sync::watch::Sender<bool>>,
    pub(crate) upstream: Option<FrontendUpstream>,
}

impl HttpProxyHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn update_upstream(&self, upstream: lpm_common::LocalTarget) -> Result<(), ProxyError> {
        self.validate_upstream_update(&upstream)?;
        let target = self.upstream.as_ref().ok_or_else(|| {
            ProxyError::Http("proxy handle does not have a direct upstream".to_string())
        })?;
        target.update(upstream)
    }

    pub fn validate_upstream_update(
        &self,
        upstream: &lpm_common::LocalTarget,
    ) -> Result<(), ProxyError> {
        validate_frontend_upstream(upstream)?;
        self.upstream.as_ref().ok_or_else(|| {
            ProxyError::Http("proxy handle does not have a direct upstream".to_string())
        })?;
        Ok(())
    }

    pub fn shutdown(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
    }
}

impl Drop for HttpProxyHandle {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
    }
}

pub(crate) async fn wait_for_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

pub fn start_http_proxy(
    registry: Arc<RwLock<RouteRegistry>>,
    port: u16,
) -> lpm_common::BoxFuture<'static, Result<HttpProxyHandle, ProxyError>> {
    Box::pin(async move {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .map_err(|err| {
                ProxyError::Http(format_loopback_bind_error("HTTP proxy", port, &err))
            })?;
        start_http_proxy_on_listener(registry, listener)
    })
}

pub fn start_http_proxy_on_listener(
    registry: Arc<RwLock<RouteRegistry>>,
    listener: tokio::net::TcpListener,
) -> Result<HttpProxyHandle, ProxyError> {
    let addr = listener
        .local_addr()
        .map_err(|err| ProxyError::Http(format!("read HTTP proxy bind addr: {err}")))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let state = HttpProxyState::new(registry).with_shutdown(shutdown_tx.clone());

    tokio::spawn(run_http_listener(
        listener,
        HttpFrontendState::Proxy(Arc::new(state)),
        shutdown_rx,
    ));

    Ok(HttpProxyHandle {
        addr,
        shutdown: Some(shutdown_tx),
        upstream: None,
    })
}

/// Start an HTTP frontend on an already-bound listener for a verified loopback target.
pub fn start_http_frontend_on_listener(
    listener: tokio::net::TcpListener,
    upstream: lpm_common::LocalTarget,
) -> Result<HttpProxyHandle, ProxyError> {
    start_http_frontend_on_listener_with_upstream(listener, FrontendUpstream::new(upstream)?)
}

/// Start an internal loopback bridge on an already-bound listener behind LPM's
/// own local-domain proxy daemon. Preserves `X-Forwarded-Host`,
/// `X-Forwarded-Proto`, and `X-Forwarded-For` set by the outer proxy hop so
/// upstream frameworks (e.g. Next.js Server Actions) see the original public
/// host and scheme instead of the ephemeral bridge address.
pub fn start_http_bridge_on_listener(
    listener: tokio::net::TcpListener,
    upstream: lpm_common::LocalTarget,
) -> Result<HttpProxyHandle, ProxyError> {
    start_http_bridge_on_listener_with_allowed_hosts(listener, upstream, std::iter::empty())
}

/// Start an internal loopback bridge bound to a specific route host so inbound
/// `Host` and `X-Forwarded-Host` headers are restricted to loopback literals,
/// `localhost`/`*.localhost`, and the configured route host.
pub fn start_http_bridge_on_listener_for_host(
    listener: tokio::net::TcpListener,
    upstream: lpm_common::LocalTarget,
    host: &str,
) -> Result<HttpProxyHandle, ProxyError> {
    start_http_bridge_on_listener_with_allowed_hosts(
        listener,
        upstream,
        std::iter::once(host.to_string()),
    )
}

fn start_http_bridge_on_listener_with_allowed_hosts(
    listener: tokio::net::TcpListener,
    upstream: lpm_common::LocalTarget,
    allowed_hosts: impl IntoIterator<Item = String>,
) -> Result<HttpProxyHandle, ProxyError> {
    let upstream = FrontendUpstream::new(upstream)?.with_allowed_hosts(allowed_hosts);
    let addr = listener
        .local_addr()
        .map_err(|err| ProxyError::Http(format!("read HTTP bridge bind addr: {err}")))?;
    if !addr.ip().is_loopback() {
        return Err(ProxyError::Http(format!(
            "HTTP bridge listener must bind to a loopback address, got {addr}"
        )));
    }
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let state = HttpProxyState::for_upstream(upstream.clone(), "http")
        .with_preserve_forwarded_headers(true)
        .with_shutdown(shutdown_tx.clone());

    tokio::spawn(run_http_listener(
        listener,
        HttpFrontendState::Proxy(Arc::new(state)),
        shutdown_rx,
    ));

    Ok(HttpProxyHandle {
        addr,
        shutdown: Some(shutdown_tx),
        upstream: Some(upstream),
    })
}

pub fn start_http_frontend_on_listener_with_upstream(
    listener: tokio::net::TcpListener,
    upstream: FrontendUpstream,
) -> Result<HttpProxyHandle, ProxyError> {
    let addr = listener
        .local_addr()
        .map_err(|err| ProxyError::Http(format!("read HTTP frontend bind addr: {err}")))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let state =
        HttpProxyState::for_upstream(upstream.clone(), "http").with_shutdown(shutdown_tx.clone());

    tokio::spawn(run_http_listener(
        listener,
        HttpFrontendState::Proxy(Arc::new(state)),
        shutdown_rx,
    ));

    Ok(HttpProxyHandle {
        addr,
        shutdown: Some(shutdown_tx),
        upstream: Some(upstream),
    })
}

pub(crate) fn validate_frontend_upstream(
    upstream: &lpm_common::LocalTarget,
) -> Result<(), ProxyError> {
    if !upstream.is_loopback() {
        return Err(ProxyError::Http(format!(
            "dev frontend upstream must be loopback, got {}",
            upstream.authority()
        )));
    }
    if upstream.scheme != lpm_common::LocalScheme::Http {
        return Err(ProxyError::Http(format!(
            "dev frontend requires an HTTP upstream, got {}",
            upstream.url()
        )));
    }
    Ok(())
}

pub(crate) async fn start_http_redirect(
    registry: Arc<RwLock<RouteRegistry>>,
    port: u16,
    https_port: u16,
) -> Result<HttpProxyHandle, ProxyError> {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .map_err(|err| ProxyError::Http(format_loopback_bind_error("HTTP redirect", port, &err)))?;
    start_http_redirect_on_listener(registry, listener, https_port)
}

fn start_http_redirect_on_listener(
    registry: Arc<RwLock<RouteRegistry>>,
    listener: tokio::net::TcpListener,
    https_port: u16,
) -> Result<HttpProxyHandle, ProxyError> {
    let addr = listener
        .local_addr()
        .map_err(|err| ProxyError::Http(format!("read HTTP redirect bind addr: {err}")))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let state = HttpFrontendState::Redirect(HttpRedirectState {
        registry,
        https_port,
    });

    tokio::spawn(run_http_listener(listener, state, shutdown_rx));

    Ok(HttpProxyHandle {
        addr,
        shutdown: Some(shutdown_tx),
        upstream: None,
    })
}

async fn run_http_listener(
    listener: tokio::net::TcpListener,
    state: HttpFrontendState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let capacity = Arc::new(tokio::sync::Semaphore::new(HTTP_CONNECTION_LIMIT));
    let mut connections = tokio::task::JoinSet::new();
    let mut backoff = crate::tcp_forward::AcceptBackoff::new();

    loop {
        while connections.try_join_next().is_some() {}
        let permit = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
            permit = Arc::clone(&capacity).acquire_owned() => {
                let Ok(permit) = permit else {
                    break;
                };
                permit
            }
        };
        let accepted = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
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
                    _ = wait_for_shutdown(&mut shutdown) => break,
                    () = tokio::time::sleep(backoff.next_delay()) => continue,
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let state = state.clone();
        let mut connection_shutdown = shutdown.clone();
        connections.spawn(async move {
            let _permit = permit;
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut connection_shutdown) => {}
                _ = serve_http_connection(stream, peer, state) => {}
            }
        });
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

async fn serve_http_connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    state: HttpFrontendState,
) {
    let io = hyper_util::rt::TokioIo::new(stream);
    let forwarded_for = forwarded_for(peer);
    let service =
        hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let state = state.clone();
            let forwarded_for = forwarded_for.clone();
            async move {
                let request = request.map(axum::body::Body::new);
                let response = match state {
                    HttpFrontendState::Proxy(state) => {
                        proxy_http_request_inner(state, request, forwarded_for)
                            .await
                            .unwrap_or_else(|response| response)
                    }
                    HttpFrontendState::Redirect(state) => {
                        redirect_http_request_inner(state, request).await
                    }
                };
                Ok::<_, Infallible>(response)
            }
        });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HTTP_HEADER_TIMEOUT)
        .max_buf_size(HTTP_HEAD_CAP_BYTES);
    let _ = builder.serve_connection(io, service).with_upgrades().await;
}

pub(crate) fn format_loopback_bind_error(
    listener: &str,
    port: u16,
    err: &std::io::Error,
) -> String {
    let mut message = format!("bind {listener} on 127.0.0.1:{port}: {err}");
    if port != 0 && port < 1024 && err.kind() == std::io::ErrorKind::PermissionDenied {
        message.push_str(
            ". Binding ports below 1024 requires privileged bind rights on macOS/Linux. Use `lpm proxy install --privileged-ports` for persistent Unix 80/443 forwarding, or set `proxy.port` to a high port such as 9443 for foreground starts.",
        );
    }
    message
}

/// `target` with every byte outside ASCII percent-encoded. A `Location` is
/// an ASCII URI reference (RFC 9110 section 10.2.2), but a request target may
/// carry raw UTF-8, which browsers would have encoded the same way.
fn percent_encode_non_ascii(target: &str) -> std::borrow::Cow<'_, str> {
    if target.is_ascii() {
        return std::borrow::Cow::Borrowed(target);
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let non_ascii = target.bytes().filter(|byte| !byte.is_ascii()).count();
    let mut encoded = String::with_capacity(target.len() + 2 * non_ascii);
    for byte in target.bytes() {
        if byte.is_ascii() {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    std::borrow::Cow::Owned(encoded)
}

async fn redirect_http_request_inner(
    state: HttpRedirectState,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    let Some(host_header) = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
    else {
        return (StatusCode::MISDIRECTED_REQUEST, "missing Host header").into_response();
    };
    let Some(route_host) = state
        .registry
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .lookup_host_header(host_header)
        .map(|route| route.host.clone())
    else {
        return (StatusCode::MISDIRECTED_REQUEST, "unknown local proxy host").into_response();
    };

    let path = request.uri().path_and_query().map_or("/", |p| p.as_str());
    let path = percent_encode_non_ascii(path);
    let location = if state.https_port == 443 {
        format!("https://{route_host}{path}")
    } else {
        format!("https://{route_host}:{}{path}", state.https_port)
    };
    axum::http::Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, location)
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| (StatusCode::INTERNAL_SERVER_ERROR, "").into_response())
}

pub(crate) async fn proxy_http_request_inner(
    state: Arc<HttpProxyState>,
    request: axum::extract::Request,
    forwarded_for: axum::http::HeaderValue,
) -> Result<axum::response::Response, axum::response::Response> {
    use axum::body::Body;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    let Some(host_header_str) = request_host_str(&request) else {
        return Err((StatusCode::MISDIRECTED_REQUEST, "missing Host header").into_response());
    };
    let registry_upstream = state
        .registry
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .lookup_host_header(host_header_str)
        .map(|route| {
            lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, route.upstream_port)
        });
    let upstream = if let Some(upstream) = registry_upstream {
        upstream
    } else if let Some(fallback) = state.fallback_upstream.as_ref() {
        if !is_allowed_frontend_host(host_header_str, &state.allowed_hosts) {
            return Err(blocked_host_response(state.forwarded_proto));
        }
        fallback.current()
    } else {
        return Err((StatusCode::MISDIRECTED_REQUEST, "unknown local proxy host").into_response());
    };
    let host_header = host_header_str.to_string();

    if is_upgrade_request(request.headers()) {
        return proxy_upgrade_request(request, upstream, host_header, forwarded_for, state).await;
    }

    let (parts, body) = request.into_parts();
    let method = parts.method;
    let is_head = method == axum::http::Method::HEAD;
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let upstream_path = if state.preserve_forwarded_headers {
        upstream.upstream_path(path)
    } else {
        path.to_string()
    };
    let upstream_url = format!(
        "{}://{}{}",
        upstream.scheme,
        upstream.authority(),
        upstream_path
    );
    let req_nominated = ConnectionNominated::from_headers(&parts.headers);
    let mut forward_headers = axum::http::HeaderMap::with_capacity(parts.headers.len() + 5);
    for (name, value) in &parts.headers {
        if name != header::COOKIE
            && is_forwardable_request_header(name.as_str())
            && !req_nominated.contains(name)
        {
            forward_headers.append(name.clone(), value.clone());
        }
    }
    if let Some(cookie) = joined_cookie_header(&parts.headers) {
        forward_headers.append(header::COOKIE, cookie);
    }
    let (effective_for, effective_host, effective_proto) = resolve_forwarded_headers(
        &parts.headers,
        state.preserve_forwarded_headers,
        forwarded_for,
        &host_header,
        state.forwarded_proto,
    )?;
    if state.preserve_forwarded_headers
        && state.fallback_upstream.is_some()
        && effective_host
            .to_str()
            .ok()
            .is_none_or(|h| !is_allowed_frontend_host(h, &state.allowed_hosts))
    {
        return Err(blocked_host_response(state.forwarded_proto));
    }
    forward_headers.append(header::HOST, effective_host.clone());
    forward_headers.append("x-forwarded-for", effective_for);
    forward_headers.append("x-forwarded-host", effective_host);
    forward_headers.append("x-forwarded-proto", effective_proto);

    let mut upstream_request = axum::http::Request::builder()
        .method(method)
        .uri(upstream_url)
        .body(body)
        .map_err(|_| {
            (StatusCode::BAD_GATEWAY, "failed to build upstream request").into_response()
        })?;
    *upstream_request.headers_mut() = forward_headers;
    let upstream = match tokio::time::timeout(
        state.upstream_header_timeout,
        state.client.request(upstream_request),
    )
    .await
    {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(_)) => {
            return Err((
                StatusCode::BAD_GATEWAY,
                "upstream dev server request failed",
            )
                .into_response());
        }
        Err(_) => {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                "upstream dev server response headers timed out",
            )
                .into_response());
        }
    };

    let (upstream_parts, upstream_body) = upstream.into_parts();
    // The streamed body sets the length of a response that has one. A HEAD or
    // 304 response has none, so its declared length is the resource's and
    // only the upstream header can carry it.
    let keep_declared_length = is_head || upstream_parts.status == StatusCode::NOT_MODIFIED;
    let resp_nominated = ConnectionNominated::from_headers(&upstream_parts.headers);
    let mut response_headers = axum::http::HeaderMap::with_capacity(upstream_parts.headers.len());
    for (name, value) in &upstream_parts.headers {
        let forwardable = if name == header::CONTENT_LENGTH {
            keep_declared_length
        } else {
            is_forwardable_http_header(name.as_str()) && !resp_nominated.contains(name)
        };
        if forwardable {
            response_headers.append(name.clone(), value.clone());
        }
    }
    let mut response = axum::http::Response::builder()
        .status(upstream_parts.status)
        .body(Body::new(upstream_body))
        .map_err(|_| (StatusCode::BAD_GATEWAY, "failed to build proxy response").into_response())?;
    *response.headers_mut() = response_headers;
    Ok(response)
}

async fn proxy_upgrade_request(
    mut request: axum::extract::Request,
    upstream: lpm_common::LocalTarget,
    host_header: String,
    forwarded_for: axum::http::HeaderValue,
    state: Arc<HttpProxyState>,
) -> Result<axum::response::Response, axum::response::Response> {
    use axum::body::Body;
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;

    let permit = Arc::clone(&state.upgrade_capacity)
        .try_acquire_owned()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "proxy upgrade capacity is exhausted",
            )
                .into_response()
        })?;
    let downstream_upgrade = hyper::upgrade::on(&mut request);
    let requested_upgrade = request
        .headers()
        .get(header::UPGRADE)
        .cloned()
        .ok_or_else(|| bad_gateway_response("upgrade request is missing its protocol"))?;
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    let upstream_path = if state.preserve_forwarded_headers {
        upstream.upstream_path(path)
    } else {
        path.to_string()
    };
    let mut upstream_builder = axum::http::Request::builder()
        .method(request.method())
        .uri(upstream_path);
    let upgrade_req_nominated = ConnectionNominated::from_headers(request.headers());
    for (name, value) in request.headers() {
        if is_forwardable_upgrade_request_header(name.as_str())
            && !upgrade_req_nominated.contains(name)
        {
            upstream_builder = upstream_builder.header(name, value);
        }
    }
    let (effective_for, effective_host, effective_proto) = resolve_forwarded_headers(
        request.headers(),
        state.preserve_forwarded_headers,
        forwarded_for,
        &host_header,
        state.forwarded_proto,
    )?;
    if state.preserve_forwarded_headers
        && state.fallback_upstream.is_some()
        && effective_host
            .to_str()
            .ok()
            .is_none_or(|h| !is_allowed_frontend_host(h, &state.allowed_hosts))
    {
        return Err(blocked_host_response(state.forwarded_proto));
    }
    upstream_builder = upstream_builder
        .header(header::HOST, effective_host.clone())
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, requested_upgrade.clone())
        .header("x-forwarded-for", effective_for)
        .header("x-forwarded-host", effective_host)
        .header("x-forwarded-proto", effective_proto);
    let upstream_request = upstream_builder.body(Body::empty()).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "failed to build upstream upgrade request",
        )
            .into_response()
    })?;
    let upstream_result = tokio::time::timeout(state.upstream_header_timeout, async {
        let upstream_stream = tokio::net::TcpStream::connect((upstream.address, upstream.port))
            .await
            .map_err(|_| "upstream dev server is not reachable")?;
        let _ = upstream_stream.set_nodelay(true);
        let io = hyper_util::rt::TokioIo::new(upstream_stream);
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(HTTP_HEAD_CAP_BYTES)
            .handshake(io)
            .await
            .map_err(|_| "upstream upgrade handshake failed")?;
        tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        sender
            .send_request(upstream_request)
            .await
            .map_err(|_| "upstream upgrade request failed")
    })
    .await;
    let mut upstream_response = match upstream_result {
        Ok(Ok(response)) => response,
        Ok(Err(message)) => return Err(bad_gateway_response(message)),
        Err(_) => {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                "upstream upgrade response headers timed out",
            )
                .into_response());
        }
    };

    if upstream_response.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (parts, body) = upstream_response.into_parts();
        let mut response_builder = axum::http::Response::builder().status(parts.status);
        let declined_nominated = ConnectionNominated::from_headers(&parts.headers);
        for (name, value) in &parts.headers {
            if is_forwardable_http_header(name.as_str()) && !declined_nominated.contains(name) {
                response_builder = response_builder.header(name, value);
            }
        }
        return response_builder.body(Body::new(body)).map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "failed to build declined upgrade response",
            )
                .into_response()
        });
    }

    let Some(response_upgrade) = upstream_response.headers().get(header::UPGRADE).cloned() else {
        return Err(bad_gateway_response(
            "upstream upgrade response is missing its protocol",
        ));
    };
    if !same_upgrade_protocol(&requested_upgrade, &response_upgrade) {
        return Err(bad_gateway_response(
            "upstream selected a different upgrade protocol",
        ));
    }
    let upstream_upgrade = hyper::upgrade::on(&mut upstream_response);
    let (parts, _body) = upstream_response.into_parts();
    let mut response_builder = axum::http::Response::builder().status(parts.status);
    let upgrade_resp_nominated = ConnectionNominated::from_headers(&parts.headers);
    for (name, value) in &parts.headers {
        if is_forwardable_upgrade_response_header(name.as_str())
            && !upgrade_resp_nominated.contains(name)
        {
            response_builder = response_builder.header(name, value);
        }
    }
    response_builder = response_builder
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, response_upgrade);
    let response = response_builder.body(Body::empty()).map_err(|_| {
        (StatusCode::BAD_GATEWAY, "failed to build upgrade response").into_response()
    })?;
    let mut shutdown = state.shutdown.subscribe();
    tokio::spawn(async move {
        let _permit = permit;
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => {}
            _ = async {
                let Ok(downstream_upgraded) = downstream_upgrade.await else {
                    return;
                };
                let Ok(upstream_upgraded) = upstream_upgrade.await else {
                    return;
                };
                let mut downstream = hyper_util::rt::TokioIo::new(downstream_upgraded);
                let mut upstream = hyper_util::rt::TokioIo::new(upstream_upgraded);
                let _ = tokio::io::copy_bidirectional(
                    &mut downstream,
                    &mut upstream,
                )
                .await;
            } => {}
        }
    });

    Ok(response)
}

fn bad_gateway_response(message: &'static str) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    (StatusCode::BAD_GATEWAY, message).into_response()
}

#[cfg(test)]
pub(crate) fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// The host a request names: its `Host` header, or, over HTTP/2, which
/// carries it as `:authority`, the URI's authority.
fn request_host_str(request: &axum::extract::Request) -> Option<&str> {
    request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| {
            request
                .uri()
                .authority()
                .map(|authority| authority.as_str())
        })
}

/// One `Cookie` header for the dev server. HTTP/2 lets a client send each
/// cookie as its own field, which HTTP/1.1 servers may not combine
/// (RFC 9113 section 8.2.3).
fn joined_cookie_header(headers: &axum::http::HeaderMap) -> Option<axum::http::HeaderValue> {
    let mut cookies = headers.get_all(axum::http::header::COOKIE).iter();
    let first = cookies.next()?;
    let Some(second) = cookies.next() else {
        return Some(first.clone());
    };
    let mut joined = Vec::with_capacity(first.len() + second.len() + 2);
    joined.extend_from_slice(first.as_bytes());
    for value in std::iter::once(second).chain(cookies) {
        joined.extend_from_slice(b"; ");
        joined.extend_from_slice(value.as_bytes());
    }
    axum::http::HeaderValue::from_bytes(&joined).ok()
}

#[inline]
fn is_forwardable_http_header(name: &str) -> bool {
    !matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
            | "x-forwarded-host"
            | "x-forwarded-proto"
    )
}

/// A client request header the dev server receives: not hop-by-hop, and not
/// one through which a client could claim who it is or how it connected.
#[inline]
fn is_forwardable_request_header(name: &str) -> bool {
    is_forwardable_http_header(name) && !is_forwarding_identity_header(name)
}

fn blocked_host_response(forwarded_proto: &str) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    let body = if forwarded_proto == "https" {
        "blocked request: host is not allowed (use localhost, *.localhost, a local IP address, or configure the host via --host or lpm.json)"
    } else {
        "blocked request: host is not allowed (use localhost, *.localhost, a local IP address, or configure the host in lpm.json)"
    };
    (StatusCode::FORBIDDEN, body).into_response()
}

fn matches_allowed_host(host: &str, allowed: &str) -> bool {
    if host == allowed {
        return true;
    }
    if let Some(suffix) = allowed.strip_prefix("*.")
        && let Some(prefix) = host
            .strip_suffix(suffix)
            .and_then(|rest| rest.strip_suffix('.'))
    {
        return !prefix.is_empty() && !prefix.contains('.');
    }
    false
}

fn is_allowed_frontend_host(host_header: &str, allowed_hosts: &[String]) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(',')
        || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        return ip_part.parse::<std::net::Ipv6Addr>().is_ok();
    }

    let host_part = match trimmed.rsplit_once(':') {
        Some((host, port_str)) => {
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return false;
            }
            host
        }
        None => trimmed,
    };

    if host_part.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }

    let bare = host_part.strip_suffix('.').unwrap_or(host_part);
    if bare.is_empty() || bare.len() > 253 {
        return false;
    }
    if !bare.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return false;
    }

    let lower = bare.to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || allowed_hosts
            .iter()
            .any(|allowed| matches_allowed_host(&lower, allowed))
}

fn is_valid_forwarded_host(raw: &str) -> bool {
    if raw.is_empty()
        || raw.contains('@')
        || raw.contains(',')
        || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    let Ok(auth) = raw.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    if auth.host().is_empty() {
        return false;
    }
    let has_port_separator = if let Some(rest) = raw.strip_prefix('[') {
        rest.split_once(']')
            .is_some_and(|(_, after)| after.contains(':'))
    } else {
        raw.contains(':')
    };
    if has_port_separator && auth.port_u16().is_none() {
        return false;
    }
    true
}

#[allow(clippy::result_large_err)]
pub(crate) fn resolve_forwarded_headers(
    incoming: &axum::http::HeaderMap,
    preserve_incoming: bool,
    fallback_for: axum::http::HeaderValue,
    fallback_host: &str,
    fallback_proto: &'static str,
) -> Result<
    (
        axum::http::HeaderValue,
        axum::http::HeaderValue,
        axum::http::HeaderValue,
    ),
    axum::response::Response,
> {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    if preserve_incoming {
        let forwarded_for = incoming
            .get("x-forwarded-for")
            .filter(|v| v.to_str().is_ok_and(|s| !s.trim().is_empty()))
            .cloned()
            .unwrap_or(fallback_for);
        let mut xfh_values = incoming.get_all("x-forwarded-host").iter();
        let forwarded_host = match (xfh_values.next(), xfh_values.next()) {
            (Some(_), Some(_)) => {
                return Err(
                    (StatusCode::BAD_REQUEST, "duplicate X-Forwarded-Host header").into_response(),
                );
            }
            (Some(v), None) => {
                let Ok(text) = v.to_str() else {
                    return Err((StatusCode::BAD_REQUEST, "invalid X-Forwarded-Host header")
                        .into_response());
                };
                let raw = text.trim();
                if raw.is_empty() {
                    axum::http::HeaderValue::try_from(fallback_host).map_err(|_| {
                        (StatusCode::BAD_GATEWAY, "failed to build upstream request")
                            .into_response()
                    })?
                } else if is_valid_forwarded_host(raw) {
                    axum::http::HeaderValue::try_from(raw).map_err(|_| {
                        (StatusCode::BAD_REQUEST, "invalid X-Forwarded-Host header").into_response()
                    })?
                } else {
                    return Err((StatusCode::BAD_REQUEST, "invalid X-Forwarded-Host header")
                        .into_response());
                }
            }
            (None, _) => axum::http::HeaderValue::try_from(fallback_host).map_err(|_| {
                (StatusCode::BAD_GATEWAY, "failed to build upstream request").into_response()
            })?,
        };
        let forwarded_proto = match incoming
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        {
            Some(p) if p.eq_ignore_ascii_case("https") => {
                axum::http::HeaderValue::from_static("https")
            }
            Some(p) if p.eq_ignore_ascii_case("http") => {
                axum::http::HeaderValue::from_static("http")
            }
            _ => axum::http::HeaderValue::from_static(fallback_proto),
        };
        return Ok((forwarded_for, forwarded_host, forwarded_proto));
    }

    let forwarded_host = axum::http::HeaderValue::try_from(fallback_host).map_err(|_| {
        (StatusCode::BAD_GATEWAY, "failed to build upstream request").into_response()
    })?;
    Ok((
        fallback_for,
        forwarded_host,
        axum::http::HeaderValue::from_static(fallback_proto),
    ))
}

#[inline]
fn is_forwardable_upgrade_request_header(name: &str) -> bool {
    !matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "host"
            | "content-length"
    ) && !is_forwarding_identity_header(name)
}

/// A header through which a proxy tells the server who the client is or how
/// it connected. A client can send any of them, so none of its values reach
/// the dev server: the proxy sends only what it saw itself.
///
/// Any separator counts as `-`: servers that expose headers as CGI-style
/// variables, such as `HTTP_X_FORWARDED_FOR`, read `x_forwarded_for` and
/// `x.forwarded.for` as the same header.
pub(crate) fn is_forwarding_identity_header(name: &str) -> bool {
    let Some(&first) = name.as_bytes().first() else {
        return false;
    };
    if !matches!(
        first.to_ascii_lowercase(),
        b'c' | b'd' | b'f' | b'p' | b't' | b'w' | b'x'
    ) {
        return false;
    }
    if name.len() < 6 {
        return false;
    }
    const PREFIX: &str = "x-forwarded-";
    if name
        .get(..PREFIX.len())
        .is_some_and(|prefix| same_header_name(prefix, PREFIX))
    {
        return true;
    }
    if name.len() > 26 {
        return false;
    }
    [
        "forwarded",
        "forwarded-for",
        "x-forwarded",
        "x-real-ip",
        "x-client-ip",
        "client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "cf-pseudo-ipv4",
        "fastly-client-ip",
        "fly-client-ip",
        "do-connecting-ip",
        "x-cluster-client-ip",
        "x-appengine-user-ip",
        "x-azure-clientip",
        "x-azure-socketip",
        "x-envoy-external-address",
        "x-vercel-forwarded-for",
        "x-nf-client-connection-ip",
        "x-originating-ip",
        "x-original-forwarded-for",
        "x-remote-ip",
        "x-remote-addr",
        "x-original-host",
        "x-host",
        "front-end-https",
        "x-url-scheme",
        "x-scheme",
        "x-https",
        "x-arr-ssl",
        "x-original-for",
        "x-original-proto",
        "proxy-client-ip",
        "wl-proxy-client-ip",
        "x-proxyuser-ip",
    ]
    .iter()
    .any(|identity| same_header_name(name, identity))
}

/// Whether two header names match, ignoring ASCII case and treating any
/// separator as `-`, as servers that turn header names into variable names
/// do. `canonical` is lowercase and uses `-`.
fn same_header_name(name: &str, canonical: &str) -> bool {
    name.len() == canonical.len()
        && name.bytes().zip(canonical.bytes()).all(|(byte, expected)| {
            let byte = byte.to_ascii_lowercase();
            byte == expected || (expected == b'-' && !byte.is_ascii_alphanumeric())
        })
}

/// The `X-Forwarded-For` value naming `peer`: its bare address, with an IPv4
/// peer on a dual-stack socket shown as IPv4. A connection's peer never
/// changes, so this is built once per connection.
pub(crate) fn forwarded_for(peer: SocketAddr) -> axum::http::HeaderValue {
    axum::http::HeaderValue::try_from(peer.ip().to_canonical().to_string())
        .expect("an IP address is a valid header value")
}

#[inline]
fn is_forwardable_upgrade_response_header(name: &str) -> bool {
    !matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "content-length"
    )
}

struct ConnectionNominated<'a> {
    tokens: Vec<&'a str>,
}

impl<'a> ConnectionNominated<'a> {
    fn from_headers(headers: &'a axum::http::HeaderMap) -> Self {
        let mut values = headers.get_all(axum::http::header::CONNECTION).iter();
        let Some(first) = values.next() else {
            return Self { tokens: Vec::new() };
        };
        let mut tokens = Vec::new();
        for value in std::iter::once(first).chain(values) {
            if let Ok(text) = value.to_str() {
                for token in text.split(',') {
                    let trimmed = token.trim();
                    if !trimmed.is_empty() {
                        tokens.push(trimmed);
                    }
                }
            }
        }
        Self { tokens }
    }

    #[inline]
    fn contains(&self, candidate: &axum::http::HeaderName) -> bool {
        !self.tokens.is_empty()
            && self
                .tokens
                .iter()
                .any(|token| token.eq_ignore_ascii_case(candidate.as_str()))
    }
}

fn is_upgrade_request(headers: &axum::http::HeaderMap) -> bool {
    use axum::http::header;

    headers.get(header::UPGRADE).is_some()
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .any(|value| value.to_str().is_ok_and(header_has_upgrade_token))
}

fn header_has_upgrade_token(value: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

fn same_upgrade_protocol(
    requested: &axum::http::HeaderValue,
    selected: &axum::http::HeaderValue,
) -> bool {
    requested
        .to_str()
        .ok()
        .zip(selected.to_str().ok())
        .is_some_and(|(requested, selected)| requested.trim().eq_ignore_ascii_case(selected.trim()))
}
