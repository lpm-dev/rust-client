//! Local HTTP proxy.
//!
//! Forwards incoming tunnel requests to the local dev server running
//! at a verified loopback endpoint. Preserves headers and handles
//! connection errors gracefully (returns 502 if the local server is down).

use crate::protocol::{ClientMessage, ServerMessage};
use lpm_common::LpmError;
use std::collections::HashMap;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::bytes::Bytes;

/// Maximum local response body size before returning 502 (50 MB).
const MAX_RESPONSE_BODY_SIZE: usize = 50 * 1024 * 1024;

pub(crate) struct RawHttpResponse {
    pub(crate) id: String,
    pub(crate) status: u16,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) set_cookie: Vec<String>,
    pub(crate) body: Vec<u8>,
}

pub(crate) enum ForwardedPayload {
    RawHttpResponse(RawHttpResponse),
    Message(ClientMessage),
}

impl ForwardedPayload {
    pub(crate) fn into_client_message(self) -> ClientMessage {
        match self {
            Self::RawHttpResponse(raw) => ClientMessage::HttpResponse {
                id: raw.id,
                status: raw.status,
                headers: raw.headers,
                set_cookie: raw.set_cookie,
                body: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw.body),
            },
            Self::Message(message) => message,
        }
    }
}

pub(crate) struct ForwardedResponse {
    pub(crate) payload: ForwardedPayload,
    pub(crate) stream_end: Option<ClientMessage>,
    pub(crate) capture_incomplete: bool,
    pub(crate) memory_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

struct ResponseMemoryReservation {
    budget: Arc<tokio::sync::Semaphore>,
    total_permits: usize,
    unit_bytes: usize,
    multiplier: usize,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl ResponseMemoryReservation {
    fn try_reserve(&mut self, capacity: usize) -> Result<bool, LpmError> {
        let needed = capacity
            .saturating_mul(self.multiplier)
            .div_ceil(self.unit_bytes)
            .max(1)
            .min(self.total_permits);
        let held = self
            .permit
            .as_ref()
            .map_or(0, |permit| permit.num_permits());
        if needed <= held {
            return Ok(true);
        }
        let additional = u32::try_from(needed - held)
            .map_err(|_| LpmError::Tunnel("response memory budget is too large".into()))?;
        // Waiting while retaining a partial reservation can deadlock concurrent bodies.
        let extra = match Arc::clone(&self.budget).try_acquire_many_owned(additional) {
            Ok(permit) => permit,
            Err(tokio::sync::TryAcquireError::NoPermits) => return Ok(false),
            Err(tokio::sync::TryAcquireError::Closed) => {
                return Err(LpmError::Tunnel("response memory budget was closed".into()));
            }
        };
        if let Some(permit) = &mut self.permit {
            permit.merge(extra);
        } else {
            self.permit = Some(extra);
        }
        Ok(true)
    }
}

/// Request headers that describe the relay's connection rather than the
/// request, and `host`, which is set to the verified local target. Every
/// other header reaches the local service, as a webhook provider's signature
/// headers must (`svix-signature`, `webhook-signature`, `stripe-signature`,
/// …), and as a captured request's headers do on replay.
const CONNECTION_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
    "http2-settings",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-accept",
];

/// Whether a request header from the relay is forwarded to the local service.
fn is_header_allowed(name: &str) -> bool {
    !CONNECTION_HEADERS
        .iter()
        .any(|blocked| name.eq_ignore_ascii_case(blocked))
}

/// The headers that a request's `Connection` header names, which apply to
/// the relay's hop only.
fn connection_nominated_headers(headers: &HashMap<String, String>) -> Vec<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn forwards_request_header(name: &str, nominated: &[String]) -> bool {
    is_header_allowed(name)
        && !nominated
            .iter()
            .any(|token| name.eq_ignore_ascii_case(token))
}

/// Forward an HTTP request to the local dev server and return the response.
pub fn forward_request<'fut>(
    http_client: &'fut reqwest::Client,
    local_target: &'fut lpm_common::LocalTarget,
    request: &'fut ServerMessage,
) -> lpm_common::BoxFuture<'fut, Result<ClientMessage, LpmError>> {
    Box::pin(async move {
        Ok(
            forward_request_inner(http_client, local_target, None, request, None, None, None)
                .await?
                .payload
                .into_client_message(),
        )
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_request_with_memory_budget(
    http_client: &reqwest::Client,
    local_target: &lpm_common::LocalTarget,
    live_target: Option<&std::sync::RwLock<lpm_common::LocalTarget>>,
    request: &ServerMessage,
    decoded_request_body: Option<Bytes>,
    memory_budget: Arc<tokio::sync::Semaphore>,
    memory_budget_permits: usize,
    memory_unit_bytes: usize,
    memory_multiplier: usize,
    stream: Option<crate::http_stream::StreamOutput>,
) -> Result<ForwardedResponse, LpmError> {
    forward_request_inner(
        http_client,
        local_target,
        live_target,
        request,
        decoded_request_body,
        Some((
            memory_budget,
            memory_budget_permits,
            memory_unit_bytes,
            memory_multiplier,
        )),
        stream,
    )
    .await
}

async fn forward_request_inner(
    http_client: &reqwest::Client,
    local_target: &lpm_common::LocalTarget,
    live_target: Option<&std::sync::RwLock<lpm_common::LocalTarget>>,
    request: &ServerMessage,
    decoded_request_body: Option<Bytes>,
    memory_budget: Option<(Arc<tokio::sync::Semaphore>, usize, usize, usize)>,
    stream: Option<crate::http_stream::StreamOutput>,
) -> Result<ForwardedResponse, LpmError> {
    crate::validate_forward_target(local_target)?;
    let (id, method, url, headers, body) = match request {
        ServerMessage::HttpRequest {
            id,
            method,
            url,
            headers,
            body,
            ..
        } => (id, method, url, headers, body),
        _ => return Err(LpmError::Tunnel("expected HttpRequest message".into())),
    };

    let mut request_body: Option<Bytes> = match decoded_request_body {
        Some(bytes) => (!bytes.is_empty()).then_some(bytes),
        None if body.is_empty() => None,
        None => {
            let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body)
                .map_err(|e| LpmError::Tunnel(format!("failed to decode request body: {e}")))?;
            (!decoded.is_empty()).then(|| Bytes::from(decoded))
        }
    };

    let local_request = LocalRequest {
        http_client,
        method: method
            .parse::<reqwest::Method>()
            .map_err(|e| LpmError::Tunnel(format!("invalid HTTP method '{method}': {e}")))?,
        url,
        headers,
        streaming: stream.is_some(),
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
    };
    let sibling = local_target.loopback_sibling();
    let first_body = if sibling.is_some() {
        // `Bytes::clone` is an O(1) reference-count bump, sharing one buffer across
        // the initial attempt, any loopback-sibling retry, and webhook capture.
        request_body.clone()
    } else {
        request_body.take()
    };

    // A refused connection never reached the server, so retrying it on the
    // other loopback family is safe for every method.
    let response = match local_request.send(local_target, first_body).await? {
        Ok(response) => response,
        Err(error) if error.is_connect() => match sibling {
            Some(sibling) => {
                let retry_body = request_body.take();
                match local_request.send(&sibling, retry_body).await? {
                    Ok(response) => {
                        if let Some(live_target) = live_target {
                            crate::adopt_loopback_sibling(live_target, local_target, sibling);
                        }
                        response
                    }
                    Err(error) if error.is_connect() => {
                        return Err(local_request.error(local_target, error));
                    }
                    Err(error) => return Err(local_request.error(&sibling, error)),
                }
            }
            None => return Err(local_request.error(local_target, error)),
        },
        Err(error) => return Err(local_request.error(local_target, error)),
    };
    drop(request_body);

    let status = response.status().as_u16();
    let (resp_headers, set_cookie) = relay_response_headers(response.headers());

    let is_event_stream = resp_headers.get("content-type").is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
    });
    if is_event_stream && let Some(output) = stream {
        let capture = output
            .forward(id, status, &resp_headers, &set_cookie, response)
            .await?;
        return Ok(ForwardedResponse {
            payload: ForwardedPayload::RawHttpResponse(RawHttpResponse {
                id: id.clone(),
                status,
                headers: resp_headers,
                set_cookie,
                body: capture.body,
            }),
            stream_end: Some(ClientMessage::HttpResponseEnd {
                id: id.clone(),
                failed: capture.failed,
            }),
            capture_incomplete: capture.incomplete,
            memory_permit: None,
        });
    }

    // Check content-length header first for early rejection of oversized responses.
    // Fall back to reading bytes and checking after for chunked/streaming responses.
    if let Some(cl) = response.content_length()
        && cl > MAX_RESPONSE_BODY_SIZE as u64
    {
        return Ok(ForwardedResponse {
            payload: ForwardedPayload::Message(response_too_large(id, cl)),
            stream_end: None,
            capture_incomplete: false,
            memory_permit: None,
        });
    }

    let initial_capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(MAX_RESPONSE_BODY_SIZE);
    let mut reservation = memory_budget.map(|(budget, total_permits, unit_bytes, multiplier)| {
        ResponseMemoryReservation {
            budget,
            total_permits,
            unit_bytes,
            multiplier,
            permit: None,
        }
    });
    if let Some(reservation) = &mut reservation
        && !reservation.try_reserve(initial_capacity)?
    {
        return Ok(busy_response(id));
    }
    let mut body_bytes = Vec::with_capacity(initial_capacity);
    let mut response = response;
    while let Some(chunk) = tokio::time::timeout_at(local_request.deadline, response.chunk())
        .await
        .map_err(|_| LpmError::Tunnel("local response body timed out".into()))?
        .map_err(|e| LpmError::Tunnel(format!("failed to read response body: {e}")))?
    {
        let next_len = body_bytes.len().saturating_add(chunk.len());
        if next_len > MAX_RESPONSE_BODY_SIZE {
            return Ok(ForwardedResponse {
                payload: ForwardedPayload::Message(response_too_large(id, next_len as u64)),
                stream_end: None,
                capture_incomplete: false,
                memory_permit: reservation.and_then(|reservation| reservation.permit),
            });
        }
        if next_len > body_bytes.capacity() {
            let capacity = next_len
                .max(body_bytes.capacity().saturating_mul(2))
                .min(MAX_RESPONSE_BODY_SIZE);
            if let Some(reservation) = &mut reservation
                && !reservation.try_reserve(capacity)?
            {
                return Ok(busy_response(id));
            }
            body_bytes.reserve_exact(capacity - body_bytes.len());
        }
        body_bytes.extend_from_slice(&chunk);
    }

    Ok(ForwardedResponse {
        payload: ForwardedPayload::RawHttpResponse(RawHttpResponse {
            id: id.clone(),
            status,
            headers: resp_headers,
            set_cookie,
            body: body_bytes,
        }),
        memory_permit: reservation.and_then(|reservation| reservation.permit),
        stream_end: None,
        capture_incomplete: false,
    })
}

fn busy_response(id: &str) -> ForwardedResponse {
    ForwardedResponse {
        payload: ForwardedPayload::Message(service_unavailable_response(id)),
        stream_end: None,
        capture_incomplete: false,
        memory_permit: None,
    }
}

/// One relayed request, sendable to either loopback family of its target.
struct LocalRequest<'a> {
    http_client: &'a reqwest::Client,
    method: reqwest::Method,
    url: &'a str,
    headers: &'a HashMap<String, String>,
    streaming: bool,
    deadline: tokio::time::Instant,
}

impl LocalRequest<'_> {
    /// Send to `target`. The outer error ends forwarding; the inner one is the
    /// HTTP client's, which a connect failure lets the caller retry.
    async fn send(
        &self,
        target: &lpm_common::LocalTarget,
        body: Option<Bytes>,
    ) -> Result<Result<reqwest::Response, reqwest::Error>, LpmError> {
        let local_url = format!(
            "{}://{}{}",
            target.scheme,
            target.authority(),
            target.upstream_path(self.url)
        );
        let mut builder = self.http_client.request(self.method.clone(), &local_url);

        let nominated = connection_nominated_headers(self.headers);
        for (key, value) in self.headers {
            if forwards_request_header(key, &nominated) {
                // Field values may carry opaque non-ASCII bytes (RFC 9110
                // section 5.5), which `http`'s string conversions reject.
                builder = builder.header(key.as_str(), value.as_bytes());
            }
        }
        builder = builder.header("host", target.authority());

        if let Some(body_bytes) = body {
            builder = builder.body(body_bytes);
        }
        if !self.streaming {
            builder = builder.timeout(std::time::Duration::from_secs(30));
        }
        tokio::time::timeout_at(self.deadline, builder.send())
            .await
            .map_err(|_| LpmError::Tunnel("local response headers timed out".into()))
    }

    fn error(&self, target: &lpm_common::LocalTarget, error: reqwest::Error) -> LpmError {
        if error.is_connect() {
            LpmError::Tunnel(format!(
                "local server not reachable at {} — is it running?",
                describe_endpoint(target)
            ))
        } else if error.is_timeout() {
            LpmError::Tunnel(format!(
                "request to {}{} timed out",
                target.authority(),
                target.upstream_path(self.url)
            ))
        } else {
            LpmError::Tunnel(format!("failed to forward request: {error}"))
        }
    }
}

/// Name the endpoint a failed connection tried, including both loopback
/// families when either one would have done.
fn describe_endpoint(target: &lpm_common::LocalTarget) -> String {
    match target.loopback_sibling() {
        Some(sibling) => format!("{} or {}", target.url(), sibling.url()),
        None => target.url(),
    }
}

/// Convert local response headers to the relay's one-value-per-name map.
///
/// Repeated fields are joined with `", "`, which HTTP defines as equivalent for
/// every field except `Set-Cookie` (RFC 9110 section 5.3, RFC 6265 section 3).
/// Cookies therefore travel as a separate list when there is more than one. The
/// map still keeps the last cookie, so a relay that predates the list delivers
/// the same single cookie it always has.
fn relay_response_headers(
    headers: &reqwest::header::HeaderMap,
) -> (HashMap<String, String>, Vec<String>) {
    let mut map = HashMap::with_capacity(headers.keys_len());
    let mut set_cookie = Vec::new();
    for name in headers.keys() {
        let mut values = headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok());
        if name == reqwest::header::SET_COOKIE {
            set_cookie.extend(values.map(str::to_owned));
            if let Some(last) = set_cookie.last() {
                map.insert(name.as_str().to_owned(), last.clone());
            }
            if set_cookie.len() < 2 {
                set_cookie.clear();
            }
            continue;
        }
        let Some(first) = values.next() else {
            continue;
        };
        let mut joined = first.to_owned();
        for value in values {
            joined.push_str(", ");
            joined.push_str(value);
        }
        map.insert(name.as_str().to_owned(), joined);
    }
    (map, set_cookie)
}

/// Create an HTTP response for when the local server is unreachable.
pub fn bad_gateway_response(request_id: &str) -> ClientMessage {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());

    ClientMessage::HttpResponse {
        id: request_id.to_string(),
        status: 502,
        headers,
        set_cookie: Vec::new(),
        body: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"502 Bad Gateway: local dev server is not running",
        ),
    }
}

/// Create an HTTP response when the bounded local-forwarding pool is busy.
pub fn service_unavailable_response(request_id: &str) -> ClientMessage {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    headers.insert("retry-after".to_string(), "1".to_string());

    ClientMessage::HttpResponse {
        id: request_id.to_string(),
        status: 503,
        headers,
        set_cookie: Vec::new(),
        body: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"Tunnel local forwarding is busy; retry shortly",
        ),
    }
}

/// Create a 200 OK response for auto-ack mode.
///
/// Returned to the webhook provider when the local dev server is unreachable
/// and `--auto-ack` is enabled. This prevents the provider from retrying
/// aggressively or disabling the webhook endpoint.
pub fn auto_ack_response(request_id: &str) -> ClientMessage {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    ClientMessage::HttpResponse {
        id: request_id.to_string(),
        status: 200,
        headers,
        set_cookie: Vec::new(),
        body: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            br#"{"ok":true}"#,
        ),
    }
}

/// Create a 502 response for when the local server response is too large to relay.
fn response_too_large(request_id: &str, size: u64) -> ClientMessage {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());

    let body_text = format!(
        "502 Bad Gateway: response body too large ({} bytes, max {} bytes)",
        size, MAX_RESPONSE_BODY_SIZE
    );

    ClientMessage::HttpResponse {
        id: request_id.to_string(),
        status: 502,
        headers,
        set_cookie: Vec::new(),
        body: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            body_text.as_bytes(),
        ),
    }
}

type LocalWebSocketStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A local WebSocket connection, split for frame forwarding.
pub struct LocalWebSocketConnection {
    pub write: futures_util::stream::SplitSink<
        LocalWebSocketStream,
        tokio_tungstenite::tungstenite::Message,
    >,
    pub read: futures_util::stream::SplitStream<LocalWebSocketStream>,
    /// Set when the target's other loopback family accepted the connection.
    pub sibling_target: Option<lpm_common::LocalTarget>,
    /// Subprotocol the local server selected from the visitor's offer, which
    /// the visitor's handshake must echo or browsers drop the connection.
    pub protocol: Option<String>,
}

/// Establish a WebSocket connection to the local dev server for upgrade passthrough.
///
/// Connects to the target's complete WebSocket endpoint, including its address
/// and base path, falling back to the other loopback family when the target
/// allows either, and returns the split stream used for HMR frame forwarding.
pub fn connect_local_websocket<'fut>(
    local_target: &'fut lpm_common::LocalTarget,
    url: &'fut str,
    headers: &'fut HashMap<String, String>,
) -> lpm_common::BoxFuture<'fut, Result<LocalWebSocketConnection, LpmError>> {
    Box::pin(async move {
        crate::validate_forward_target(local_target)?;
        let (socket, sibling_target) = connect_loopback(local_target).await?;
        let connected = sibling_target.as_ref().unwrap_or(local_target);
        let request = build_local_websocket_request(connected, url, headers)?;

        let (stream, response) = tokio_tungstenite::client_async_with_config(
            request,
            tokio_tungstenite::MaybeTlsStream::Plain(socket),
            Some(local_websocket_config()),
        )
        .await
        .map_err(|e| LpmError::Tunnel(format!("failed to connect local WebSocket: {e}")))?;
        let protocol = response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);

        use futures_util::StreamExt;
        let (write, read) = stream.split();
        Ok(LocalWebSocketConnection {
            write,
            read,
            sibling_target,
            protocol,
        })
    })
}

/// The visitor's subprotocol offer must reach the local server: Vite, for
/// one, leaves an upgrade without `vite-hmr` unanswered. Extensions such as
/// permessage-deflate are negotiated per hop, so they stay behind.
const SEC_WEBSOCKET_PROTOCOL: &str = "sec-websocket-protocol";

/// How long [`probe_local_target`] waits for each address to accept.
const LOCAL_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);

/// Find where `target` is listening right now.
///
/// Returns `target` when its own address accepts a connection, its other
/// loopback family when only that one does, and `None` when nothing accepts.
pub fn probe_local_target<'fut>(
    target: &'fut lpm_common::LocalTarget,
) -> lpm_common::BoxFuture<'fut, Option<lpm_common::LocalTarget>> {
    Box::pin(async move {
        async fn accepts(target: &lpm_common::LocalTarget) -> bool {
            matches!(
                tokio::time::timeout(
                    LOCAL_PROBE_TIMEOUT,
                    tokio::net::TcpStream::connect((target.address, target.port)),
                )
                .await,
                Ok(Ok(_))
            )
        }

        match target.loopback_sibling() {
            None => accepts(target).await.then(|| target.clone()),
            Some(sibling) => match tokio::join!(accepts(target), accepts(&sibling)) {
                (true, _) => Some(target.clone()),
                (false, true) => Some(sibling),
                (false, false) => None,
            },
        }
    })
}

/// Open a TCP connection to `target`, or to its other loopback family when
/// the target allows either and its own address refuses.
async fn connect_loopback(
    target: &lpm_common::LocalTarget,
) -> Result<(tokio::net::TcpStream, Option<lpm_common::LocalTarget>), LpmError> {
    let unreachable = |error: std::io::Error| {
        LpmError::Tunnel(format!(
            "failed to connect local WebSocket: nothing accepted {} ({error})",
            describe_endpoint(target)
        ))
    };
    match tokio::net::TcpStream::connect((target.address, target.port)).await {
        Ok(socket) => Ok((socket, None)),
        Err(error) => {
            let Some(sibling) = target.loopback_sibling() else {
                return Err(unreachable(error));
            };
            let socket = tokio::net::TcpStream::connect((sibling.address, sibling.port))
                .await
                .map_err(unreachable)?;
            Ok((socket, Some(sibling)))
        }
    }
}

fn build_local_websocket_request(
    local_target: &lpm_common::LocalTarget,
    url: &str,
    headers: &HashMap<String, String>,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>, LpmError> {
    let local_path = local_target.upstream_path(url);
    let ws_url = format!(
        "{}://{}{}",
        local_target.scheme.websocket(),
        local_target.authority(),
        local_path
    );
    tracing::debug!("connecting local WebSocket: {ws_url}");

    // Use IntoClientRequest so tungstenite generates the required upgrade headers.
    let mut request = ws_url
        .into_client_request()
        .map_err(|e| LpmError::Tunnel(format!("failed to build WebSocket request: {e}")))?;

    request.headers_mut().insert(
        "host",
        tokio_tungstenite::tungstenite::http::HeaderValue::from_str(&local_target.authority())
            .map_err(|e| LpmError::Tunnel(format!("invalid Host header: {e}")))?,
    );

    let nominated = connection_nominated_headers(headers);
    for (key, value) in headers {
        if forwards_request_header(key, &nominated) {
            let header_name = tokio_tungstenite::tungstenite::http::header::HeaderName::from_bytes(
                key.as_bytes(),
            )
            .map_err(|e| LpmError::Tunnel(format!("invalid WebSocket header name '{key}': {e}")))?;
            let header_value =
                tokio_tungstenite::tungstenite::http::HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|e| {
                        LpmError::Tunnel(format!("invalid WebSocket header value for '{key}': {e}"))
                    })?;
            request.headers_mut().insert(header_name, header_value);
        }
    }

    Ok(request)
}

/// Tungstenite allocates each connection's read buffer up front, and a tunnel
/// keeps up to `MAX_CONCURRENT_WEBSOCKETS` local WebSockets open, mostly for
/// small messages such as hot reloads. Its 128 KiB default would hold 8 MiB
/// for 64 of them.
const LOCAL_WEBSOCKET_READ_BUFFER_BYTES: usize = 4 * 1024;

fn local_websocket_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .read_buffer_size(LOCAL_WEBSOCKET_READ_BUFFER_BYTES)
        .write_buffer_size(128 * 1024)
        .max_write_buffer_size(4 * 1024 * 1024)
        .max_message_size(Some(crate::client::MAX_WS_MESSAGE_SIZE))
        .max_frame_size(Some(crate::client::MAX_WS_FRAME_SIZE))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_read_buffers_of_every_local_websocket_fit_in_a_quarter_mebibyte() {
        let read_buffer = super::local_websocket_config().read_buffer_size;

        assert!(crate::client::MAX_CONCURRENT_WEBSOCKETS * read_buffer <= 256 * 1024);
    }

    use super::*;

    #[test]
    fn auto_ack_response_returns_200() {
        let resp = auto_ack_response("req_ack");
        match resp {
            ClientMessage::HttpResponse {
                id, status, body, ..
            } => {
                assert_eq!(id, "req_ack");
                assert_eq!(status, 200);
                let decoded =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &body)
                        .unwrap();
                let text = String::from_utf8(decoded).unwrap();
                assert!(text.contains("ok"));
            }
            _ => panic!("expected HttpResponse"),
        }
    }

    #[test]
    fn bad_gateway_response_has_correct_status() {
        let resp = bad_gateway_response("req_001");
        match resp {
            ClientMessage::HttpResponse { id, status, .. } => {
                assert_eq!(id, "req_001");
                assert_eq!(status, 502);
            }
            _ => panic!("expected HttpResponse"),
        }
    }

    #[test]
    fn header_whitelist_allows_known_headers() {
        assert!(is_header_allowed("content-type"));
        assert!(is_header_allowed("Content-Type"));
        assert!(is_header_allowed("authorization"));
        assert!(is_header_allowed("cookie"));
        assert!(is_header_allowed("accept"));
        assert!(is_header_allowed("stripe-signature"));
        assert!(is_header_allowed("user-agent"));
        assert!(is_header_allowed("content-encoding"));
    }

    #[test]
    fn header_whitelist_allows_x_prefix() {
        assert!(is_header_allowed("x-forwarded-for"));
        assert!(is_header_allowed("x-forwarded-proto"));
        assert!(is_header_allowed("x-real-ip"));
        assert!(is_header_allowed("x-requested-with"));
        assert!(is_header_allowed("x-github-event"));
        assert!(is_header_allowed("x-hub-signature-256"));
        assert!(is_header_allowed("x-webhook-id"));
        assert!(is_header_allowed("x-webhook-signature"));
        assert!(is_header_allowed("x-webhook-timestamp"));
        assert!(is_header_allowed("X-Custom-Header"));
    }

    #[test]
    fn response_too_large_returns_502() {
        let resp = response_too_large("req_big", 100_000_000);
        match resp {
            ClientMessage::HttpResponse {
                id, status, body, ..
            } => {
                assert_eq!(id, "req_big");
                assert_eq!(status, 502);
                let decoded =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &body)
                        .unwrap();
                let text = String::from_utf8(decoded).unwrap();
                assert!(text.contains("too large"));
                assert!(text.contains("100000000"));
            }
            _ => panic!("expected HttpResponse"),
        }
    }

    #[test]
    fn max_response_body_size_is_reasonable() {
        assert_eq!(MAX_RESPONSE_BODY_SIZE, 50 * 1024 * 1024);
    }

    #[tokio::test]
    async fn event_stream_reconnect_preserves_last_event_id() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0; 1024];
            while !bytes.ends_with(b"\r\n\r\n") {
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
            }
            let request = String::from_utf8(bytes).unwrap();
            let resumed = request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("last-event-id: event-1230"));
            let body = if resumed {
                "id: event-1231\ndata: new\n\n"
            } else {
                "id: event-1\ndata: old\n\n"
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            request
        });
        let request = ServerMessage::HttpRequest {
            id: "resume".into(),
            method: "GET".into(),
            url: "/events".into(),
            headers: HashMap::from([("Last-Event-ID".into(), "event-1230".into())]),
            body: String::new(),
            accepted_requests: None,
        };
        let response = forward_request(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port()),
            &request,
        )
        .await
        .unwrap();
        let captured = server.await.unwrap();
        assert!(
            captured
                .to_ascii_lowercase()
                .contains("last-event-id: event-1230")
        );
        let ClientMessage::HttpResponse { status, body, .. } = response else {
            panic!("expected HTTP response")
        };
        assert_eq!(status, 200);
        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body).unwrap();
        assert_eq!(decoded, b"id: event-1231\ndata: new\n\n");
    }

    async fn serve_once(response: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0; 1024];
            while !bytes.ends_with(b"\r\n\r\n") {
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
            }
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        address
    }

    fn get_request(id: &str) -> ServerMessage {
        ServerMessage::HttpRequest {
            id: id.into(),
            method: "GET".into(),
            url: "/".into(),
            headers: HashMap::new(),
            body: String::new(),
            accepted_requests: None,
        }
    }

    #[tokio::test]
    async fn repeated_response_headers_reach_the_relay_with_every_value() {
        let address = serve_once(
            "HTTP/1.1 200 OK\r\n\
             Set-Cookie: session=abc; Path=/; HttpOnly\r\n\
             Set-Cookie: csrf=xyz; Expires=Wed, 21 Oct 2026 07:28:00 GMT\r\n\
             Link: </app.js>; rel=preload\r\n\
             Link: </app.css>; rel=preload\r\n\
             Vary: Accept\r\n\
             Vary: Cookie\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .await;
        let response = forward_request(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port()),
            &get_request("cookies"),
        )
        .await
        .unwrap();

        let wire = serde_json::to_value(&response).unwrap();
        assert_eq!(
            wire["set_cookie"],
            serde_json::json!([
                "session=abc; Path=/; HttpOnly",
                "csrf=xyz; Expires=Wed, 21 Oct 2026 07:28:00 GMT"
            ])
        );
        assert_eq!(
            wire["headers"]["link"],
            "</app.js>; rel=preload, </app.css>; rel=preload"
        );
        assert_eq!(wire["headers"]["vary"], "Accept, Cookie");
        // A relay that predates the cookie list still delivers one cookie.
        assert_eq!(
            wire["headers"]["set-cookie"],
            "csrf=xyz; Expires=Wed, 21 Oct 2026 07:28:00 GMT"
        );
    }

    #[tokio::test]
    async fn a_single_cookie_is_sent_only_in_the_header_map() {
        let address =
            serve_once("HTTP/1.1 200 OK\r\nSet-Cookie: session=abc\r\nContent-Length: 0\r\n\r\n")
                .await;
        let response = forward_request(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port()),
            &get_request("one-cookie"),
        )
        .await
        .unwrap();

        let wire = serde_json::to_value(&response).unwrap();
        assert_eq!(wire["headers"]["set-cookie"], "session=abc");
        assert!(wire.get("set_cookie").is_none(), "{wire}");
    }

    #[tokio::test]
    async fn event_stream_chunks_and_inspector_capture_are_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nContent-Length: 131072\r\n\r\n").await.unwrap();
            socket.write_all(&vec![b'x'; 128 * 1024]).await.unwrap();
        });
        let (messages, mut output) = tokio::sync::mpsc::channel(1);
        let (credits, credit_rx) = tokio::sync::mpsc::channel(1);
        let forward = tokio::spawn(async move {
            let request = ServerMessage::HttpRequest {
                id: "stream".into(),
                method: "GET".into(),
                url: "/events".into(),
                headers: HashMap::new(),
                body: String::new(),
                accepted_requests: None,
            };
            forward_request_inner(
                &reqwest::Client::builder().no_proxy().build().unwrap(),
                &lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port()),
                None,
                &request,
                None,
                None,
                Some(crate::http_stream::StreamOutput {
                    messages,
                    credits: credit_rx,
                    cancel: tokio_util::sync::CancellationToken::new(),
                }),
            )
            .await
            .unwrap()
        });
        let mut received = 0;
        while let Some(message) = output.recv().await {
            match message {
                ClientMessage::HttpResponseStart { status: 200, .. } => {}
                ClientMessage::HttpResponseChunk { body, .. } => {
                    let bytes =
                        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body)
                            .unwrap();
                    assert!(bytes.len() <= 64 * 1024);
                    received += bytes.len();
                }
                _ => panic!("unexpected stream message"),
            }
            credits.send(()).await.unwrap();
        }
        let response = forward.await.unwrap();
        server.await.unwrap();
        assert_eq!(received, 128 * 1024);
        assert!(response.capture_incomplete);
        assert!(matches!(
            response.stream_end,
            Some(ClientMessage::HttpResponseEnd { failed: false, .. })
        ));
        let ForwardedPayload::RawHttpResponse(raw) = response.payload else {
            panic!("missing inspector response")
        };
        assert_eq!(raw.body.len(), 64 * 1024);
    }

    #[tokio::test]
    async fn a_streamed_response_starts_with_every_cookie() {
        let address = serve_once(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/event-stream\r\n\
             Set-Cookie: a=1\r\n\
             Set-Cookie: b=2\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .await;
        let (messages, mut output) = tokio::sync::mpsc::channel(1);
        let (_credits, credit_rx) = tokio::sync::mpsc::channel(1);
        let forward = tokio::spawn(async move {
            forward_request_inner(
                &reqwest::Client::builder().no_proxy().build().unwrap(),
                &lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port()),
                None,
                &get_request("stream-cookies"),
                None,
                None,
                Some(crate::http_stream::StreamOutput {
                    messages,
                    credits: credit_rx,
                    cancel: tokio_util::sync::CancellationToken::new(),
                }),
            )
            .await
        });

        let Some(ClientMessage::HttpResponseStart { set_cookie, .. }) = output.recv().await else {
            panic!("expected the stream to start")
        };
        assert_eq!(set_cookie, ["a=1", "b=2"]);
        forward.abort();
    }

    #[tokio::test]
    async fn chunked_response_stops_at_the_body_limit_without_waiting_for_eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let read = socket.read(&mut request).await.unwrap();
            assert!(read > 0);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            let chunk = vec![b'x'; 1024 * 1024];
            for _ in 0..=MAX_RESPONSE_BODY_SIZE / chunk.len() {
                socket
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                socket.write_all(&chunk).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let target =
            lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port());
        let request = ServerMessage::HttpRequest {
            id: "chunked-large".to_string(),
            method: "GET".to_string(),
            url: "/large".to_string(),
            headers: HashMap::new(),
            body: String::new(),
            accepted_requests: None,
        };

        let response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            forward_request(&client, &target, &request),
        )
        .await
        .expect("oversized response waited for EOF")
        .unwrap();
        server.abort();

        assert!(matches!(
            response,
            ClientMessage::HttpResponse { status: 502, .. }
        ));
    }

    #[tokio::test]
    async fn chunked_response_completes_while_another_response_holds_memory() {
        let budget = Arc::new(tokio::sync::Semaphore::new(64));
        let held = Arc::clone(&budget).acquire_owned().await.unwrap();
        let response = budgeted_test_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            Arc::clone(&budget),
            64,
            1024 * 1024,
        )
        .await;
        assert!(matches!(
            response.payload,
            ForwardedPayload::RawHttpResponse(RawHttpResponse { status: 200, .. })
        ));
        assert_eq!(budget.available_permits(), 62);
        drop(response);
        drop(held);
        assert_eq!(budget.available_permits(), 64);
    }

    #[tokio::test]
    async fn response_memory_saturation_returns_retryable_busy_without_waiting() {
        let budget = Arc::new(tokio::sync::Semaphore::new(4));
        let held = Arc::clone(&budget).acquire_many_owned(4).await.unwrap();
        let response = budgeted_test_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            Arc::clone(&budget),
            4,
            1024,
        )
        .await;
        let ForwardedPayload::Message(ClientMessage::HttpResponse {
            status, headers, ..
        }) = response.payload
        else {
            panic!("expected HTTP response")
        };
        assert_eq!(status, 503);
        assert_eq!(headers.get("retry-after").map(String::as_str), Some("1"));
        drop(held);
        assert_eq!(budget.available_permits(), 4);
    }

    #[tokio::test]
    async fn growing_chunked_response_releases_its_reservation_when_memory_is_busy() {
        let budget = Arc::new(tokio::sync::Semaphore::new(4));
        let held = Arc::clone(&budget).acquire_owned().await.unwrap();
        let response = budgeted_test_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\ne\r\n0123456789abcd\r\n0\r\n\r\n",
            Arc::clone(&budget),
            4,
            4,
        )
        .await;
        assert!(matches!(
            response.payload,
            ForwardedPayload::Message(ClientMessage::HttpResponse { status: 503, .. })
        ));
        assert_eq!(budget.available_permits(), 3);
        drop(held);
        assert_eq!(budget.available_permits(), 4);
    }

    async fn budgeted_test_response(
        raw: &'static [u8],
        budget: Arc<tokio::sync::Semaphore>,
        permits: usize,
        unit_bytes: usize,
    ) -> ForwardedResponse {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket.write_all(raw).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let target =
            lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port());
        let request = ServerMessage::HttpRequest {
            id: "budgeted".into(),
            method: "GET".into(),
            url: "/health".into(),
            headers: HashMap::new(),
            body: String::new(),
            accepted_requests: None,
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            forward_request_with_memory_budget(
                &client, &target, None, &request, None, budget, permits, unit_bytes, 4, None,
            ),
        )
        .await;
        server.await.unwrap();
        result
            .expect("response waited for unrelated memory reservations")
            .unwrap()
    }

    #[tokio::test]
    async fn chunked_response_keeps_its_grown_memory_reservation_until_dropped() {
        let budget = Arc::new(tokio::sync::Semaphore::new(4));
        let response = budgeted_test_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\ne\r\n0123456789abcd\r\n0\r\n\r\n",
            Arc::clone(&budget),
            4,
            16,
        )
        .await;
        let ForwardedPayload::RawHttpResponse(RawHttpResponse {
            status, ref body, ..
        }) = response.payload
        else {
            panic!("expected HTTP response")
        };
        assert_eq!(status, 200);
        assert_eq!(body.as_slice(), b"ok0123456789abcd");
        assert_eq!(budget.available_permits(), 0);
        drop(response);
        assert_eq!(budget.available_permits(), 4);
    }

    #[tokio::test]
    async fn near_limit_response_reserves_the_full_memory_budget_before_body_buffering() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let release_body = Arc::new(tokio::sync::Notify::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_release = Arc::clone(&release_body);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        49 * 1024 * 1024
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            server_release.notified().await;
        });
        let budget = Arc::new(tokio::sync::Semaphore::new(64));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let target =
            lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, address.port());
        let request = ServerMessage::HttpRequest {
            id: "near-limit".to_string(),
            method: "GET".to_string(),
            url: "/large".to_string(),
            headers: HashMap::new(),
            body: String::new(),
            accepted_requests: None,
        };
        let forward_budget = Arc::clone(&budget);
        let forward = tokio::spawn(async move {
            forward_request_with_memory_budget(
                &client,
                &target,
                None,
                &request,
                None,
                forward_budget,
                64,
                1024 * 1024,
                4,
                None,
            )
            .await
        });

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while budget.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("near-limit response did not reserve the memory budget");

        forward.abort();
        release_body.notify_waiters();
        server.await.unwrap();
        assert_eq!(budget.available_permits(), 64);
    }

    #[test]
    fn header_whitelist_blocks_dangerous_headers() {
        assert!(!is_header_allowed("host"));
        assert!(!is_header_allowed("Host"));
        assert!(!is_header_allowed("transfer-encoding"));
        assert!(!is_header_allowed("Transfer-Encoding"));
        assert!(!is_header_allowed("connection"));
        assert!(!is_header_allowed("upgrade"));
        assert!(!is_header_allowed("proxy-authorization"));
        assert!(!is_header_allowed("te"));
        assert!(!is_header_allowed("trailer"));
        assert!(!is_header_allowed("keep-alive"));
        assert!(!is_header_allowed("sec-websocket-key"));
    }

    #[test]
    fn webhook_signature_cors_and_conditional_headers_reach_the_local_service() {
        for name in [
            "svix-id",
            "svix-timestamp",
            "svix-signature",
            "webhook-id",
            "webhook-signature",
            "paddle-signature",
            "linear-signature",
            "access-control-request-method",
            "access-control-request-headers",
            "if-match",
            "if-range",
            "if-unmodified-since",
            "sec-websocket-protocol",
        ] {
            assert!(is_header_allowed(name), "{name} must be forwarded");
        }
    }

    #[test]
    fn headers_named_by_connection_stay_on_the_relay_hop() {
        let headers = HashMap::from([
            (
                "Connection".to_string(),
                "keep-alive, X-Relay-Hop".to_string(),
            ),
            ("x-relay-hop".to_string(), "1".to_string()),
            ("svix-signature".to_string(), "v1,abc".to_string()),
        ]);
        let nominated = connection_nominated_headers(&headers);

        assert!(!forwards_request_header("x-relay-hop", &nominated));
        assert!(forwards_request_header("svix-signature", &nominated));
    }

    #[test]
    fn local_websocket_request_includes_upgrade_headers() {
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3005);
        let request = build_local_websocket_request(&target, "/ws-test", &HashMap::new()).unwrap();

        assert!(
            request.headers().contains_key("sec-websocket-key"),
            "local WebSocket request must include sec-websocket-key"
        );
        assert!(
            request.headers().contains_key("sec-websocket-version"),
            "local WebSocket request must include sec-websocket-version"
        );
        assert_eq!(
            request.headers().get("upgrade").unwrap(),
            "websocket",
            "local WebSocket request must include Upgrade: websocket"
        );
        assert!(
            request
                .headers()
                .get("connection")
                .unwrap()
                .to_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("upgrade"),
            "local WebSocket request must include Connection: upgrade"
        );
    }

    #[test]
    fn target_base_path_is_not_duplicated_when_request_already_contains_it() {
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 5173)
            .with_base_path("/app/");

        assert_eq!(
            target.upstream_path("/app/assets/main.js"),
            "/app/assets/main.js"
        );
    }

    #[tokio::test]
    async fn local_websocket_connect_sends_single_sec_websocket_key_header() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 4096];
            let read = socket.read(&mut buffer).await.unwrap();
            let request = String::from_utf8_lossy(&buffer[..read]).into_owned();

            socket
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x3JJHMbDL1EzLkh9GBhXDw==\r\n\r\n",
                )
                .await
                .unwrap();

            request
        });

        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, addr.port());
        let request = build_local_websocket_request(&target, "/ws-test", &HashMap::new()).unwrap();

        let _ = tokio_tungstenite::connect_async(request).await;

        let raw_request = server.await.unwrap();
        let sec_key_count = raw_request
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("sec-websocket-key:"))
            .count();

        assert_eq!(
            sec_key_count, 1,
            "local websocket client must send exactly one Sec-WebSocket-Key header, got request:\n{raw_request}"
        );
    }

    const NON_ASCII_COOKIE: &str = "name=Jürgen; city=Köln";

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[tokio::test]
    async fn forwarded_request_keeps_a_non_ascii_header_value_byte_for_byte() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = crate::read_request_head(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            request
        });
        let request = ServerMessage::HttpRequest {
            id: "non-ascii-cookie".into(),
            method: "GET".into(),
            url: "/".into(),
            headers: HashMap::from([("cookie".to_string(), NON_ASCII_COOKIE.to_string())]),
            body: String::new(),
            accepted_requests: None,
        };
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);

        let response = forward_request_inner(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &target,
            None,
            &request,
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let ForwardedPayload::RawHttpResponse(RawHttpResponse { status, .. }) = response.payload
        else {
            panic!("expected HTTP response")
        };
        assert_eq!(status, 204);
        let raw_request = server.await.unwrap();
        assert!(
            contains_bytes(
                &raw_request,
                format!("cookie: {NON_ASCII_COOKIE}\r\n").as_bytes()
            ),
            "the local server must see the visitor's cookie unchanged, got:\n{}",
            String::from_utf8_lossy(&raw_request)
        );
    }

    #[tokio::test]
    async fn forwarded_request_with_a_control_character_in_a_header_value_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let request = ServerMessage::HttpRequest {
            id: "control-character".into(),
            method: "GET".into(),
            url: "/".into(),
            headers: HashMap::from([("x-note".to_string(), "line\r\nx-injected: 1".to_string())]),
            body: String::new(),
            accepted_requests: None,
        };
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);

        let error = forward_request_inner(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &target,
            None,
            &request,
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("a header value with CR LF must not be forwarded");

        assert!(
            error.to_string().contains("failed to forward request"),
            "{error}"
        );
    }

    #[test]
    fn local_websocket_request_keeps_a_non_ascii_header_value_byte_for_byte() {
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3000);
        let headers = HashMap::from([("cookie".to_string(), NON_ASCII_COOKIE.to_string())]);

        let request = build_local_websocket_request(&target, "/ws", &headers).unwrap();

        assert_eq!(
            request
                .headers()
                .get("cookie")
                .map(|value| value.as_bytes()),
            Some(NON_ASCII_COOKIE.as_bytes())
        );
    }

    #[test]
    fn local_websocket_request_rejects_a_header_value_with_a_control_character() {
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 3000);
        let headers = HashMap::from([("x-note".to_string(), "line\r\nx-injected: 1".to_string())]);

        let error = build_local_websocket_request(&target, "/ws", &headers).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("invalid WebSocket header value for 'x-note'"),
            "{error}"
        );
    }

    /// An IPv6-only listener on a port whose IPv4 loopback address refuses
    /// connections, as `npm run dev` leaves Vite on macOS.
    async fn ipv6_only_listener() -> (tokio::net::TcpListener, tokio::net::TcpSocket) {
        for _ in 0..16 {
            let listener = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let refused = tokio::net::TcpSocket::new_v4().unwrap();
            if refused
                .bind((std::net::Ipv4Addr::LOCALHOST, port).into())
                .is_ok()
            {
                return (listener, refused);
            }
        }
        panic!("no port was free on both loopback families");
    }

    fn serve_one_response(listener: tokio::net::TcpListener, body: &'static str) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
    }

    fn get_root(id: &str) -> ServerMessage {
        ServerMessage::HttpRequest {
            id: id.into(),
            method: "POST".into(),
            url: "/".into(),
            headers: HashMap::new(),
            body: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"{}"),
            accepted_requests: None,
        }
    }

    #[tokio::test]
    async fn port_only_forward_reaches_the_ipv6_listener_and_remembers_it() {
        let (listener, _refused) = ipv6_only_listener().await;
        let port = listener.local_addr().unwrap().port();
        serve_one_response(listener, "over ipv6");
        let target = lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port);
        let live_target = std::sync::RwLock::new(target.clone());

        let response = forward_request_inner(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &target,
            Some(&live_target),
            &get_root("ipv6"),
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let ForwardedPayload::RawHttpResponse(RawHttpResponse { status, body, .. }) =
            response.payload
        else {
            panic!("expected HTTP response")
        };
        assert_eq!((status, body.as_slice()), (200, b"over ipv6".as_slice()));
        assert_eq!(
            live_target.read().unwrap().url(),
            format!("http://[::1]:{port}/")
        );
    }

    #[tokio::test]
    async fn a_verified_target_does_not_fall_back_to_the_other_loopback_family() {
        let (listener, _refused) = ipv6_only_listener().await;
        let port = listener.local_addr().unwrap().port();
        serve_one_response(listener, "over ipv6");
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);

        let error = forward_request(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &target,
            &get_root("verified"),
        )
        .await
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "tunnel error: local server not reachable at http://127.0.0.1:{port}/ — is it running?"
            )
        );
    }

    #[tokio::test]
    async fn a_port_only_forward_with_no_listener_names_both_loopback_addresses() {
        let (listener, refused) = ipv6_only_listener().await;
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port);

        let error = forward_request(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &target,
            &get_root("nobody"),
        )
        .await
        .unwrap_err();
        drop(refused);

        assert_eq!(
            error.to_string(),
            format!(
                "tunnel error: local server not reachable at http://127.0.0.1:{port}/ or http://[::1]:{port}/ — is it running?"
            )
        );
    }

    #[tokio::test]
    async fn port_only_websocket_upgrade_connects_on_the_ipv6_listener() {
        let (listener, _refused) = ipv6_only_listener().await;
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(socket).await.unwrap();
        });
        let target = lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port);

        let connection = connect_local_websocket(&target, "/hmr", &HashMap::new())
            .await
            .unwrap();

        server.await.unwrap();
        assert_eq!(
            connection.sibling_target.map(|target| target.url()),
            Some(format!("http://[::1]:{port}/"))
        );
    }

    #[tokio::test]
    async fn websocket_upgrade_offers_the_visitors_subprotocol_and_reports_the_selection() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut offered = None;
            tokio_tungstenite::accept_hdr_async(
                socket,
                |request: &Request, mut response: Response| {
                    offered = request
                        .headers()
                        .get(SEC_WEBSOCKET_PROTOCOL)
                        .map(|value| value.to_str().unwrap().to_owned());
                    response
                        .headers_mut()
                        .insert(SEC_WEBSOCKET_PROTOCOL, "vite-hmr".parse().unwrap());
                    Ok(response)
                },
            )
            .await
            .unwrap();
            offered
        });
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);
        let headers = HashMap::from([
            (
                "Sec-WebSocket-Protocol".to_owned(),
                "vite-hmr, vite-ping".to_owned(),
            ),
            (
                "sec-websocket-extensions".to_owned(),
                "permessage-deflate".to_owned(),
            ),
        ]);

        let connection = connect_local_websocket(&target, "/?token=hmr", &headers)
            .await
            .unwrap();

        assert_eq!(
            server.await.unwrap().as_deref(),
            Some("vite-hmr, vite-ping")
        );
        assert_eq!(connection.protocol.as_deref(), Some("vite-hmr"));
    }

    #[test]
    fn local_websocket_request_keeps_per_hop_extensions_behind() {
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, 5173);
        let headers = HashMap::from([(
            "sec-websocket-extensions".to_owned(),
            "permessage-deflate; client_max_window_bits".to_owned(),
        )]);

        let request = build_local_websocket_request(&target, "/", &headers).unwrap();

        assert!(!request.headers().contains_key("sec-websocket-extensions"));
    }

    #[tokio::test]
    async fn probe_prefers_the_targets_own_family_and_falls_back_to_its_sibling() {
        let (listener, refused) = ipv6_only_listener().await;
        let port = listener.local_addr().unwrap().port();
        let target = lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port);

        let ipv6_only = probe_local_target(&target).await;
        drop(refused);
        let ipv4 = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let both = probe_local_target(&target).await;
        drop((listener, ipv4));

        assert_eq!(
            ipv6_only.map(|target| target.url()),
            Some(format!("http://[::1]:{port}/"))
        );
        assert_eq!(both, Some(target));
    }

    #[tokio::test]
    async fn probe_finds_nothing_when_neither_loopback_family_listens() {
        let (listener, _refused) = ipv6_only_listener().await;
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port);

        assert_eq!(probe_local_target(&target).await, None);
    }

    #[tokio::test]
    async fn loopback_sibling_retry_forwards_shared_bytes_body_without_corruption() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (listener, refused) = ipv6_only_listener().await;
        let port = listener.local_addr().unwrap().port();
        let expected_payload = vec![b'z'; 64 * 1024];
        let expected_len = expected_payload.len();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    && raw.len() >= pos + 4 + expected_len
                {
                    break;
                }
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            raw[header_end..].to_vec()
        });

        let target = lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port);
        assert!(target.loopback_sibling().is_some());
        let shared_body = Bytes::from(expected_payload.clone());
        let ptr_before = shared_body.as_ptr();
        let request = ServerMessage::HttpRequest {
            id: "req-shared-bytes".to_owned(),
            method: "POST".to_owned(),
            url: "/upload".to_owned(),
            headers: HashMap::new(),
            body: String::new(),
            accepted_requests: None,
        };
        let http_client = reqwest::Client::new();
        let forwarded = forward_request_inner(
            &http_client,
            &target,
            None,
            &request,
            Some(shared_body.clone()),
            None,
            None,
        )
        .await
        .unwrap();
        drop(refused);

        let received = server.await.unwrap();
        assert_eq!(received, expected_payload);
        assert_eq!(shared_body.as_ptr(), ptr_before);
        match forwarded.payload {
            ForwardedPayload::RawHttpResponse(raw) => {
                assert_eq!(raw.status, 200);
                assert_eq!(raw.body, b"ok");
            }
            ForwardedPayload::Message(other) => panic!("unexpected message payload: {other:?}"),
        }
    }
}
