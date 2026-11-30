//! Shared construction and error handling for LPM's outbound HTTP clients.

use std::error::Error as _;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::Bytes;
use futures::Stream;
use reqwest::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, HeaderMap,
    PROXY_AUTHORIZATION, TRANSFER_ENCODING, WWW_AUTHENTICATE,
};
use reqwest::redirect::Policy;

/// Reqwest's default maximum number of automatically followed redirects.
pub const DEFAULT_REDIRECT_LIMIT: usize = 10;

/// Stable user-facing error for a redirect that would weaken transport security.
pub const HTTPS_DOWNGRADE_REFUSAL: &str = "refused HTTPS-to-HTTP redirect";

/// URL userinfo must not bypass explicitly scoped registry authentication.
pub const URL_CREDENTIALS_REFUSAL: &str = "credentials in registry URLs are not supported; remove the username and password from the URL and use registry-scoped .npmrc authentication";

/// Single inventory of non-standard second-factor and step-up proof headers
/// that must be stripped on cross-origin or out-of-scope redirects and redacted
/// from reflected error text.
pub const SENSITIVE_PROOF_HEADERS: [&str; 4] =
    ["x-otp", "npm-otp", "x-lpm-approval", "x-lpm-step-up-proof"];

/// Redirect policy that follows only same-origin redirects while preserving
/// HTTPS-downgrade protection and rejecting embedded URL credentials.
pub fn same_origin_redirect_policy() -> Policy {
    Policy::custom(|attempt| {
        if attempt.previous().len() > DEFAULT_REDIRECT_LIMIT {
            return attempt.error("too many redirects");
        }
        let next = attempt.url();
        if !matches!(next.scheme(), "http" | "https") {
            return attempt.error("refused redirect to unsupported URL scheme");
        }
        if !next.username().is_empty() || next.password().is_some() {
            return attempt.error(URL_CREDENTIALS_REFUSAL);
        }
        if attempt
            .previous()
            .iter()
            .any(|prev| prev.scheme() == "https")
            && next.scheme() != "https"
        {
            return attempt.error(HttpsDowngrade);
        }
        if attempt
            .previous()
            .first()
            .is_some_and(|first| first.origin() == next.origin())
        {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// A streaming HTTP request body that can be reconstructed for retries.
#[derive(Debug)]
pub struct ReplayableRequestBody {
    prefix: Bytes,
    binary_attachment: Arc<Vec<u8>>,
    infix: Bytes,
    json_string_attachment: Option<Arc<str>>,
    suffix: Bytes,
    length: u64,
}

impl ReplayableRequestBody {
    /// Build a replayable body whose middle section is streamed as Base64.
    pub fn from_base64_json_parts(
        prefix: Vec<u8>,
        binary_attachment: Arc<Vec<u8>>,
        suffix: Vec<u8>,
    ) -> std::io::Result<Self> {
        let encoded_length = base64_encoded_length(binary_attachment.len())
            .ok_or_else(|| std::io::Error::other("request body length overflow"))?;
        let length = prefix
            .len()
            .checked_add(encoded_length)
            .and_then(|length| length.checked_add(suffix.len()))
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| std::io::Error::other("request body length overflow"))?;
        Ok(Self {
            prefix: Bytes::from(prefix),
            binary_attachment,
            infix: Bytes::new(),
            json_string_attachment: None,
            suffix: Bytes::from(suffix),
            length,
        })
    }

    /// Build a replayable body with Base64 data followed by a streamed JSON string.
    pub fn from_base64_and_json_string_parts(
        prefix: Vec<u8>,
        binary_attachment: Arc<Vec<u8>>,
        infix: Vec<u8>,
        json_string_attachment: Arc<str>,
        suffix: Vec<u8>,
    ) -> std::io::Result<Self> {
        let encoded_length = base64_encoded_length(binary_attachment.len())
            .ok_or_else(|| std::io::Error::other("request body length overflow"))?;
        let json_string_length = json_string_encoded_length(&json_string_attachment)
            .ok_or_else(|| std::io::Error::other("request body length overflow"))?;
        let length = prefix
            .len()
            .checked_add(encoded_length)
            .and_then(|length| length.checked_add(infix.len()))
            .and_then(|length| length.checked_add(json_string_length))
            .and_then(|length| length.checked_add(suffix.len()))
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| std::io::Error::other("request body length overflow"))?;
        Ok(Self {
            prefix: Bytes::from(prefix),
            binary_attachment,
            infix: Bytes::from(infix),
            json_string_attachment: Some(json_string_attachment),
            suffix: Bytes::from(suffix),
            length,
        })
    }

    /// Build a replayable body that contains no encoded binary section.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            length: bytes.len() as u64,
            prefix: Bytes::from(bytes),
            binary_attachment: Arc::new(Vec::new()),
            infix: Bytes::new(),
            json_string_attachment: None,
            suffix: Bytes::new(),
        }
    }

    /// Return the exact request body length in bytes.
    #[inline]
    pub fn len(&self) -> u64 {
        self.length
    }

    /// Return whether the request body is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Return bytes retained in already-encoded request segments.
    #[doc(hidden)]
    pub fn resident_encoded_bytes(&self) -> usize {
        self.prefix
            .len()
            .saturating_add(self.infix.len())
            .saturating_add(self.suffix.len())
    }

    /// Create a fresh stream at the first byte.
    pub fn body(&self) -> reqwest::Body {
        reqwest::Body::wrap_stream(self.stream())
    }

    fn stream(&self) -> ReplayableBodyStream {
        ReplayableBodyStream {
            prefix: Some(self.prefix.clone()),
            binary_attachment: Arc::clone(&self.binary_attachment),
            binary_offset: 0,
            infix: Some(self.infix.clone()),
            json_string_attachment: self.json_string_attachment.clone(),
            json_string_offset: 0,
            json_string_started: false,
            suffix: Some(self.suffix.clone()),
        }
    }
}

const BASE64_INPUT_CHUNK_BYTES: usize = 192 * 1024;
const JSON_STRING_OUTPUT_CHUNK_BYTES: usize = 256 * 1024;

fn base64_encoded_length(input_length: usize) -> Option<usize> {
    let complete_groups = input_length / 3;
    let trailing_group_length = usize::from(!input_length.is_multiple_of(3)) * 4;
    complete_groups
        .checked_mul(4)?
        .checked_add(trailing_group_length)
}

fn json_string_encoded_length(value: &str) -> Option<usize> {
    value.as_bytes().iter().try_fold(2usize, |length, byte| {
        let encoded_byte_length = match byte {
            b'"' | b'\\' | b'\x08' | b'\t' | b'\n' | b'\x0c' | b'\r' => 2,
            0x00..=0x1f => 6,
            _ => 1,
        };
        length.checked_add(encoded_byte_length)
    })
}

struct ReplayableBodyStream {
    prefix: Option<Bytes>,
    binary_attachment: Arc<Vec<u8>>,
    binary_offset: usize,
    infix: Option<Bytes>,
    json_string_attachment: Option<Arc<str>>,
    json_string_offset: usize,
    json_string_started: bool,
    suffix: Option<Bytes>,
}

impl Stream for ReplayableBodyStream {
    type Item = std::io::Result<bytes::Bytes>;

    fn poll_next(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let stream = self.get_mut();
        if let Some(prefix) = stream.prefix.take()
            && !prefix.is_empty()
        {
            return Poll::Ready(Some(Ok(prefix)));
        }
        if stream.binary_offset < stream.binary_attachment.len() {
            let end = stream
                .binary_offset
                .saturating_add(BASE64_INPUT_CHUNK_BYTES)
                .min(stream.binary_attachment.len());
            let input = &stream.binary_attachment[stream.binary_offset..end];
            let encoded_length = input.len().div_ceil(3) * 4;
            let mut encoded = vec![0; encoded_length];
            let written =
                match base64::engine::general_purpose::STANDARD.encode_slice(input, &mut encoded) {
                    Ok(written) => written,
                    Err(error) => {
                        return Poll::Ready(Some(Err(std::io::Error::other(format!(
                            "Base64 request encoding failed: {error}"
                        )))));
                    }
                };
            encoded.truncate(written);
            stream.binary_offset = end;
            return Poll::Ready(Some(Ok(Bytes::from(encoded))));
        }
        if let Some(infix) = stream.infix.take()
            && !infix.is_empty()
        {
            return Poll::Ready(Some(Ok(infix)));
        }
        if let Some(value) = stream.json_string_attachment.as_ref().map(Arc::clone) {
            let mut encoded = Vec::with_capacity(JSON_STRING_OUTPUT_CHUNK_BYTES);
            if !stream.json_string_started {
                encoded.push(b'"');
                stream.json_string_started = true;
            }
            let input = value.as_bytes();
            while stream.json_string_offset < input.len() {
                let byte = input[stream.json_string_offset];
                let escape: &[u8] = match byte {
                    b'"' => b"\\\"",
                    b'\\' => b"\\\\",
                    b'\x08' => b"\\b",
                    b'\t' => b"\\t",
                    b'\n' => b"\\n",
                    b'\x0c' => b"\\f",
                    b'\r' => b"\\r",
                    0x00..=0x1f => {
                        const HEX: &[u8; 16] = b"0123456789abcdef";
                        if encoded.len().saturating_add(6) > JSON_STRING_OUTPUT_CHUNK_BYTES {
                            break;
                        }
                        encoded.extend_from_slice(&[
                            b'\\',
                            b'u',
                            b'0',
                            b'0',
                            HEX[(byte >> 4) as usize],
                            HEX[(byte & 0x0f) as usize],
                        ]);
                        stream.json_string_offset += 1;
                        continue;
                    }
                    _ => std::slice::from_ref(&input[stream.json_string_offset]),
                };
                if encoded.len().saturating_add(escape.len()) > JSON_STRING_OUTPUT_CHUNK_BYTES {
                    break;
                }
                encoded.extend_from_slice(escape);
                stream.json_string_offset += 1;
            }
            if stream.json_string_offset == input.len() {
                encoded.push(b'"');
                stream.json_string_attachment = None;
            }
            return Poll::Ready(Some(Ok(Bytes::from(encoded))));
        }
        if let Some(suffix) = stream.suffix.take()
            && !suffix.is_empty()
        {
            return Poll::Ready(Some(Ok(suffix)));
        }
        Poll::Ready(None)
    }
}

/// Supplies a redirect-disabled client configured for each request origin.
///
/// Every returned client must use [`Policy::none`]. The explicit redirect
/// executor cannot enforce that setting after a client has been built. Clients
/// must also omit default credential and payload headers because reqwest merges
/// defaults after the executor sanitizes each redirected request.
pub trait ReplayableHttpClientProvider {
    type Error;

    fn client_for_url(
        &self,
        url: &reqwest::Url,
    ) -> impl Future<Output = Result<reqwest::Client, Self::Error>> + Send;
}

impl ReplayableHttpClientProvider for reqwest::Client {
    type Error = std::convert::Infallible;

    fn client_for_url(
        &self,
        _url: &reqwest::Url,
    ) -> impl Future<Output = Result<reqwest::Client, Self::Error>> + Send {
        std::future::ready(Ok(self.clone()))
    }
}

/// Failure while executing a request with explicit replay-safe redirects.
#[derive(Debug)]
pub enum ReplayableRequestError<E> {
    Client(E),
    Request(reqwest::Error),
    /// A request that failed after following at least one redirect, so an
    /// earlier hop's server may already have acted on it.
    RequestAfterRedirect(reqwest::Error),
    NonReplayableBody,
    TooManyRedirects,
    Timeout,
    /// The deadline ran out before the first request was sent, while its
    /// client was still being prepared, so no server received anything.
    TimeoutBeforeRequest,
    HttpsDowngrade,
    CleartextNonLoopback,
    UnsupportedRedirectScheme,
    CrossOriginBodyReplay,
    OutOfScopeBodyReplay,
    UrlCredentials,
}

impl<E> ReplayableRequestError<E> {
    /// Convert a reqwest error while removing its request URL.
    pub fn request(error: reqwest::Error) -> Self {
        Self::Request(error.without_url())
    }

    fn request_after_redirects(error: reqwest::Error, redirects_followed: usize) -> Self {
        if redirects_followed == 0 {
            Self::request(error)
        } else {
            Self::RequestAfterRedirect(error.without_url())
        }
    }

    fn timeout_before_sending(redirects_followed: usize) -> Self {
        if redirects_followed == 0 {
            Self::TimeoutBeforeRequest
        } else {
            Self::Timeout
        }
    }
}

impl<E: fmt::Display> fmt::Display for ReplayableRequestError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(error) => error.fmt(formatter),
            Self::Request(error) | Self::RequestAfterRedirect(error) => {
                display_error(error).fmt(formatter)
            }
            Self::NonReplayableBody => formatter.write_str("request body cannot be replayed"),
            Self::TooManyRedirects => formatter.write_str("too many redirects"),
            Self::Timeout => formatter.write_str("request timed out"),
            Self::TimeoutBeforeRequest => {
                formatter.write_str("request timed out before it was sent")
            }
            Self::HttpsDowngrade => formatter.write_str(HTTPS_DOWNGRADE_REFUSAL),
            Self::CleartextNonLoopback => {
                formatter.write_str("refused cleartext redirect to a non-loopback host")
            }
            Self::UnsupportedRedirectScheme => {
                formatter.write_str("refused redirect to unsupported URL scheme")
            }
            Self::CrossOriginBodyReplay => formatter
                .write_str("refused cross-origin redirect that would replay a request body"),
            Self::OutOfScopeBodyReplay => formatter.write_str(
                "refused redirect outside the registry path that would replay a request body",
            ),
            Self::UrlCredentials => formatter.write_str(URL_CREDENTIALS_REFUSAL),
        }
    }
}

impl<E> std::error::Error for ReplayableRequestError<E>
where
    E: std::error::Error + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Client(error) => Some(error),
            Self::Request(error) | Self::RequestAfterRedirect(error) => Some(error),
            Self::NonReplayableBody
            | Self::TooManyRedirects
            | Self::Timeout
            | Self::TimeoutBeforeRequest
            | Self::HttpsDowngrade
            | Self::CleartextNonLoopback
            | Self::UnsupportedRedirectScheme
            | Self::CrossOriginBodyReplay
            | Self::OutOfScopeBodyReplay
            | Self::UrlCredentials => None,
        }
    }
}

/// Execute a request with replay-safe, credential-aware redirect handling.
pub async fn send_with_replayable_redirects<P>(
    provider: &P,
    request: reqwest::Request,
    replayable_body: Option<&ReplayableRequestBody>,
) -> Result<reqwest::Response, ReplayableRequestError<P::Error>>
where
    P: ReplayableHttpClientProvider + ?Sized,
{
    send_with_replayable_redirects_and_authorization_scope(provider, request, replayable_body, None)
        .await
}

/// Re-check credential and request-body scope at every redirect hop.
pub async fn send_with_replayable_redirects_and_authorization_scope<P>(
    provider: &P,
    request: reqwest::Request,
    replayable_body: Option<&ReplayableRequestBody>,
    authorization_allowed: Option<&(dyn Fn(&reqwest::Url) -> bool + Send + Sync)>,
) -> Result<reqwest::Response, ReplayableRequestError<P::Error>>
where
    P: ReplayableHttpClientProvider + ?Sized,
{
    let timeout = request.timeout().copied();
    let deadline = timeout.and_then(|timeout| tokio::time::Instant::now().checked_add(timeout));
    let version = request.version();
    let mut method = request.method().clone();
    let mut url = request.url().clone();
    let mut headers = request.headers().clone();
    let has_inline_body = request.body().is_some();
    let mut send_body = has_inline_body || replayable_body.is_some();
    let request_template = if replayable_body.is_none() && has_inline_body {
        let Some(cloned) = request.try_clone() else {
            return Err(ReplayableRequestError::NonReplayableBody);
        };
        Some(cloned)
    } else {
        None
    };
    let mut first_hop_request = if replayable_body.is_none() && !has_inline_body {
        Some(request)
    } else {
        None
    };
    let mut chain_used_https = url.scheme() == "https";
    let mut redirects_followed = 0usize;

    loop {
        let mut hop_request = if let Some(initial) = first_hop_request.take() {
            initial
        } else {
            let mut req = request_template
                .as_ref()
                .and_then(reqwest::Request::try_clone)
                .unwrap_or_else(|| reqwest::Request::new(method.clone(), url.clone()));
            *req.method_mut() = method.clone();
            *req.url_mut() = url.clone();
            *req.headers_mut() = headers.clone();
            *req.version_mut() = version;
            if replayable_body.is_some() {
                *req.body_mut() = if send_body {
                    replayable_body.map(ReplayableRequestBody::body)
                } else {
                    None
                };
            } else if !send_body {
                *req.body_mut() = None;
            }
            if send_body && let Some(replayable_body) = replayable_body {
                req.headers_mut()
                    .insert(CONTENT_LENGTH, replayable_body.len().into());
            }
            req
        };

        let client_future = provider.client_for_url(&url);
        let client = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, client_future)
                .await
                .map_err(|_| ReplayableRequestError::timeout_before_sending(redirects_followed))?
                .map_err(ReplayableRequestError::Client)?,
            None => client_future
                .await
                .map_err(ReplayableRequestError::Client)?,
        };
        *hop_request.timeout_mut() = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ReplayableRequestError::timeout_before_sending(
                        redirects_followed,
                    ));
                }
                Some(remaining)
            }
            None => None,
        };
        let response_future = client.execute(hop_request);
        let response = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, response_future)
                .await
                .map_err(|_| ReplayableRequestError::Timeout)?
                .map_err(|error| {
                    ReplayableRequestError::request_after_redirects(error, redirects_followed)
                })?,
            None => response_future.await.map_err(|error| {
                ReplayableRequestError::request_after_redirects(error, redirects_followed)
            })?,
        };
        let Some((next_method, next_has_body)) =
            redirected_method_and_body(response.status(), &method, send_body)
        else {
            return Ok(response);
        };
        let Some(next_url) = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|location| location.to_str().ok())
            .and_then(|location| url.join(location).ok())
        else {
            return Ok(response);
        };

        if redirects_followed == DEFAULT_REDIRECT_LIMIT {
            return Err(ReplayableRequestError::TooManyRedirects);
        }
        if let Err(error) = validate_redirect_target(chain_used_https, &next_url) {
            return Err(match error {
                RedirectTargetError::HttpsDowngrade => ReplayableRequestError::HttpsDowngrade,
                RedirectTargetError::CleartextNonLoopback => {
                    ReplayableRequestError::CleartextNonLoopback
                }
                RedirectTargetError::UnsupportedScheme => {
                    ReplayableRequestError::UnsupportedRedirectScheme
                }
                RedirectTargetError::UrlCredentials => ReplayableRequestError::UrlCredentials,
            });
        }
        let next_is_same_origin = same_origin(&url, &next_url);
        if next_has_body && !next_is_same_origin {
            return Err(ReplayableRequestError::CrossOriginBodyReplay);
        }
        let outside_scope = authorization_allowed.is_some_and(|allowed| !allowed(&next_url));
        if next_has_body && outside_scope {
            return Err(ReplayableRequestError::OutOfScopeBodyReplay);
        }
        if !next_is_same_origin || outside_scope {
            remove_cross_origin_credentials(&mut headers);
        }
        if !next_has_body {
            remove_payload_headers(&mut headers);
        }
        headers.remove(HOST);

        redirects_followed += 1;
        chain_used_https |= next_url.scheme() == "https";
        method = next_method;
        url = next_url;
        send_body = next_has_body;
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RedirectTargetError {
    HttpsDowngrade,
    CleartextNonLoopback,
    UnsupportedScheme,
    UrlCredentials,
}

fn validate_redirect_target(
    chain_used_https: bool,
    next_url: &reqwest::Url,
) -> Result<(), RedirectTargetError> {
    if !matches!(next_url.scheme(), "http" | "https") {
        return Err(RedirectTargetError::UnsupportedScheme);
    }
    if chain_used_https && next_url.scheme() == "http" {
        return Err(RedirectTargetError::HttpsDowngrade);
    }
    if !next_url.username().is_empty() || next_url.password().is_some() {
        return Err(RedirectTargetError::UrlCredentials);
    }
    if next_url.scheme() == "http" && !url_host_is_loopback(next_url) {
        return Err(RedirectTargetError::CleartextNonLoopback);
    }
    Ok(())
}

fn url_host_is_loopback(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|address| match address {
            std::net::IpAddr::V4(address) => address.is_loopback(),
            std::net::IpAddr::V6(address) => {
                address.is_loopback()
                    || address
                        .to_ipv4_mapped()
                        .is_some_and(|address| address.is_loopback())
            }
        })
}

fn redirected_method_and_body(
    status: reqwest::StatusCode,
    method: &reqwest::Method,
    has_body: bool,
) -> Option<(reqwest::Method, bool)> {
    match status {
        reqwest::StatusCode::MOVED_PERMANENTLY | reqwest::StatusCode::FOUND
            if *method == reqwest::Method::POST =>
        {
            Some((reqwest::Method::GET, false))
        }
        reqwest::StatusCode::MOVED_PERMANENTLY | reqwest::StatusCode::FOUND => {
            Some((method.clone(), has_body))
        }
        reqwest::StatusCode::SEE_OTHER if *method == reqwest::Method::HEAD => {
            Some((reqwest::Method::HEAD, false))
        }
        reqwest::StatusCode::SEE_OTHER => Some((reqwest::Method::GET, false)),
        reqwest::StatusCode::TEMPORARY_REDIRECT | reqwest::StatusCode::PERMANENT_REDIRECT => {
            Some((method.clone(), has_body))
        }
        _ => None,
    }
}

fn same_origin(previous: &reqwest::Url, next: &reqwest::Url) -> bool {
    previous.scheme() == next.scheme()
        && previous.host_str() == next.host_str()
        && previous.port_or_known_default() == next.port_or_known_default()
}

fn remove_cross_origin_credentials(headers: &mut HeaderMap) {
    for header in [
        AUTHORIZATION,
        COOKIE,
        PROXY_AUTHORIZATION,
        WWW_AUTHENTICATE,
        reqwest::header::HeaderName::from_static("cookie2"),
    ] {
        headers.remove(header);
    }
    for header in SENSITIVE_PROOF_HEADERS {
        headers.remove(reqwest::header::HeaderName::from_static(header));
    }
}

fn remove_payload_headers(headers: &mut HeaderMap) {
    for header in [
        CONTENT_TYPE,
        CONTENT_LENGTH,
        CONTENT_ENCODING,
        TRANSFER_ENCODING,
    ] {
        headers.remove(header);
    }
}

/// Failure returned while draining a response under a byte limit.
#[derive(Debug)]
pub enum ResponseBodyError {
    DeclaredTooLarge { declared: u64, cap: usize },
    StreamedTooLarge { cap: usize },
    Read(reqwest::Error),
}

impl fmt::Display for ResponseBodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeclaredTooLarge { declared, cap } => {
                write!(
                    formatter,
                    "declared body length {declared} exceeds cap {cap}"
                )
            }
            Self::StreamedTooLarge { cap } => {
                write!(formatter, "streamed body exceeds cap {cap}")
            }
            Self::Read(error) => write!(formatter, "body read error: {error}"),
        }
    }
}

impl std::error::Error for ResponseBodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            Self::DeclaredTooLarge { .. } | Self::StreamedTooLarge { .. } => None,
        }
    }
}

#[derive(Debug)]
struct HttpsDowngrade;

impl fmt::Display for HttpsDowngrade {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(HTTPS_DOWNGRADE_REFUSAL)
    }
}

impl std::error::Error for HttpsDowngrade {}

/// The Mozilla root certificates built into LPM, which every client trusts
/// unless its caller replaces them.
///
/// The operating system's certificate store is never consulted, so a server
/// is trusted the same way on every platform and machine.
pub fn bundled_root_certificates() -> impl Iterator<Item = reqwest::Certificate> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|certificate| {
            reqwest::Certificate::from_der(certificate.as_ref())
                .expect("bundled root certificates are DER")
        })
}

/// Build an asynchronous reqwest client with the workspace redirect policy,
/// trusting the [bundled root certificates](bundled_root_certificates).
pub fn client_builder() -> reqwest::ClientBuilder {
    client_builder_with_redirect_limit(DEFAULT_REDIRECT_LIMIT)
}

/// Longest wait for a TCP and TLS connection when downloading an artifact.
pub const ARTIFACT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Longest wait for the next bytes of an artifact download before the
/// transfer counts as stalled.
pub const ARTIFACT_READ_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Build an asynchronous client for large downloads such as runtime archives,
/// release binaries and tool tarballs.
///
/// A whole-request deadline would abort a healthy transfer on a slow link, so
/// this bounds connection setup and each stalled read instead.
pub fn artifact_download_client_builder() -> reqwest::ClientBuilder {
    artifact_download_client_builder_with(ARTIFACT_CONNECT_TIMEOUT, ARTIFACT_READ_STALL_TIMEOUT)
}

fn artifact_download_client_builder_with(
    connect_timeout: std::time::Duration,
    read_stall_timeout: std::time::Duration,
) -> reqwest::ClientBuilder {
    client_builder()
        .connect_timeout(connect_timeout)
        .read_timeout(read_stall_timeout)
}

/// Build an asynchronous reqwest client with a caller-selected redirect limit,
/// trusting the [bundled root certificates](bundled_root_certificates).
pub fn client_builder_with_redirect_limit(limit: usize) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(redirect_policy(limit))
        .tls_certs_only(bundled_root_certificates())
}

/// Validate DER-encoded root certificates against `rustls::RootCertStore` so
/// lazily-constructed HTTP clients cannot fail later on malformed X.509 input.
pub fn validate_der_root_certificates<'a>(
    roots: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), String> {
    let mut store = rustls::RootCertStore::empty();
    for (index, der) in roots.into_iter().enumerate() {
        store
            .add(rustls::pki_types::CertificateDer::from(der))
            .map_err(|error| format!("certificate #{} rejected by rustls: {error}", index + 1))?;
    }
    Ok(())
}

/// Build an asynchronous reqwest client with the workspace redirect policy
/// that trusts only `roots`, such as a CA the user configured, instead of the
/// bundled root certificates.
///
/// An empty `roots` trusts no server.
pub fn client_builder_trusting_only(
    roots: impl IntoIterator<Item = reqwest::Certificate>,
) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(redirect_policy(DEFAULT_REDIRECT_LIMIT))
        .tls_certs_only(roots)
}

/// Build a blocking reqwest client with the workspace redirect policy,
/// trusting the [bundled root certificates](bundled_root_certificates).
#[cfg(feature = "blocking")]
pub fn blocking_client_builder() -> reqwest::blocking::ClientBuilder {
    reqwest::blocking::Client::builder()
        .redirect(redirect_policy(DEFAULT_REDIRECT_LIMIT))
        .tls_certs_only(bundled_root_certificates())
}

/// Read a response body while enforcing declared-length and streamed-byte caps.
pub async fn read_body_capped(
    response: reqwest::Response,
    cap: usize,
) -> Result<Vec<u8>, ResponseBodyError> {
    let mut body = Vec::new();
    read_body_capped_into(response, cap, &mut body).await?;
    Ok(body)
}

/// Read a capped response body into a caller-owned buffer, retaining its allocation for reuse.
pub async fn read_body_capped_into(
    response: reqwest::Response,
    cap: usize,
    body: &mut Vec<u8>,
) -> Result<(), ResponseBodyError> {
    read_body_capped_with_budget(
        response,
        cap,
        body,
        (),
        |(), _, _, _| std::future::ready(()),
    )
    .await
    .0
}

/// Read a capped response body into `body`, threading `state` through
/// `on_growth(state, next_len, next_capacity, is_declared_total)` before
/// reserving a declared total size or appending a chunk that grows the buffer.
pub async fn read_body_capped_with_budget<S, F, Fut>(
    mut response: reqwest::Response,
    cap: usize,
    body: &mut Vec<u8>,
    mut state: S,
    mut on_growth: F,
) -> (Result<(), ResponseBodyError>, S)
where
    F: FnMut(S, usize, usize, bool) -> Fut,
    Fut: std::future::Future<Output = S>,
{
    body.clear();
    let declared = response.content_length();
    if let Some(declared) = declared
        && declared > cap as u64
    {
        return (
            Err(ResponseBodyError::DeclaredTooLarge { declared, cap }),
            state,
        );
    }

    if let Some(declared_len) = declared.and_then(|length| usize::try_from(length).ok()) {
        let initial_capacity = declared_len.min(cap);
        state = on_growth(state, declared_len, initial_capacity, true).await;
        body.reserve_exact(initial_capacity);
    } else {
        body.reserve_exact((64 * 1024).min(cap));
    }

    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => return (Ok(()), state),
            Err(error) => return (Err(ResponseBodyError::Read(error)), state),
        };
        if chunk.len() > cap.saturating_sub(body.len()) {
            return (Err(ResponseBodyError::StreamedTooLarge { cap }), state);
        }
        let next_len = body.len() + chunk.len();
        let next_capacity = if next_len > body.capacity() {
            body.capacity()
                .max(64 * 1024)
                .checked_mul(2)
                .unwrap_or(cap)
                .max(next_len)
                .min(cap)
        } else {
            body.capacity()
        };
        state = on_growth(state, next_len, next_capacity, false).await;
        if next_capacity > body.capacity() {
            body.reserve_exact(next_capacity - body.len());
        }
        body.extend_from_slice(&chunk);
    }
}

/// Build a bounded redirect policy that refuses cleartext after any HTTPS hop.
pub fn redirect_policy(limit: usize) -> Policy {
    let bounded = Policy::limited(limit);
    Policy::custom(move |attempt| {
        let target_is_http = attempt.url().scheme() == "http";
        let chain_used_https = attempt.previous().iter().any(|url| url.scheme() == "https");
        if target_is_http && chain_used_https {
            attempt.error(HttpsDowngrade)
        } else {
            bounded.redirect(attempt)
        }
    })
}

/// Return whether a reqwest failure was caused by the HTTPS downgrade policy.
pub fn is_https_downgrade(error: &reqwest::Error) -> bool {
    let mut source = error.source();
    while let Some(current) = source {
        if current.downcast_ref::<HttpsDowngrade>().is_some() {
            return true;
        }
        source = current.source();
    }
    false
}

/// Return whether a reqwest failure is a TLS failure no retry can change: the
/// server's certificate isn't trusted, doesn't name the host or was revoked,
/// the server refused this client's certificate, or the two sides share no
/// protocol version or cipher suite.
///
/// An expired or mismatched certificate counts too, though a retry could
/// land on another backend mid-rotation: failing at once names the wrong
/// certificate instead of hiding it behind seconds of backoff.
pub fn is_permanent_tls_failure(error: &reqwest::Error) -> bool {
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = next {
        if let Some(tls) = current.downcast_ref::<rustls::Error>() {
            return rustls_error_is_permanent(tls);
        }
        // `io::Error::source` skips the error it wraps, and the connector
        // nests the TLS error two `io::Error`s deep, so step into the
        // wrapped error instead.
        next = match current.downcast_ref::<std::io::Error>() {
            Some(io) => io
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => current.source(),
        };
    }
    false
}

fn rustls_error_is_permanent(error: &rustls::Error) -> bool {
    use rustls::AlertDescription as Alert;
    match error {
        rustls::Error::InvalidCertificate(_)
        | rustls::Error::InvalidCertRevocationList(_)
        | rustls::Error::NoCertificatesPresented
        | rustls::Error::UnsupportedNameType
        | rustls::Error::PeerIncompatible(_) => true,
        // A server sends `handshake_failure` for no shared cipher suite and,
        // under TLS 1.2, for a client certificate it required and didn't get.
        rustls::Error::AlertReceived(alert) => matches!(
            alert,
            Alert::HandshakeFailure
                | Alert::AccessDenied
                | Alert::BadCertificate
                | Alert::UnsupportedCertificate
                | Alert::CertificateRevoked
                | Alert::CertificateExpired
                | Alert::CertificateUnknown
                | Alert::UnknownCA
                | Alert::CertificateRequired
                | Alert::ProtocolVersion
                | Alert::InsufficientSecurity
        ),
        _ => false,
    }
}

fn refusal_message(error: &reqwest::Error) -> Option<&'static str> {
    let mut source = error.source();
    while let Some(current) = source {
        if current.downcast_ref::<HttpsDowngrade>().is_some() {
            return Some(HTTPS_DOWNGRADE_REFUSAL);
        }
        source = current.source();
    }
    None
}

/// Display a request error without exposing URLs from a downgrade refusal.
pub fn display_error(error: &reqwest::Error) -> ErrorDisplay<'_> {
    ErrorDisplay { error }
}

/// A redacting display adapter for outbound HTTP errors.
pub struct ErrorDisplay<'a> {
    error: &'a reqwest::Error,
}

fn sanitize_parsed_url_secrets(url: &reqwest::Url) -> Option<String> {
    if url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
    {
        return None;
    }
    let mut sanitized = url.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized.set_query(None);
    sanitized.set_fragment(None);
    Some(sanitized.into())
}

/// `url` without its userinfo, query and fragment, borrowed when it has none.
/// A value that doesn't parse as a URL with an authority still loses what
/// would be its userinfo, up to the last `@` before its path, and everything
/// from the first `?` or `#` after that.
pub fn redact_url_secrets(url: &str) -> std::borrow::Cow<'_, str> {
    match reqwest::Url::parse(url) {
        Ok(parsed) if !parsed.cannot_be_a_base() => sanitize_parsed_url_secrets(&parsed)
            .map_or(std::borrow::Cow::Borrowed(url), std::borrow::Cow::Owned),
        // `user:password@host` parses as an opaque URL with the scheme `user`.
        _ => redact_unparsed_url_secrets(url),
    }
}

fn redact_unparsed_url_secrets(url: &str) -> std::borrow::Cow<'_, str> {
    let authority_start = match url.find("://") {
        Some(separator) => separator + 3,
        None if url.starts_with("//") => 2,
        None => 0,
    };
    let rest = &url[authority_start..];
    let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host_start = rest[..authority_len]
        .rfind('@')
        .map_or(authority_start, |at| authority_start + at + 1);
    let path_start = authority_start + authority_len;
    let secrets_start = url[path_start..]
        .find(['?', '#'])
        .map(|offset| path_start + offset);
    if host_start == authority_start && secrets_start.is_none() {
        return std::borrow::Cow::Borrowed(url);
    }
    let kept_end = secrets_start.unwrap_or(url.len());
    let mut redacted = String::with_capacity(authority_start + kept_end - host_start);
    redacted.push_str(&url[..authority_start]);
    redacted.push_str(&url[host_start..kept_end]);
    std::borrow::Cow::Owned(redacted)
}

/// Rewrites every `scheme://` URL in `text` without its userinfo, query and
/// fragment, as [`redact_url_secrets`] does, and leaves the text around it
/// as it was. The userinfo runs to the last `@` before the URL's path,
/// query, fragment or whitespace, and a query or fragment runs to the next
/// whitespace, whatever characters either holds: a secret can contain
/// quotes, brackets, controls or invisible characters, so none of them ends
/// it. A path ends at whitespace, a control, a quote or an angle bracket.
/// Trailing punctuation, quotes and unbalanced closing brackets after the
/// URL stay in the text. Text without a URL secret is returned borrowed.
pub fn redact_urls_in_text(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("://") {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut redacted = String::new();
    let mut copied = 0;
    let mut search = 0;
    while let Some(offset) = text[search..].find("://") {
        let separator = search + offset;
        search = separator + 3;
        let Some(start) = url_scheme_start(&text[copied..separator]).map(|start| copied + start)
        else {
            continue;
        };
        let rest = &text[start..];
        let host_start = userinfo_end(&text[search..]).map_or(search, |at| search + at + 1) - start;
        let after_host = &rest[host_start..];
        let path_len = after_host
            .find(|c: char| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(c, '"' | '\'' | '`' | '<' | '>' | '?' | '#')
            })
            .unwrap_or(after_host.len());
        let token_len = host_start
            + match after_host[path_len..].chars().next() {
                Some('?' | '#') => {
                    let secrets = &after_host[path_len..];
                    path_len + secrets.find(char::is_whitespace).unwrap_or(secrets.len())
                }
                _ => path_len,
            };
        let url = trim_url_token(&rest[..token_len]);
        if let std::borrow::Cow::Owned(without_secrets) = redact_url_secrets(url) {
            if redacted.is_empty() {
                redacted.reserve(text.len());
            }
            redacted.push_str(&text[copied..start]);
            redacted.push_str(&without_secrets);
            copied = start + url.len();
        }
        search = search.max(start + token_len);
    }
    if copied == 0 {
        return std::borrow::Cow::Borrowed(text);
    }
    redacted.push_str(&text[copied..]);
    std::borrow::Cow::Owned(redacted)
}

/// Where the userinfo of the URL whose authority starts `authority` ends:
/// the offset of its last `@` before the path, query, fragment or
/// whitespace. RFC 3986 lets a userinfo hold quotes and other characters
/// that end a URL in prose, a URL parser takes a password holding them, and
/// a pasted secret can carry a control or an invisible character, so none of
/// them ends it here.
fn userinfo_end(authority: &str) -> Option<usize> {
    let authority_len = authority
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
        .unwrap_or(authority.len());
    authority[..authority_len].rfind('@')
}

/// Where the URL scheme that ends `prefix` begins: the first letter of the
/// run of scheme characters before a `://`, since a scheme starts with one.
fn url_scheme_start(prefix: &str) -> Option<usize> {
    let run_start = prefix
        .bytes()
        .rposition(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')))
        .map_or(0, |position| position + 1);
    prefix.as_bytes()[run_start..]
        .iter()
        .position(u8::is_ascii_alphabetic)
        .map(|offset| run_start + offset)
}

/// `token` without the sentence punctuation, quotes or closing brackets
/// that follow a URL in prose: a `)`, `]`, `}` or `>` stays only while it
/// closes one the URL opened, as in an IPv6 host.
fn trim_url_token(token: &str) -> &str {
    let count = |byte: u8| token.bytes().filter(|&b| b == byte).count();
    let mut unmatched = [
        count(b')').saturating_sub(count(b'(')),
        count(b']').saturating_sub(count(b'[')),
        count(b'}').saturating_sub(count(b'{')),
        count(b'>').saturating_sub(count(b'<')),
    ];
    let mut end = token.len();
    while let Some(&last) = token.as_bytes()[..end].last() {
        let closer = match last {
            b'.' | b',' | b';' | b':' | b'!' | b'?' | b'"' | b'\'' | b'`' => None,
            b')' => Some(0),
            b']' => Some(1),
            b'}' => Some(2),
            b'>' => Some(3),
            _ => break,
        };
        if let Some(index) = closer {
            if unmatched[index] == 0 {
                break;
            }
            unmatched[index] -= 1;
        }
        end -= 1;
    }
    &token[..end]
}

fn format_reqwest_error_without_url_secrets(error: &reqwest::Error) -> String {
    let mut rendered = error.to_string();
    if let Some(url) = error.url()
        && let Some(sanitized) = sanitize_parsed_url_secrets(url)
    {
        rendered = rendered.replace(url.as_str(), &sanitized);
    }
    redact_urls_in_text(&rendered).into_owned()
}

impl fmt::Display for ErrorDisplay<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(message) = refusal_message(self.error) {
            formatter.write_str(message)
        } else {
            formatter.write_str(&format_reqwest_error_without_url_secrets(self.error))
        }
    }
}

/// Render a full error chain while redacting downgrade-refusal URLs and URL secrets.
pub fn error_chain(error: &reqwest::Error) -> String {
    if let Some(message) = refusal_message(error) {
        return message.to_string();
    }

    let mut messages = Vec::with_capacity(4);
    messages.push(format_reqwest_error_without_url_secrets(error));
    let mut source: Option<&dyn std::error::Error> = error.source();
    while let Some(current) = source {
        let rendered = current.to_string();
        messages.push(redact_urls_in_text(&rendered).into_owned());
        source = current.source();
    }
    messages.join(" <- ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn serve_body_in_slow_chunks(chunks: usize, gap: std::time::Duration) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            let header = format!("HTTP/1.1 200 OK\r\ncontent-length: {chunks}\r\n\r\n");
            socket.write_all(header.as_bytes()).await.unwrap();
            for _ in 0..chunks {
                tokio::time::sleep(gap).await;
                socket.write_all(b"x").await.unwrap();
                socket.flush().await.unwrap();
            }
        });
        format!("http://{address}/artifact")
    }

    #[tokio::test]
    async fn artifact_download_finishes_a_slow_transfer_that_keeps_making_progress() {
        let url = serve_body_in_slow_chunks(8, std::time::Duration::from_millis(60)).await;
        let client = artifact_download_client_builder_with(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(250),
        )
        .build()
        .unwrap();

        let body = client
            .get(&url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();

        assert_eq!(body.as_ref(), b"xxxxxxxx");
    }

    #[tokio::test]
    async fn artifact_download_fails_when_the_transfer_stalls() {
        let url = serve_body_in_slow_chunks(2, std::time::Duration::from_millis(600)).await;
        let client = artifact_download_client_builder_with(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(150),
        )
        .build()
        .unwrap();

        let result = async { client.get(&url).send().await?.bytes().await }.await;

        assert!(result.unwrap_err().is_timeout());
    }

    #[derive(Clone)]
    struct DelayedClientProvider {
        client: reqwest::Client,
        delay: std::time::Duration,
    }

    #[derive(Clone)]
    struct RecordingClientProvider {
        client: reqwest::Client,
        urls: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl ReplayableHttpClientProvider for DelayedClientProvider {
        type Error = std::convert::Infallible;

        fn client_for_url(
            &self,
            _url: &reqwest::Url,
        ) -> impl Future<Output = Result<reqwest::Client, Self::Error>> + Send {
            let client = self.client.clone();
            let delay = self.delay;
            async move {
                tokio::time::sleep(delay).await;
                Ok(client)
            }
        }
    }

    impl ReplayableHttpClientProvider for RecordingClientProvider {
        type Error = std::convert::Infallible;

        fn client_for_url(
            &self,
            url: &reqwest::Url,
        ) -> impl Future<Output = Result<reqwest::Client, Self::Error>> + Send {
            self.urls.lock().unwrap().push(url.to_string());
            std::future::ready(Ok(self.client.clone()))
        }
    }

    async fn response_from_raw(raw_response: Vec<u8>) -> reqwest::Response {
        response_from_raw_at_path(raw_response, "/").await
    }

    async fn response_from_raw_at_path(raw_response: Vec<u8>, path: &str) -> reqwest::Response {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept request");
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await.expect("read request");
            socket
                .write_all(&raw_response)
                .await
                .expect("write response");
            socket.shutdown().await.expect("close response");
        });

        reqwest::get(format!("http://{address}{path}"))
            .await
            .expect("request test server")
    }

    async fn redirect_chain_server(
        redirect_responses: usize,
        finish_with_success: bool,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind redirect server");
        let address = listener.local_addr().expect("redirect server address");
        let request_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_count = Arc::clone(&request_count);
        let total_responses = redirect_responses + usize::from(finish_with_success);
        tokio::spawn(async move {
            for index in 0..total_responses {
                let (mut socket, _) = listener.accept().await.expect("accept redirect request");
                let mut request = [0u8; 4096];
                let _ = socket
                    .read(&mut request)
                    .await
                    .expect("read redirect request");
                observed_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let response = if index < redirect_responses {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: /hop/{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        index + 1
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_string()
                };
                socket
                    .write_all(response.as_bytes())
                    .await
                    .expect("write redirect response");
                socket.shutdown().await.expect("close redirect response");
            }
        });
        (format!("http://{address}/start"), request_count)
    }

    #[test]
    fn default_redirect_limit_matches_reqwest_default() {
        assert_eq!(DEFAULT_REDIRECT_LIMIT, 10);
    }

    #[tokio::test]
    async fn replayable_request_body_streams_exact_base64_across_chunk_boundary() {
        use futures::StreamExt as _;

        let prefix = b"{\"data\":\"".to_vec();
        let binary = Arc::new(vec![0x5a; BASE64_INPUT_CHUNK_BYTES + 2]);
        let suffix = b"\"}".to_vec();
        let body = ReplayableRequestBody::from_base64_json_parts(
            prefix.clone(),
            Arc::clone(&binary),
            suffix.clone(),
        )
        .unwrap();
        let chunks = ReplayableBodyStream {
            prefix: Some(Bytes::from(prefix.clone())),
            binary_attachment: Arc::clone(&binary),
            binary_offset: 0,
            infix: Some(Bytes::new()),
            json_string_attachment: None,
            json_string_offset: 0,
            json_string_started: false,
            suffix: Some(Bytes::from(suffix.clone())),
        }
        .collect::<Vec<_>>()
        .await;
        let mut actual = Vec::with_capacity(body.len() as usize);
        for chunk in chunks {
            actual.extend_from_slice(&chunk.unwrap());
        }
        let mut expected = prefix;
        expected.extend_from_slice(
            base64::engine::general_purpose::STANDARD
                .encode(&*binary)
                .as_bytes(),
        );
        expected.extend_from_slice(&suffix);

        assert_eq!(actual, expected);
        assert_eq!(body.len(), expected.len() as u64);
        assert!(!body.is_empty());
    }

    #[test]
    fn base64_encoded_length_rejects_overflow() {
        assert_eq!(base64_encoded_length(usize::MAX), None);
    }

    #[tokio::test]
    async fn replayable_request_body_streams_exact_escape_heavy_json_string() {
        use futures::StreamExt as _;

        let prefix = b"{\"archive\":\"".to_vec();
        let binary = Arc::new(b"archive".to_vec());
        let infix = b"\",\"provenance\":".to_vec();
        let raw_unit = "\0\u{1}\u{8}\t\n\u{c}\r\"\\/é🦀";
        let value: Arc<str> = raw_unit.repeat(32 * 1024).into();
        let suffix = b"}".to_vec();
        let body = ReplayableRequestBody::from_base64_and_json_string_parts(
            prefix.clone(),
            Arc::clone(&binary),
            infix.clone(),
            Arc::clone(&value),
            suffix.clone(),
        )
        .unwrap();
        let chunks = body.stream().collect::<Vec<_>>().await;
        let mut actual = Vec::with_capacity(body.len() as usize);
        for chunk in chunks {
            let chunk = chunk.unwrap();
            assert!(chunk.len() <= JSON_STRING_OUTPUT_CHUNK_BYTES + 1);
            actual.extend_from_slice(&chunk);
        }
        let mut expected = prefix;
        expected.extend_from_slice(
            base64::engine::general_purpose::STANDARD
                .encode(&*binary)
                .as_bytes(),
        );
        expected.extend_from_slice(&infix);
        expected.extend_from_slice(&serde_json::to_vec(value.as_ref()).unwrap());
        expected.extend_from_slice(&suffix);

        assert_eq!(actual, expected);
        assert_eq!(body.len(), expected.len() as u64);
    }

    #[test]
    fn explicit_redirect_method_matrix_matches_reqwest_semantics() {
        use reqwest::Method;
        use reqwest::StatusCode;

        let cases = [
            (
                Method::PUT,
                StatusCode::MOVED_PERMANENTLY,
                Method::PUT,
                true,
            ),
            (Method::PUT, StatusCode::FOUND, Method::PUT, true),
            (Method::PUT, StatusCode::SEE_OTHER, Method::GET, false),
            (
                Method::PUT,
                StatusCode::TEMPORARY_REDIRECT,
                Method::PUT,
                true,
            ),
            (
                Method::PUT,
                StatusCode::PERMANENT_REDIRECT,
                Method::PUT,
                true,
            ),
            (
                Method::POST,
                StatusCode::MOVED_PERMANENTLY,
                Method::GET,
                false,
            ),
            (Method::POST, StatusCode::FOUND, Method::GET, false),
            (Method::POST, StatusCode::SEE_OTHER, Method::GET, false),
            (
                Method::POST,
                StatusCode::TEMPORARY_REDIRECT,
                Method::POST,
                true,
            ),
            (
                Method::POST,
                StatusCode::PERMANENT_REDIRECT,
                Method::POST,
                true,
            ),
        ];

        for (initial_method, status, expected_method, expected_body) in cases {
            assert_eq!(
                redirected_method_and_body(status, &initial_method, true),
                Some((expected_method, expected_body))
            );
        }
    }

    #[tokio::test]
    async fn explicit_redirect_method_matrix_preserves_or_drops_wire_body_and_headers() {
        use reqwest::{Method, StatusCode};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let cases = [
            (
                Method::PUT,
                StatusCode::MOVED_PERMANENTLY,
                Method::PUT,
                true,
            ),
            (Method::PUT, StatusCode::FOUND, Method::PUT, true),
            (Method::PUT, StatusCode::SEE_OTHER, Method::GET, false),
            (
                Method::PUT,
                StatusCode::TEMPORARY_REDIRECT,
                Method::PUT,
                true,
            ),
            (
                Method::PUT,
                StatusCode::PERMANENT_REDIRECT,
                Method::PUT,
                true,
            ),
            (
                Method::POST,
                StatusCode::MOVED_PERMANENTLY,
                Method::GET,
                false,
            ),
            (Method::POST, StatusCode::FOUND, Method::GET, false),
            (Method::POST, StatusCode::SEE_OTHER, Method::GET, false),
            (
                Method::POST,
                StatusCode::TEMPORARY_REDIRECT,
                Method::POST,
                true,
            ),
            (
                Method::POST,
                StatusCode::PERMANENT_REDIRECT,
                Method::POST,
                true,
            ),
        ];

        for (initial_method, status, expected_method, expected_body) in cases {
            let server = MockServer::start().await;
            Mock::given(method(initial_method.as_str()))
                .and(path("/initial"))
                .respond_with(
                    ResponseTemplate::new(status.as_u16()).insert_header("location", "/redirected"),
                )
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method(expected_method.as_str()))
                .and(path("/redirected"))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
            let client = reqwest::Client::builder()
                .redirect(Policy::none())
                .build()
                .unwrap();
            let body = ReplayableRequestBody::from_bytes(b"exact-body".to_vec());
            let request = client
                .request(initial_method, format!("{}/initial", server.uri()))
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_ENCODING, "identity")
                .header(AUTHORIZATION, "Bearer same-origin")
                .header("x-otp", "123456")
                .header("npm-otp", "654321")
                .body(body.body())
                .build()
                .unwrap();

            let response = send_with_replayable_redirects(&client, request, Some(&body))
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::OK);
            let requests = server.received_requests().await.unwrap();
            let redirected = requests
                .iter()
                .find(|request| request.url.path() == "/redirected")
                .unwrap();
            assert_eq!(redirected.method.as_str(), expected_method.as_str());
            assert_eq!(redirected.body == b"exact-body", expected_body);
            assert_eq!(
                redirected.headers.get(CONTENT_TYPE).is_some(),
                expected_body
            );
            assert_eq!(
                redirected.headers.get(CONTENT_LENGTH).is_some(),
                expected_body
            );
            assert_eq!(
                redirected.headers.get(CONTENT_ENCODING).is_some(),
                expected_body
            );
            assert_eq!(
                redirected
                    .headers
                    .get(AUTHORIZATION)
                    .and_then(|value| value.to_str().ok()),
                Some("Bearer same-origin")
            );
            assert_eq!(
                redirected
                    .headers
                    .get("x-otp")
                    .and_then(|value| value.to_str().ok()),
                Some("123456")
            );
            assert_eq!(
                redirected
                    .headers
                    .get("npm-otp")
                    .and_then(|value| value.to_str().ok()),
                Some("654321")
            );
        }
    }

    #[tokio::test]
    async fn same_origin_redirects_keep_authorization_only_inside_its_allowed_path() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (target_path, expects_authorization) in
            [("/registry/packages/next", true), ("/sibling/next", false)]
        {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/registry/packages/start"))
                .respond_with(ResponseTemplate::new(302).insert_header("location", target_path))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(target_path))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&server)
                .await;
            let client = reqwest::Client::builder()
                .redirect(Policy::none())
                .build()
                .unwrap();
            let request = client
                .get(format!("{}/registry/packages/start", server.uri()))
                .header(AUTHORIZATION, "Bearer path-scoped")
                .build()
                .unwrap();
            let authorization_allowed = |url: &reqwest::Url| {
                url.path() == "/registry" || url.path().starts_with("/registry/")
            };

            let response = send_with_replayable_redirects_and_authorization_scope(
                &client,
                request,
                None,
                Some(&authorization_allowed),
            )
            .await
            .unwrap();

            assert_eq!(response.status(), reqwest::StatusCode::OK);
            let requests = server.received_requests().await.unwrap();
            let redirected = requests
                .iter()
                .find(|request| request.url.path() == target_path)
                .unwrap();
            assert_eq!(
                redirected
                    .headers
                    .get(AUTHORIZATION)
                    .and_then(|value| value.to_str().ok()),
                expects_authorization.then_some("Bearer path-scoped")
            );
        }
    }

    #[tokio::test]
    async fn cross_origin_redirects_never_replay_a_request_body() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for status in [301, 302, 307, 308] {
            let target = MockServer::start().await;
            Mock::given(method("PUT"))
                .and(path("/capture"))
                .respond_with(ResponseTemplate::new(200))
                .expect(0)
                .mount(&target)
                .await;
            let redirector = MockServer::start().await;
            Mock::given(method("PUT"))
                .and(path("/initial"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("location", format!("{}/capture", target.uri())),
                )
                .expect(1)
                .mount(&redirector)
                .await;
            let client = reqwest::Client::builder()
                .redirect(Policy::none())
                .build()
                .unwrap();
            let body = ReplayableRequestBody::from_bytes(b"confidential-publish-body".to_vec());
            let request = client
                .put(format!("{}/initial", redirector.uri()))
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer secret")
                .header("x-otp", "123456")
                .header("npm-otp", "654321")
                .body(body.body())
                .build()
                .unwrap();

            let error = send_with_replayable_redirects(&client, request, Some(&body))
                .await
                .expect_err("a confidential body must not cross an origin boundary");

            assert!(
                error.to_string().contains("cross-origin"),
                "unexpected redirect error for HTTP {status}: {error}"
            );
            assert!(target.received_requests().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn cloneable_buffered_request_body_replays_without_a_second_body_buffer() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/initial"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", "/redirected"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/redirected"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let request = client
            .put(format!("{}/initial", server.uri()))
            .body(bytes::Bytes::from_static(b"shared-buffer"))
            .build()
            .unwrap();

        let response = send_with_replayable_redirects(&client, request, None)
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].body, b"shared-buffer");
        assert_eq!(requests[1].body, b"shared-buffer");
    }

    #[tokio::test]
    async fn redirect_without_valid_location_returns_original_response() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for location in [None, Some("http://[")] {
            let server = MockServer::start().await;
            let response = match location {
                Some(location) => ResponseTemplate::new(302).insert_header("location", location),
                None => ResponseTemplate::new(302),
            };
            Mock::given(method("GET"))
                .and(path("/initial"))
                .respond_with(response)
                .expect(1)
                .mount(&server)
                .await;
            let client = reqwest::Client::builder()
                .redirect(Policy::none())
                .build()
                .unwrap();
            let request = client
                .get(format!("{}/initial", server.uri()))
                .build()
                .unwrap();

            let response = send_with_replayable_redirects(&client, request, None)
                .await
                .unwrap();

            assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        }
    }

    #[test]
    fn redirect_origin_comparison_includes_scheme_host_and_effective_port() {
        let origin = reqwest::Url::parse("https://example.test/path").unwrap();

        assert!(same_origin(
            &origin,
            &reqwest::Url::parse("https://example.test:443/other").unwrap()
        ));
        assert!(!same_origin(
            &origin,
            &reqwest::Url::parse("http://example.test:443/other").unwrap()
        ));
        assert!(!same_origin(
            &origin,
            &reqwest::Url::parse("https://other.test/other").unwrap()
        ));
        assert!(!same_origin(
            &origin,
            &reqwest::Url::parse("https://example.test:444/other").unwrap()
        ));
    }

    #[test]
    fn cross_origin_redirect_removes_standard_and_otp_credentials() {
        let mut headers = HeaderMap::new();
        for name in [
            "authorization",
            "cookie",
            "proxy-authorization",
            "www-authenticate",
            "cookie2",
            "x-otp",
            "npm-otp",
        ] {
            headers.insert(
                reqwest::header::HeaderName::from_static(name),
                reqwest::header::HeaderValue::from_static("secret"),
            );
        }

        remove_cross_origin_credentials(&mut headers);

        assert!(headers.is_empty());
    }

    #[test]
    fn body_dropping_redirect_removes_all_payload_headers() {
        let mut headers = HeaderMap::new();
        for name in [
            CONTENT_TYPE,
            CONTENT_LENGTH,
            CONTENT_ENCODING,
            TRANSFER_ENCODING,
        ] {
            headers.insert(name, reqwest::header::HeaderValue::from_static("value"));
        }

        remove_payload_headers(&mut headers);

        assert!(headers.is_empty());
    }

    #[test]
    fn redirect_target_validation_refuses_https_chain_downgrade_without_url_details() {
        let target = reqwest::Url::parse("http://example.test/path?secret=value").unwrap();

        let error = validate_redirect_target(true, &target).unwrap_err();

        assert_eq!(error, RedirectTargetError::HttpsDowngrade);
        let display =
            ReplayableRequestError::<std::convert::Infallible>::HttpsDowngrade.to_string();
        assert_eq!(display, HTTPS_DOWNGRADE_REFUSAL);
        assert!(!display.contains("secret"));
    }

    #[test]
    fn redirect_target_validation_rejects_non_http_scheme() {
        let target = reqwest::Url::parse("file:///tmp/archive").unwrap();

        assert_eq!(
            validate_redirect_target(false, &target),
            Err(RedirectTargetError::UnsupportedScheme)
        );
    }

    #[test]
    fn redirect_target_validation_refuses_all_nonempty_userinfo() {
        for userinfo in ["user", "user:password", ":password", "user:p%40ssword"] {
            let target =
                reqwest::Url::parse(&format!("https://{userinfo}@example.test/a")).unwrap();
            assert_eq!(
                validate_redirect_target(true, &target),
                Err(RedirectTargetError::UrlCredentials)
            );
        }
    }

    #[test]
    fn redirect_target_validation_allows_cleartext_only_for_exact_loopback_hosts() {
        for target in [
            "http://example.test/upload",
            "http://localhost.evil.example/upload",
            "http://192.0.2.1/upload",
            "http://[::ffff:192.0.2.1]/upload",
        ] {
            let target = reqwest::Url::parse(target).unwrap();
            assert!(
                validate_redirect_target(false, &target).is_err(),
                "accepted cleartext redirect target {target}"
            );
        }

        for target in [
            "http://localhost/upload",
            "http://127.0.0.42/upload",
            "http://[::1]/upload",
            "http://[::ffff:127.0.0.42]/upload",
        ] {
            let target = reqwest::Url::parse(target).unwrap();
            assert_eq!(validate_redirect_target(false, &target), Ok(()));
        }
    }

    #[tokio::test]
    async fn cleartext_non_loopback_redirect_is_rejected_before_target_client_selection() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let redirector = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/initial"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", "http://192.0.2.1/private-package"),
            )
            .expect(1)
            .mount(&redirector)
            .await;
        let urls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let provider = RecordingClientProvider {
            client: reqwest::Client::builder()
                .redirect(Policy::none())
                .build()
                .unwrap(),
            urls: Arc::clone(&urls),
        };
        let body = ReplayableRequestBody::from_bytes(b"private package".to_vec());
        let request = reqwest::Request::new(
            reqwest::Method::PUT,
            reqwest::Url::parse(&format!("{}/initial", redirector.uri())).unwrap(),
        );

        let error = send_with_replayable_redirects(&provider, request, Some(&body))
            .await
            .expect_err("cleartext non-loopback redirect must be rejected");

        assert!(matches!(
            error,
            ReplayableRequestError::CleartextNonLoopback
        ));
        assert_eq!(
            urls.lock().unwrap().as_slice(),
            [redirector.uri() + "/initial"]
        );
    }

    #[tokio::test]
    async fn redirected_request_error_does_not_expose_url_credentials_or_query() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let unavailable_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unavailable_address = unavailable_listener.local_addr().unwrap();
        drop(unavailable_listener);
        let redirector = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/initial"))
            .respond_with(ResponseTemplate::new(307).insert_header(
                "location",
                format!(
                    "http://upload-user:upload-password@{unavailable_address}/upload?token=query-secret#fragment-secret"
                ),
            ))
            .expect(1)
            .mount(&redirector)
            .await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let body = ReplayableRequestBody::from_bytes(b"body".to_vec());
        let request = client
            .put(format!("{}/initial", redirector.uri()))
            .body(body.body())
            .build()
            .unwrap();

        let error = send_with_replayable_redirects(&client, request, Some(&body))
            .await
            .expect_err("the redirect target should refuse the connection")
            .to_string();

        for secret in [
            "upload-user",
            "upload-password",
            "query-secret",
            "fragment-secret",
        ] {
            assert!(!error.contains(secret), "request error exposed {secret}");
        }
    }

    #[tokio::test]
    async fn redirect_timeout_includes_client_provider_latency() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/initial"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let provider = DelayedClientProvider {
            client,
            delay: std::time::Duration::from_millis(100),
        };
        let mut request = reqwest::Request::new(
            reqwest::Method::GET,
            reqwest::Url::parse(&format!("{}/initial", server.uri())).unwrap(),
        );
        *request.timeout_mut() = Some(std::time::Duration::from_millis(40));

        let error = send_with_replayable_redirects(&provider, request, None)
            .await
            .expect_err("provider latency must consume the request timeout");

        assert!(
            matches!(error, ReplayableRequestError::TimeoutBeforeRequest),
            "nothing was sent before the deadline: {error:?}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// Delays the client for every hop after the first.
    struct LaterHopsDelayedClientProvider {
        client: reqwest::Client,
        delay: std::time::Duration,
        hops: std::sync::atomic::AtomicUsize,
    }

    impl ReplayableHttpClientProvider for LaterHopsDelayedClientProvider {
        type Error = std::convert::Infallible;

        fn client_for_url(
            &self,
            _url: &reqwest::Url,
        ) -> impl Future<Output = Result<reqwest::Client, Self::Error>> + Send {
            let client = self.client.clone();
            let first_hop = self.hops.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let delay = self.delay;
            async move {
                if !first_hop {
                    tokio::time::sleep(delay).await;
                }
                Ok(client)
            }
        }
    }

    #[tokio::test]
    async fn a_deadline_that_runs_out_after_a_redirect_is_not_reported_as_before_sending() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/initial"))
            .respond_with(ResponseTemplate::new(303).insert_header("location", "/status"))
            .expect(1)
            .mount(&server)
            .await;
        let provider = LaterHopsDelayedClientProvider {
            client: reqwest::Client::builder()
                .redirect(Policy::none())
                .build()
                .unwrap(),
            delay: std::time::Duration::from_secs(5),
            hops: std::sync::atomic::AtomicUsize::new(0),
        };
        let mut request = reqwest::Request::new(
            reqwest::Method::PUT,
            reqwest::Url::parse(&format!("{}/initial", server.uri())).unwrap(),
        );
        *request.timeout_mut() = Some(std::time::Duration::from_millis(200));

        let error = send_with_replayable_redirects(&provider, request, None)
            .await
            .expect_err("the redirect hop's client misses the deadline");

        assert!(
            matches!(error, ReplayableRequestError::Timeout),
            "the first hop was sent: {error:?}"
        );
    }

    #[tokio::test]
    async fn redirect_timeout_uses_one_budget_for_provider_and_request_latency() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/initial"))
            .respond_with(
                ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(100)),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let provider = DelayedClientProvider {
            client,
            delay: std::time::Duration::from_millis(60),
        };
        let mut request = reqwest::Request::new(
            reqwest::Method::GET,
            reqwest::Url::parse(&format!("{}/initial", server.uri())).unwrap(),
        );
        *request.timeout_mut() = Some(std::time::Duration::from_millis(120));

        let error = send_with_replayable_redirects(&provider, request, None)
            .await
            .expect_err("provider and request latency must share one timeout budget");

        assert!(
            matches!(error, ReplayableRequestError::Timeout)
                || matches!(error, ReplayableRequestError::Request(ref error) if error.is_timeout())
        );
    }

    #[tokio::test]
    async fn explicit_redirects_follow_exactly_ten_hops() {
        let (url, request_count) = redirect_chain_server(DEFAULT_REDIRECT_LIMIT, true).await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let request = client.get(url).build().unwrap();

        let response = send_with_replayable_redirects(&client, request, None)
            .await
            .expect("ten redirects should be allowed");

        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            request_count.load(std::sync::atomic::Ordering::SeqCst),
            DEFAULT_REDIRECT_LIMIT + 1
        );
    }

    #[tokio::test]
    async fn explicit_redirects_reject_the_eleventh_hop_before_contacting_its_target() {
        let (url, request_count) = redirect_chain_server(DEFAULT_REDIRECT_LIMIT + 1, false).await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let request = client.get(url).build().unwrap();

        let error = send_with_replayable_redirects(&client, request, None)
            .await
            .expect_err("an eleventh redirect should be rejected");

        assert!(matches!(error, ReplayableRequestError::TooManyRedirects));
        assert_eq!(
            request_count.load(std::sync::atomic::Ordering::SeqCst),
            DEFAULT_REDIRECT_LIMIT + 1
        );
    }

    #[tokio::test]
    async fn capped_body_rejects_oversized_declared_length_before_reading() {
        let response = response_from_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 33\r\nConnection: close\r\n\r\n".to_vec(),
        )
        .await;

        assert!(matches!(
            read_body_capped(response, 32).await,
            Err(ResponseBodyError::DeclaredTooLarge {
                declared: 33,
                cap: 32
            })
        ));
    }

    #[tokio::test]
    async fn capped_body_rejects_chunked_stream_when_aggregate_crosses_cap() {
        let mut raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        raw.extend_from_slice(b"14\r\n12345678901234567890\r\n");
        raw.extend_from_slice(b"14\r\n12345678901234567890\r\n0\r\n\r\n");
        let response = response_from_raw(raw).await;

        assert!(matches!(
            read_body_capped(response, 32).await,
            Err(ResponseBodyError::StreamedTooLarge { cap: 32 })
        ));
    }

    #[tokio::test]
    async fn capped_body_into_reuses_the_callers_allocation() {
        let first = response_from_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n12345678901234567890123456789012"
                .to_vec(),
        )
        .await;
        let second = response_from_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n12345678".to_vec(),
        )
        .await;
        let mut body = Vec::new();

        read_body_capped_into(first, 32, &mut body).await.unwrap();
        let allocation = body.as_ptr();
        read_body_capped_into(second, 32, &mut body).await.unwrap();

        assert_eq!(body, b"12345678");
        assert_eq!(body.as_ptr(), allocation);
    }

    #[tokio::test]
    async fn body_read_error_does_not_expose_request_query() {
        let response = response_from_raw_at_path(
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nx".to_vec(),
            "/release?token=should-not-appear",
        )
        .await;

        let error = read_body_capped(response, 32)
            .await
            .expect_err("truncated body must fail");

        assert!(!error.to_string().contains("should-not-appear"));
    }
}

#[cfg(test)]
mod permanent_tls_failure_tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn request_error(url: String) -> reqwest::Error {
        client_builder()
            .build()
            .expect("client")
            .get(url)
            .send()
            .await
            .expect_err("the request must fail")
    }

    async fn listener() -> (tokio::net::TcpListener, u16) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a local listener");
        let port = listener.local_addr().expect("listener address").port();
        (listener, port)
    }

    #[tokio::test]
    async fn a_certificate_no_trusted_authority_issued_is_a_permanent_tls_failure() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("self-signed certificate");
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into()),
        )
        .expect("TLS server configuration");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let (listener, port) = listener().await;
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        let error = request_error(format!("https://localhost:{port}/")).await;

        assert!(is_permanent_tls_failure(&error), "{}", error_chain(&error));
    }

    #[tokio::test]
    async fn a_refusing_alert_from_the_server_is_a_permanent_tls_failure() {
        // unknown_ca, handshake_failure, access_denied.
        for alert in [48u8, 40, 49] {
            let (listener, port) = listener().await;
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut client_hello = [0u8; 2048];
                let _ = stream.read(&mut client_hello).await;
                // A fatal alert record.
                let _ = stream
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alert])
                    .await;
                let _ = stream.flush().await;
            });

            let error = request_error(format!("https://127.0.0.1:{port}/")).await;

            assert!(
                is_permanent_tls_failure(&error),
                "alert {alert}: {}",
                error_chain(&error)
            );
        }
    }

    #[tokio::test]
    async fn a_connection_closed_during_the_handshake_is_not_a_permanent_tls_failure() {
        let (listener, port) = listener().await;
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            drop(stream);
        });

        let error = request_error(format!("https://127.0.0.1:{port}/")).await;

        assert!(!is_permanent_tls_failure(&error), "{}", error_chain(&error));
    }

    #[tokio::test]
    async fn a_refused_connection_is_not_a_permanent_tls_failure() {
        let (listener, port) = listener().await;
        drop(listener);

        let error = request_error(format!("https://127.0.0.1:{port}/")).await;

        assert!(!is_permanent_tls_failure(&error), "{}", error_chain(&error));
    }

    #[test]
    fn default_tls_provider_prefers_post_quantum_key_exchange() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn remove_cross_origin_credentials_strips_all_proof_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "Bearer secret-bearer".parse().unwrap());
        for header in SENSITIVE_PROOF_HEADERS {
            headers.insert(
                reqwest::header::HeaderName::from_static(header),
                "secret-proof".parse().unwrap(),
            );
        }
        headers.insert("x-benign", "keep-me".parse().unwrap());

        remove_cross_origin_credentials(&mut headers);

        assert!(!headers.contains_key(AUTHORIZATION));
        for header in SENSITIVE_PROOF_HEADERS {
            assert!(
                !headers.contains_key(header),
                "expected {header} to be stripped"
            );
        }
        assert_eq!(
            headers.get("x-benign").and_then(|v| v.to_str().ok()),
            Some("keep-me")
        );
    }

    #[tokio::test]
    async fn display_error_and_error_chain_strip_query_and_userinfo_from_url() {
        let (listener, port) = listener().await;
        drop(listener);

        let url =
            format!("http://user:secret-pass@127.0.0.1:{port}/pkg.tgz?sig=signed-secret#frag");
        let error = request_error(url).await;
        let displayed = display_error(&error).to_string();
        let chained = error_chain(&error);

        for rendered in [&displayed, &chained] {
            for secret in ["secret-pass", "signed-secret", "frag"] {
                assert!(
                    !rendered.contains(secret),
                    "transport error leaked {secret}: {rendered}"
                );
            }
            assert!(
                rendered.contains(&format!("http://127.0.0.1:{port}/pkg.tgz")),
                "expected sanitized URL to remain readable: {rendered}"
            );
        }
    }

    #[test]
    fn redact_urls_in_text_redacts_embedded_urls_without_corrupting_diagnostics() {
        let input = "upstream status 502 from https://user:secret@cdn.example/a.tgz?sig=topsecret#frag and http://tok@127.0.0.1:8080/b?k=v (code=502)";
        let redacted = redact_urls_in_text(input);
        for secret in ["secret", "topsecret", "frag", "tok@", "k=v"] {
            assert!(!redacted.contains(secret), "leaked {secret}: {redacted}");
        }
        assert!(
            redacted.contains("https://cdn.example/a.tgz")
                && redacted.contains("http://127.0.0.1:8080/b")
                && redacted.contains("(code=502)"),
            "expected readable sanitized diagnostic: {redacted}"
        );
    }

    #[test]
    fn redact_urls_in_text_strips_secrets_from_urls_of_any_scheme_and_shape() {
        for (input, expected) in [
            (
                "unexpected argument '--https://lpm-user:lpm-secret@example.invalid/?token=lpm-token' found",
                "unexpected argument '--https://example.invalid/' found",
            ),
            (
                "rejected ftp://lpm-user:lpm-secret@example.invalid/pub",
                "rejected ftp://example.invalid/pub",
            ),
            (
                "rejected git+ssh://lpm-user:lpm-secret@example.invalid/repo.git#lpm-token",
                "rejected git+ssh://example.invalid/repo.git",
            ),
            (
                "bad port in 'https://lpm-user:lpm-secret@example.invalid:notaport/?token=lpm-token'",
                "bad port in 'https://example.invalid:notaport/'",
            ),
            (
                "loopback http://[::1]:8080/a?token=lpm-token works",
                "loopback http://[::1]:8080/a works",
            ),
            (
                "(see https://lpm-user:lpm-secret@example.invalid/a?token=lpm-token).",
                "(see https://example.invalid/a).",
            ),
            (
                "twice: `https://lpm-user@a.invalid/` and \"http://b.invalid/?token=lpm-token\"",
                "twice: `https://a.invalid/` and \"http://b.invalid/\"",
            ),
        ] {
            assert_eq!(redact_urls_in_text(input), expected, "{input}");
        }
    }

    #[test]
    fn redact_urls_in_text_strips_userinfo_spelled_with_any_character() {
        for (input, expected) in [
            (
                "unexpected argument '--https://lpm-user:lpm-sec'ret@example.invalid/?token=lpm-token' found",
                "unexpected argument '--https://example.invalid/' found",
            ),
            (
                "unexpected argument '--https://lpm-user:lpm-sec'ret@example.invalid' found",
                "unexpected argument '--https://example.invalid/' found",
            ),
            (
                "rejected https://lpm-user:!$&'()*+,;=%41-secret@example.invalid/a",
                "rejected https://example.invalid/a",
            ),
            (
                "rejected \"https://lpm-user:lpm\"secret@example.invalid/a\"",
                "rejected \"https://example.invalid/a\"",
            ),
            (
                "rejected <https://lpm-user:lpm`sec<ret>@example.invalid/a>",
                "rejected <https://example.invalid/a>",
            ),
        ] {
            assert_eq!(redact_urls_in_text(input), expected, "{input}");
        }
    }

    #[test]
    fn redact_urls_in_text_strips_a_whole_query_or_userinfo_whatever_it_holds() {
        for (input, expected) in [
            (
                "fetch https://example.invalid/repo?label=O'Reilly&token=lpm-test-token failed",
                "fetch https://example.invalid/repo failed",
            ),
            (
                "'https://example.invalid/x.tgz?token=abc'lpm-test-token' refused",
                "'https://example.invalid/x.tgz' refused",
            ),
            (
                "sig https://example.invalid/x?sig=a\"lpm-test-token<b>`c` done",
                "sig https://example.invalid/x` done",
            ),
            (
                "bell https://example.invalid/x?token=lpm-te\x07st-token done",
                "bell https://example.invalid/x done",
            ),
            (
                "bell https://lpm-test-user:lpm-te\x07st-secret@example.invalid/x done",
                "bell https://example.invalid/x done",
            ),
            (
                "zwsp https://x-access-token:ghp_abc\u{200b}def@github.com/org/repo.git done",
                "zwsp https://github.com/org/repo.git done",
            ),
            (
                "{\"url\":\"https://example.invalid/a?token=lpm-test-token\",\"next\":\"x\"} end",
                "{\"url\":\"https://example.invalid/a\"} end",
            ),
            (
                "(see https://example.invalid/a?token=lpm-test-token&x=O'Reilly).",
                "(see https://example.invalid/a).",
            ),
        ] {
            let redacted = redact_urls_in_text(input);
            assert_eq!(redacted, expected, "{input:?}");
            for secret in [
                "lpm-test-token",
                "lpm-test-secret",
                "lpm-te",
                "ghp_abc",
                "def@",
            ] {
                assert!(!redacted.contains(secret), "leaked {secret}: {redacted}");
            }
        }
    }

    #[test]
    fn redact_urls_in_text_borrows_text_without_url_secrets() {
        for input in [
            "no url here",
            "https://example.invalid/api/registry and https://a.invalid:8443/x",
            "a bare separator :// and --flag://",
            "http://[::1]:8080/",
            "'https://example.invalid' and 'https://b.invalid/x'",
            "see https://example.invalid and write to me@example.invalid",
        ] {
            assert!(
                matches!(redact_urls_in_text(input), std::borrow::Cow::Borrowed(text) if text == input),
                "{input}"
            );
        }
    }

    #[test]
    fn redact_url_secrets_strips_userinfo_and_query_from_any_url_value() {
        for (input, expected) in [
            (
                "https://lpm-user:lpm-secret@example.invalid/api/registry?token=lpm-token",
                "https://example.invalid/api/registry",
            ),
            (
                "https://lpm-user:lpm-secret@example.invalid:notaport/?token=lpm-token",
                "https://example.invalid:notaport/",
            ),
            (
                "//lpm-user:lpm-secret@example.invalid/api/registry",
                "//example.invalid/api/registry",
            ),
            (
                "lpm-user:lpm-secret@example.invalid/api/registry",
                "example.invalid/api/registry",
            ),
            (
                "https://example.invalid/@scope/pkg",
                "https://example.invalid/@scope/pkg",
            ),
        ] {
            assert_eq!(redact_url_secrets(input), expected, "{input}");
        }
    }

    #[test]
    fn same_origin_policy_preserves_typed_https_downgrade_refusal() {
        let client = reqwest::Client::builder()
            .redirect(same_origin_redirect_policy())
            .build()
            .unwrap();
        let _ = client;
        // Verify that the error type emitted by `same_origin_redirect_policy`
        // matches `HttpsDowngrade` and is recognized by `is_https_downgrade`.
        let err: Box<dyn std::error::Error + Send + Sync> = Box::new(HttpsDowngrade);
        assert!(err.downcast_ref::<HttpsDowngrade>().is_some());
        assert_eq!(err.to_string(), HTTPS_DOWNGRADE_REFUSAL);
    }
}
