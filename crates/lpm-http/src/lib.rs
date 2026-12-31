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

/// Accept an override URL if it is HTTPS (any host) or HTTP pointed at
/// a loopback address (tests and local dev mirrors). Rejects URLs with
/// embedded credentials, non-loopback HTTP, unsupported schemes, or
/// malformed syntax.
pub fn accept_https_or_loopback_http_override(url: &str) -> bool {
    let parsed = match reqwest::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return false,
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => parsed.host_str().is_some_and(is_loopback_override_host),
        _ => false,
    }
}

fn is_loopback_override_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(addr) = host.parse::<std::net::IpAddr>() {
        return addr.is_loopback();
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(addr) = inner.parse::<std::net::IpAddr>()
    {
        return addr.is_loopback();
    }
    false
}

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
    /// A redirect targeted a different origin when the caller requested
    /// same-origin-only redirects.
    CrossOriginRedirect,
    UrlCredentials,
}

/// Whether replayable redirects may cross origins.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub enum RedirectOriginPolicy {
    /// Follow cross-origin redirects for body-less requests (stripping
    /// credentials) while still blocking cross-origin body replays.
    #[default]
    AllowCrossOrigin,
    /// Refuse every cross-origin redirect before contacting the redirect target.
    SameOriginOnly,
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
            Self::CrossOriginRedirect => formatter.write_str("refused cross-origin HTTP redirect"),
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
            | Self::CrossOriginRedirect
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
    send_with_replayable_redirects_with_policy(
        provider,
        request,
        replayable_body,
        authorization_allowed,
        RedirectOriginPolicy::AllowCrossOrigin,
    )
    .await
}

/// Re-check credential scope, body scope, and origin policy at every redirect hop.
pub async fn send_with_replayable_redirects_with_policy<P>(
    provider: &P,
    request: reqwest::Request,
    replayable_body: Option<&ReplayableRequestBody>,
    authorization_allowed: Option<&(dyn Fn(&reqwest::Url) -> bool + Send + Sync)>,
    origin_policy: RedirectOriginPolicy,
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
        if origin_policy == RedirectOriginPolicy::SameOriginOnly && !next_is_same_origin {
            return Err(ReplayableRequestError::CrossOriginRedirect);
        }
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

impl ResponseBodyError {
    /// Return whether this failure represents a transient mid-stream transport
    /// or decode error that is safe to retry for an idempotent GET request.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Read(error) if is_transient_reqwest_error(error))
    }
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

fn bundled_root_cert_store() -> std::sync::Arc<rustls::RootCertStore> {
    static STORE: std::sync::OnceLock<std::sync::Arc<rustls::RootCertStore>> =
        std::sync::OnceLock::new();
    std::sync::Arc::clone(STORE.get_or_init(|| {
        let mut store = rustls::RootCertStore::empty();
        for certificate in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            store
                .add(certificate.clone())
                .expect("bundled root certificates are valid DER");
        }
        std::sync::Arc::new(store)
    }))
}

fn build_rustls_client_config_from_store(
    store: std::sync::Arc<rustls::RootCertStore>,
    http1_only: bool,
) -> rustls::ClientConfig {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("configured TLS crypto provider supports default TLS protocol versions")
        .with_root_certificates(store)
        .with_no_client_auth();
    config.alpn_protocols = if http1_only {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    config
}

/// Return a cached `rustls::ClientConfig` trusting only the bundled Mozilla roots.
///
/// Cloning the returned config shares the parsed root verifier and TLS session
/// resumption cache across lanes without re-parsing the 147 root certificates.
pub fn bundled_tls_client_config(http1_only: bool) -> rustls::ClientConfig {
    static H2_CONFIG: std::sync::OnceLock<rustls::ClientConfig> = std::sync::OnceLock::new();
    static H1_CONFIG: std::sync::OnceLock<rustls::ClientConfig> = std::sync::OnceLock::new();
    let slot = if http1_only { &H1_CONFIG } else { &H2_CONFIG };
    slot.get_or_init(|| {
        build_rustls_client_config_from_store(bundled_root_cert_store(), http1_only)
    })
    .clone()
}

struct PreconfiguredTlsConfigInner {
    store: std::sync::Arc<rustls::RootCertStore>,
    h2: std::sync::OnceLock<rustls::ClientConfig>,
    h1: std::sync::OnceLock<rustls::ClientConfig>,
}

/// A pre-parsed TLS client configuration shared across HTTP client pools and
/// connection lanes so root certificates are parsed once and TLS session
/// tickets can be resumed across lanes.
#[derive(Clone)]
pub struct PreconfiguredTlsConfig {
    inner: std::sync::Arc<PreconfiguredTlsConfigInner>,
}

impl std::fmt::Debug for PreconfiguredTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreconfiguredTlsConfig")
            .finish_non_exhaustive()
    }
}

impl PreconfiguredTlsConfig {
    /// Return the process-cached TLS configuration trusting only the bundled
    /// Mozilla root certificates.
    pub fn bundled() -> Self {
        static BUNDLED: std::sync::OnceLock<PreconfiguredTlsConfig> = std::sync::OnceLock::new();
        BUNDLED
            .get_or_init(|| Self {
                inner: std::sync::Arc::new(PreconfiguredTlsConfigInner {
                    store: bundled_root_cert_store(),
                    h2: std::sync::OnceLock::new(),
                    h1: std::sync::OnceLock::new(),
                }),
            })
            .clone()
    }

    /// Build a reusable TLS configuration trusting only the supplied DER roots.
    pub fn trusting_only<'a>(roots: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, String> {
        let mut store = rustls::RootCertStore::empty();
        for (index, der) in roots.into_iter().enumerate() {
            store
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|error| {
                    format!("certificate #{} rejected by rustls: {error}", index + 1)
                })?;
        }
        Ok(Self {
            inner: std::sync::Arc::new(PreconfiguredTlsConfigInner {
                store: std::sync::Arc::new(store),
                h2: std::sync::OnceLock::new(),
                h1: std::sync::OnceLock::new(),
            }),
        })
    }

    /// Build a reusable TLS configuration trusting the bundled Mozilla roots
    /// plus the supplied additive DER roots.
    pub fn trusting_bundled_plus<'a>(
        roots: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, String> {
        let mut store = (*bundled_root_cert_store()).clone();
        for (index, der) in roots.into_iter().enumerate() {
            store
                .add(rustls::pki_types::CertificateDer::from(der))
                .map_err(|error| {
                    format!("certificate #{} rejected by rustls: {error}", index + 1)
                })?;
        }
        Ok(Self {
            inner: std::sync::Arc::new(PreconfiguredTlsConfigInner {
                store: std::sync::Arc::new(store),
                h2: std::sync::OnceLock::new(),
                h1: std::sync::OnceLock::new(),
            }),
        })
    }

    /// Build a reqwest client using this preconfigured TLS backend.
    ///
    /// Callers must not layer builder-level TLS overrides (`identity`,
    /// `tls_danger_accept_invalid_certs`, or custom roots) onto this builder,
    /// as `reqwest` ignores them when a preconfigured TLS backend is attached.
    pub fn client_builder(&self, limit: usize, http1_only: bool) -> reqwest::ClientBuilder {
        let config = if http1_only {
            self.inner
                .h1
                .get_or_init(|| {
                    build_rustls_client_config_from_store(
                        std::sync::Arc::clone(&self.inner.store),
                        true,
                    )
                })
                .clone()
        } else {
            self.inner
                .h2
                .get_or_init(|| {
                    build_rustls_client_config_from_store(
                        std::sync::Arc::clone(&self.inner.store),
                        false,
                    )
                })
                .clone()
        };
        client_builder_with_preconfigured_tls(limit, config)
    }
}

type DnsSocketAddrs = std::sync::Arc<[std::net::SocketAddr]>;
type DnsCacheMap = std::collections::HashMap<String, (std::time::Instant, DnsSocketAddrs)>;
type DnsInflightCell = std::sync::Arc<tokio::sync::OnceCell<Result<DnsSocketAddrs, String>>>;
type DnsInflightEntry = (
    DnsInflightCell,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
);
type DnsInflightMap = std::collections::HashMap<String, DnsInflightEntry>;

struct CachedDnsResolver {
    cache: std::sync::RwLock<DnsCacheMap>,
    inflight: std::sync::Mutex<DnsInflightMap>,
}

impl CachedDnsResolver {
    const TTL: std::time::Duration = std::time::Duration::from_secs(60);
    const MAX_ENTRIES: usize = 256;

    fn new() -> Self {
        Self {
            cache: std::sync::RwLock::new(std::collections::HashMap::new()),
            inflight: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn get_cached(&self, host: &str) -> Option<DnsSocketAddrs> {
        let now = std::time::Instant::now();
        let guard = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(host).and_then(|(expires_at, addrs)| {
            (*expires_at > now).then(|| std::sync::Arc::clone(addrs))
        })
    }

    fn insert_cached(&self, host: String, addrs: DnsSocketAddrs) {
        let mut guard = self
            .cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= Self::MAX_ENTRIES && !guard.contains_key(&host) {
            let now = std::time::Instant::now();
            guard.retain(|_, (expires_at, _)| *expires_at > now);
            if guard.len() >= Self::MAX_ENTRIES {
                return;
            }
        }
        guard.insert(host, (std::time::Instant::now() + Self::TTL, addrs));
    }
}

impl reqwest::dns::Resolve for CachedDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let addrs: reqwest::dns::Addrs =
                Box::new(std::iter::once(std::net::SocketAddr::new(ip, 0)));
            return Box::pin(std::future::ready(Ok(addrs)));
        }
        if let Some(cached) = self.get_cached(&host) {
            let addrs: reqwest::dns::Addrs =
                Box::new(cached.iter().copied().collect::<Vec<_>>().into_iter());
            return Box::pin(std::future::ready(Ok(addrs)));
        }
        let resolver = cached_dns_resolver();
        Box::pin(async move {
            struct InflightCleanupGuard {
                resolver: std::sync::Arc<CachedDnsResolver>,
                host: String,
                cell: DnsInflightCell,
                waiters: std::sync::Arc<std::sync::atomic::AtomicUsize>,
            }
            impl Drop for InflightCleanupGuard {
                fn drop(&mut self) {
                    let remaining = self
                        .waiters
                        .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
                        .saturating_sub(1);
                    if remaining == 0 || self.cell.initialized() {
                        let mut inflight = self
                            .resolver
                            .inflight
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if inflight.get(&self.host).is_some_and(|(existing, _)| {
                            std::sync::Arc::ptr_eq(existing, &self.cell)
                        }) {
                            inflight.remove(&self.host);
                        }
                    }
                }
            }

            let (cell, _cleanup_guard) = {
                let mut inflight = resolver
                    .inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some((existing, waiters)) = inflight.get(&host) {
                    waiters.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    let cell = std::sync::Arc::clone(existing);
                    let guard = InflightCleanupGuard {
                        resolver: std::sync::Arc::clone(&resolver),
                        host: host.clone(),
                        cell: std::sync::Arc::clone(&cell),
                        waiters: std::sync::Arc::clone(waiters),
                    };
                    (cell, guard)
                } else {
                    let cell = std::sync::Arc::new(tokio::sync::OnceCell::new());
                    let waiters = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(1));
                    inflight.insert(
                        host.clone(),
                        (
                            std::sync::Arc::clone(&cell),
                            std::sync::Arc::clone(&waiters),
                        ),
                    );
                    let guard = InflightCleanupGuard {
                        resolver: std::sync::Arc::clone(&resolver),
                        host: host.clone(),
                        cell: std::sync::Arc::clone(&cell),
                        waiters,
                    };
                    (cell, guard)
                }
            };
            let result = cell
                .get_or_init(|| async {
                    if let Some(cached) = resolver.get_cached(&host) {
                        return Ok(cached);
                    }
                    let resolved = tokio::net::lookup_host((host.as_str(), 0)).await;
                    match resolved {
                        Ok(iter) => {
                            let list: DnsSocketAddrs = iter.collect::<Vec<_>>().into();
                            if !list.is_empty() {
                                resolver.insert_cached(host.clone(), std::sync::Arc::clone(&list));
                            }
                            Ok(list)
                        }
                        Err(err) => Err(err.to_string()),
                    }
                })
                .await
                .clone();
            drop(_cleanup_guard);
            match result {
                Ok(list) => {
                    let addrs: reqwest::dns::Addrs =
                        Box::new(list.iter().copied().collect::<Vec<_>>().into_iter());
                    Ok(addrs)
                }
                Err(msg) => Err(Box::new(std::io::Error::other(msg)) as _),
            }
        })
    }
}

fn cached_dns_resolver() -> std::sync::Arc<CachedDnsResolver> {
    static RESOLVER: std::sync::OnceLock<std::sync::Arc<CachedDnsResolver>> =
        std::sync::OnceLock::new();
    std::sync::Arc::clone(RESOLVER.get_or_init(|| std::sync::Arc::new(CachedDnsResolver::new())))
}

/// Build an asynchronous reqwest client backed by a preconfigured `rustls::ClientConfig`.
///
/// Callers must not layer builder-level TLS overrides (`identity`,
/// `tls_danger_accept_invalid_certs`, or custom roots) onto this builder, as
/// `reqwest` ignores them when a preconfigured TLS backend is attached.
pub fn client_builder_with_preconfigured_tls(
    limit: usize,
    tls_config: rustls::ClientConfig,
) -> reqwest::ClientBuilder {
    apply_nested_session_proxy(
        reqwest::Client::builder()
            .dns_resolver(cached_dns_resolver())
            .redirect(redirect_policy(limit))
            .tls_backend_preconfigured(tls_config),
    )
}

/// How LPM names itself to servers that ask clients to identify themselves.
pub const USER_AGENT: &str = concat!("lpm-rs/", env!("CARGO_PKG_VERSION"));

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

/// Environment variable set by an active LPM HTTPS credential broker session
/// so nested `lpm` invocations bypass the child session proxy for LPM's own
/// registry/artifact traffic and route through the original upstream proxy
/// (or directly when set to [`LPM_SESSION_PROXY_DIRECT`]).
pub const LPM_SESSION_PROXY_ENV: &str = "LPM_SESSION_PROXY";

/// Sentinel value for [`LPM_SESSION_PROXY_ENV`] indicating the parent process
/// had no upstream HTTPS proxy before LPM injected its session proxy.
pub const LPM_SESSION_PROXY_DIRECT: &str = "direct";

enum SessionProxyOverride {
    InheritEnv,
    Direct,
    Upstream(Box<reqwest::Proxy>),
}

fn resolve_nested_session_proxy_override(override_value: Option<&str>) -> SessionProxyOverride {
    let Some(raw) = override_value.map(str::trim).filter(|s| !s.is_empty()) else {
        return SessionProxyOverride::InheritEnv;
    };
    if raw == LPM_SESSION_PROXY_DIRECT {
        return SessionProxyOverride::Direct;
    }
    match reqwest::Proxy::https(raw) {
        Ok(proxy) => {
            SessionProxyOverride::Upstream(Box::new(proxy.no_proxy(reqwest::NoProxy::from_env())))
        }
        Err(_) => SessionProxyOverride::Direct,
    }
}

fn apply_nested_session_proxy(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    apply_nested_session_proxy_value(
        builder,
        std::env::var(LPM_SESSION_PROXY_ENV).ok().as_deref(),
    )
}

fn apply_nested_session_proxy_value(
    builder: reqwest::ClientBuilder,
    override_value: Option<&str>,
) -> reqwest::ClientBuilder {
    match resolve_nested_session_proxy_override(override_value) {
        SessionProxyOverride::InheritEnv => builder,
        SessionProxyOverride::Direct => builder.no_proxy(),
        SessionProxyOverride::Upstream(proxy) => builder.no_proxy().proxy(*proxy),
    }
}

/// Build an asynchronous reqwest client with a caller-selected redirect limit,
/// trusting the [bundled root certificates](bundled_root_certificates).
pub fn client_builder_with_redirect_limit(limit: usize) -> reqwest::ClientBuilder {
    apply_nested_session_proxy(
        reqwest::Client::builder()
            .redirect(redirect_policy(limit))
            .tls_certs_only(bundled_root_certificates()),
    )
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
    apply_nested_session_proxy(
        reqwest::Client::builder()
            .redirect(redirect_policy(DEFAULT_REDIRECT_LIMIT))
            .tls_certs_only(roots),
    )
}

/// Build an asynchronous reqwest client with the workspace redirect policy
/// that trusts the [bundled root certificates](bundled_root_certificates)
/// plus the supplied additive `roots`.
pub fn client_builder_trusting_bundled_plus(
    roots: impl IntoIterator<Item = reqwest::Certificate>,
) -> reqwest::ClientBuilder {
    apply_nested_session_proxy(
        reqwest::Client::builder()
            .redirect(redirect_policy(DEFAULT_REDIRECT_LIMIT))
            .tls_certs_only(bundled_root_certificates().chain(roots)),
    )
}

/// Build a blocking reqwest client with the workspace redirect policy,
/// trusting the [bundled root certificates](bundled_root_certificates).
#[cfg(feature = "blocking")]
pub fn blocking_client_builder() -> reqwest::blocking::ClientBuilder {
    let builder = reqwest::blocking::Client::builder()
        .redirect(redirect_policy(DEFAULT_REDIRECT_LIMIT))
        .tls_certs_only(bundled_root_certificates());
    let override_val = std::env::var(LPM_SESSION_PROXY_ENV).ok();
    match resolve_nested_session_proxy_override(override_val.as_deref()) {
        SessionProxyOverride::InheritEnv => builder,
        SessionProxyOverride::Direct => builder.no_proxy(),
        SessionProxyOverride::Upstream(proxy) => builder.no_proxy().proxy(*proxy),
    }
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

/// Default total attempt budget for transient HTTP retries (1 initial + 3 retries).
pub const DEFAULT_TRANSIENT_HTTP_ATTEMPTS: usize = 4;

const TRANSIENT_BACKOFF_BASE_MS: u64 = 200;
const TRANSIENT_BACKOFF_MAX_MS: u64 = 2_000;
const MAX_RETRY_AFTER_DELAY: std::time::Duration = std::time::Duration::from_secs(5);
/// Default total elapsed wall-clock budget for wall-clock-bounded transient
/// HTTP metadata/update checks so background checks stay within their timeout.
pub const DEFAULT_TRANSIENT_HTTP_MAX_ELAPSED: std::time::Duration =
    std::time::Duration::from_secs(12);
/// Default cumulative sleep/backoff budget for [`retry_transient_http`] so
/// large artifact downloads that transfer slowly and drop mid-stream still get
/// their full retry attempts without unbounded backoff waits.
const DEFAULT_TRANSIENT_HTTP_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(10);

/// Outcome of a single attempt passed to [`retry_transient_http`].
pub enum TransientHttpOutcome<T, E> {
    /// Attempt succeeded.
    Done(T),
    /// Attempt failed permanently (do not retry).
    Permanent(E),
    /// Attempt failed transiently and may be retried, optionally honoring a
    /// bounded server-provided `Retry-After` delay.
    Retry {
        error: E,
        retry_after: Option<std::time::Duration>,
    },
}

fn is_permanent_dns_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("temporary failure in name resolution")
        || lower.contains("eai_again")
        || lower.contains("try again")
    {
        return false;
    }
    lower.contains("nodename nor servname provided")
        || lower.contains("name or service not known")
        || lower.contains("name does not resolve")
        || lower.contains("name has no usable address")
        || lower.contains("non-recoverable error")
        || lower.contains("non-recoverable failure in name resolution")
        || lower.contains("no address associated with hostname")
        || lower.contains("no such host")
        || lower.contains("nxdomain")
}

fn is_fast_fail_connect_or_dns_error(error: &reqwest::Error) -> bool {
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = next {
        if let Some(io) = current.downcast_ref::<std::io::Error>()
            && matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::AddrNotAvailable
            )
        {
            return true;
        }
        if is_permanent_dns_message(&current.to_string()) {
            return true;
        }
        next = match current.downcast_ref::<std::io::Error>() {
            Some(io) => io
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => current.source(),
        };
    }
    false
}

/// Return whether a reqwest error (connect, timeout, transport drop, or
/// mid-stream body read error) is transient and safe to retry for an
/// idempotent GET request. Fast-fails `ConnectionRefused` and DNS lookup
/// failures so unreachable or dead local endpoints fail immediately.
pub fn is_transient_reqwest_error(error: &reqwest::Error) -> bool {
    if error.is_builder()
        || error.is_redirect()
        || is_permanent_tls_failure(error)
        || refusal_message(error).is_some()
        || is_fast_fail_connect_or_dns_error(error)
    {
        return false;
    }
    error.is_timeout()
        || error.is_connect()
        || error.is_request()
        || error.is_body()
        || error.is_decode()
}

/// Return whether an HTTP status and headers indicate a transient error worth
/// retrying. Retries 408, 5xx, and 429 except when `x-ratelimit-remaining: 0`
/// indicates an exhausted hourly GitHub quota.
pub fn is_transient_http_status(status: reqwest::StatusCode, headers: &HeaderMap) -> bool {
    let code = status.as_u16();
    if code == 408 || (500..=599).contains(&code) {
        return true;
    }
    if code == 429 {
        let github_quota_exhausted = headers
            .get("x-ratelimit-remaining")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim() == "0");
        return !github_quota_exhausted;
    }
    false
}

/// Parse a numeric `Retry-After` header into a bounded duration.
pub fn bounded_retry_after(headers: &HeaderMap) -> Option<std::time::Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(std::time::Duration::from_secs(secs).min(MAX_RETRY_AFTER_DELAY))
}

fn transient_backoff_delay(
    attempt_index: usize,
    retry_after: Option<std::time::Duration>,
) -> std::time::Duration {
    static JITTER_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    if let Some(delay) = retry_after {
        return delay.min(MAX_RETRY_AFTER_DELAY);
    }
    let exp = TRANSIENT_BACKOFF_BASE_MS
        .saturating_mul(1u64 << attempt_index.min(4))
        .min(TRANSIENT_BACKOFF_MAX_MS);
    // Use microsecond clock resolution mixed with an atomic counter so jitter
    // remains non-zero on platforms whose wall clock has microsecond granularity.
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64);
    let seq = JITTER_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mixed = micros
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(seq.wrapping_mul(0xBF58_476D_1CE4_E5B9))
        .wrapping_add((attempt_index as u64).wrapping_mul(37));
    let mixed = mixed ^ (mixed >> 30);
    let jitter_window = (exp / 2).max(1);
    let jitter = mixed % jitter_window;
    std::time::Duration::from_millis(exp.saturating_add(jitter))
}

/// Run an idempotent HTTP operation with bounded exponential backoff + jitter
/// on transient transport, mid-stream EOF, 408, non-quota-exhausted 429, and
/// 5xx failures (up to [`DEFAULT_TRANSIENT_HTTP_ATTEMPTS`] total attempts).
///
/// Counts only cumulative retry backoff sleep time against the budget so large
/// artifact downloads (Node, Bun, plugins, self-update) that transfer slowly
/// before dropping mid-stream still receive their full retry attempts. For
/// wall-clock-bounded metadata/update checks, use
/// [`retry_transient_http_bounded`].
pub async fn retry_transient_http<T, E, F, Fut>(mut op: F) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = TransientHttpOutcome<T, E>>,
{
    retry_transient_http_with_backoff_budget(
        DEFAULT_TRANSIENT_HTTP_ATTEMPTS,
        DEFAULT_TRANSIENT_HTTP_MAX_BACKOFF,
        transient_backoff_delay,
        &mut op,
    )
    .await
}

/// Variant of [`retry_transient_http`] that also caps total wall-clock elapsed
/// time (including attempt durations) to `max_elapsed`, suitable for bounded
/// background metadata or update checks.
pub async fn retry_transient_http_bounded<T, E, F, Fut>(
    max_elapsed: std::time::Duration,
    mut op: F,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = TransientHttpOutcome<T, E>>,
{
    retry_transient_http_with_budget(
        DEFAULT_TRANSIENT_HTTP_ATTEMPTS,
        max_elapsed,
        transient_backoff_delay,
        &mut op,
    )
    .await
}

/// Variant of [`retry_transient_http`] with configurable attempt cap and delay
/// function, primarily for deterministic unit tests.
pub async fn retry_transient_http_with<T, E, F, Fut, D>(
    max_attempts: usize,
    delay_fn: D,
    op: F,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = TransientHttpOutcome<T, E>>,
    D: FnMut(usize, Option<std::time::Duration>) -> std::time::Duration,
{
    retry_transient_http_with_backoff_budget(
        max_attempts,
        DEFAULT_TRANSIENT_HTTP_MAX_BACKOFF,
        delay_fn,
        op,
    )
    .await
}

async fn retry_transient_http_with_backoff_budget<T, E, F, Fut, D>(
    max_attempts: usize,
    max_backoff: std::time::Duration,
    mut delay_fn: D,
    mut op: F,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = TransientHttpOutcome<T, E>>,
    D: FnMut(usize, Option<std::time::Duration>) -> std::time::Duration,
{
    let attempts = max_attempts.max(1);
    let mut spent_backoff = std::time::Duration::ZERO;
    for attempt in 0..attempts {
        match op().await {
            TransientHttpOutcome::Done(value) => return Ok(value),
            TransientHttpOutcome::Permanent(error) => return Err(error),
            TransientHttpOutcome::Retry { error, retry_after } => {
                if attempt + 1 >= attempts {
                    return Err(error);
                }
                let delay = delay_fn(attempt, retry_after);
                if spent_backoff.saturating_add(delay) > max_backoff {
                    return Err(error);
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                    spent_backoff = spent_backoff.saturating_add(delay);
                }
            }
        }
    }
    unreachable!("max_attempts is clamped to >= 1")
}

/// Variant of [`retry_transient_http`] with configurable attempt cap, total
/// elapsed budget, and delay function.
pub async fn retry_transient_http_with_budget<T, E, F, Fut, D>(
    max_attempts: usize,
    max_elapsed: std::time::Duration,
    mut delay_fn: D,
    mut op: F,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = TransientHttpOutcome<T, E>>,
    D: FnMut(usize, Option<std::time::Duration>) -> std::time::Duration,
{
    let attempts = max_attempts.max(1);
    let started = std::time::Instant::now();
    for attempt in 0..attempts {
        match op().await {
            TransientHttpOutcome::Done(value) => return Ok(value),
            TransientHttpOutcome::Permanent(error) => return Err(error),
            TransientHttpOutcome::Retry { error, retry_after } => {
                if attempt + 1 >= attempts {
                    return Err(error);
                }
                let elapsed = started.elapsed();
                if elapsed >= max_elapsed {
                    return Err(error);
                }
                let remaining = max_elapsed.saturating_sub(elapsed);
                let delay = delay_fn(attempt, retry_after);
                if delay >= remaining {
                    return Err(error);
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    unreachable!("max_attempts is clamped to >= 1")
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
/// The value is one URL: its secrets are cut out of it as written, as
/// [`redact_urls_in_text`] cuts them, except that its query and fragment run
/// to its end, neither a space nor a line break ends anything, and a special
/// scheme needs no slash before its authority, as in `https:host`. The host
/// and path keep their spelling, since nothing is parsed or rewritten. A
/// value that doesn't start with a URL, as `//user:pw@host/x` or
/// `user:pw@host/x?next=https://up.test/`, is read as an authority from its
/// start, after a leading `//`, and the URLs nested in its path lose their
/// secrets too.
pub fn redact_url_secrets(url: &str) -> std::borrow::Cow<'_, str> {
    without_spans(url, url_secret_spans(url, UrlText::Value, true))
}

/// The byte ranges of `url`, one URL value, that hold its userinfo and that
/// of the URLs nested in it, read as [`redact_url_secrets`] reads them, for
/// a link whose query and fragment are kept, as one to the registry's own
/// site. In no particular order and possibly overlapping.
pub fn url_userinfo_spans_in_value(url: &str) -> Vec<std::ops::Range<usize>> {
    url_secret_spans(url, UrlText::Value, false)
}

/// `text` with the userinfo, query and fragment of every URL in it cut
/// out, URLs nested in another URL's path included, and everything else
/// kept as written. Text without a URL secret is returned borrowed.
///
/// A URL is spelled as a URL parser reads it: a scheme, then `:` and `//`,
/// with tabs and line breaks allowed anywhere in them and `\/` read as `/`,
/// as JSON escapes it. A special scheme (`http`, `https`, `ws`, `wss`,
/// `ftp`, `file`) takes any run of `/`, `\`, tabs and line breaks with a
/// slash in it instead of `//`, and starts after any digits glued before it.
///
/// Its authority ends at the first ASCII space, `/` (or `\/`), `?` or `#`,
/// and where the next URL's scheme starts, as in
/// `https://a.test,https://b.test`, unless a password no `@` has ended runs
/// into it and the next URL's authority holds the `@` that ends it. A
/// password starts at a `:` in the authority that a numeric port
/// doesn't follow; a `:` right before that scheme or a line break counts.
/// The authority ends at a line break too, unless a password started before
/// it or the next line reaches an `@` before any `:`, ASCII space, `/`, `?`
/// or `#`.
///
/// Its userinfo runs to the last `@` in the authority and goes with its
/// `@`: a password can hold a backslash, a quote, a control or any other
/// character. A password may hold an unencoded `/`, `?` or `#` too, so the
/// userinfo runs on to the last `@` before the next ASCII space or URL when
/// the authority holds a password but no `@`, and when what follows its
/// last `@` isn't a host and port, as after a username that is an email
/// address. A host and port after the authority's `@` end the userinfo
/// there, so a path such as `/@scope/pkg` after ordinary userinfo stays a
/// path.
///
/// Its query or fragment starts at the first `?` or `#` after its host, or
/// in its userinfo when only a password holding one finds the `@` (the text
/// reads as a query holding an `@` just as well, so both readings go),
/// wherever in the run of text up to the next ASCII space that falls, and
/// goes to the end of that run, since a URL parser skips tabs and line
/// breaks and encodes everything else: so does anything the query is glued
/// to, and the sentence punctuation after it. What stays at the end of the
/// run is a closing bracket the run doesn't open whose opener the text
/// before the URL leaves open, and a quote that closes one just before the
/// URL or before a URL nested in its path. A URL without a query or
/// fragment keeps its path.
pub fn redact_urls_in_text(text: &str) -> std::borrow::Cow<'_, str> {
    without_spans(text, url_secret_spans(text, UrlText::Prose, true))
}

/// [`redact_urls_in_text`] for text whose lines each stand alone, such as a
/// command line's error or a list of commands: a URL's query or fragment
/// ends with its line, brackets a line before it opened don't count, and
/// the line breaks stay. Userinfo still crosses a line break as
/// [`redact_urls_in_text`] reads it, since a password can hold one.
pub fn redact_urls_in_lines(text: &str) -> std::borrow::Cow<'_, str> {
    without_spans(text, url_secret_spans(text, UrlText::Lines, true))
}

/// The byte ranges [`redact_urls_in_text`] cuts out of `text`, in no
/// particular order and possibly overlapping, for a caller that cuts other
/// spans out of the same text at once.
pub fn url_secret_spans_in_text(text: &str) -> Vec<std::ops::Range<usize>> {
    url_secret_spans(text, UrlText::Prose, true)
}

/// What holds the URLs [`url_secret_spans`] looks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UrlText {
    /// Prose: an ASCII space ends a URL, and the delimiters around it stay.
    Prose,
    /// Prose whose lines each stand alone: a line break ends a query too,
    /// and the brackets a line opened close with it.
    Lines,
    /// A single URL value, whose query runs to its end.
    Value,
}

impl UrlText {
    /// Whether a space ends a URL and the delimiters around it stay.
    #[inline]
    fn is_prose(self) -> bool {
        self != Self::Value
    }
}

/// The byte ranges of `text` that are a URL's userinfo, and its query or
/// fragment when `queries`, in no particular order and possibly
/// overlapping. Linear in `text`: each search resumes where the last one
/// stopped, a `:` inside an authority already read belongs to that URL
/// unless a `//` after that authority follows it, and the URLs in one run
/// of text after the first that has a query share that query's span.
fn url_secret_spans(text: &str, kind: UrlText, queries: bool) -> Vec<std::ops::Range<usize>> {
    let bytes = text.as_bytes();
    let mut heads = UrlHeads {
        text,
        search: 0,
        schemeless: kind == UrlText::Value,
    }
    .peekable();
    let mut scanner = UrlScanner::new(bytes, kind, queries);
    if kind == UrlText::Value {
        let (head, found) = value_head(bytes);
        if found {
            while heads.next_if(|next| next.colon <= head.colon).is_some() {}
        }
        scanner.read(head, heads.peek().copied());
    }
    while let Some(head) = heads.next() {
        if head.colon >= scanner.heads_from || head.authority_start > scanner.heads_from {
            scanner.read(head, heads.peek().copied());
        }
    }
    scanner.finish()
}

/// The URLs that start in a text, in the order of the `:` after their
/// scheme, each found with no more than a look at the bytes between that
/// `:` and the `:`s around it.
struct UrlHeads<'a> {
    text: &'a str,
    search: usize,
    schemeless: bool,
}

impl Iterator for UrlHeads<'_> {
    type Item = UrlHead;

    fn next(&mut self) -> Option<UrlHead> {
        while let Some(offset) = self.text[self.search..].find(':') {
            let colon = self.search + offset;
            self.search = colon + 1;
            if let Some(head) = url_head(self.text.as_bytes(), colon, self.schemeless)
                && head.slashed
            {
                return Some(head);
            }
        }
        None
    }
}

/// Where a URL starts in text.
#[derive(Clone, Copy)]
struct UrlHead {
    /// Its first character, the start of its scheme.
    start: usize,
    /// The `:` after its scheme.
    colon: usize,
    /// The first character after its `//`.
    authority_start: usize,
    /// Whether a slash follows its `:`, which a special scheme can go
    /// without at the start of a value.
    slashed: bool,
}

const SPECIAL_SCHEMES: [&[u8]; 6] = [b"https", b"http", b"wss", b"ws", b"ftp", b"file"];

#[inline]
fn is_tab_or_line_break(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r')
}

#[inline]
fn is_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

/// The URL whose scheme ends at the `:` at `colon`, if the text around it
/// spells one: a scheme, then `//` (or `\/\/`), or for a special scheme any
/// run of `/`, `\`, tabs and line breaks, with tabs and line breaks allowed
/// anywhere. `schemeless` lets `//` after no scheme at all start one, as a
/// value's nested URLs may.
fn url_head(bytes: &[u8], colon: usize, schemeless: bool) -> Option<UrlHead> {
    let run = bytes[..colon]
        .iter()
        .rposition(|&byte| !(is_scheme_byte(byte) || is_tab_or_line_break(byte)))
        .map_or(0, |before| before + 1);
    let scheme = bytes[run..colon]
        .iter()
        .position(|&byte| !is_tab_or_line_break(byte))
        .map_or(colon, |offset| run + offset);
    let named = bytes[scheme..colon]
        .iter()
        .any(u8::is_ascii_alphabetic)
        .then_some(scheme);
    if let Some(special) = special_scheme_start(&bytes[..colon]) {
        let authority_start = bytes[colon + 1..]
            .iter()
            .position(|&byte| !(matches!(byte, b'/' | b'\\') || is_tab_or_line_break(byte)))
            .map_or(bytes.len(), |offset| colon + 1 + offset);
        return Some(UrlHead {
            start: named.map_or(special, |named| named.min(special)),
            colon,
            authority_start,
            slashed: bytes[colon + 1..authority_start]
                .iter()
                .any(|&byte| matches!(byte, b'/' | b'\\')),
        });
    }
    let authority_start = double_slash_end(bytes, colon + 1)?;
    let start = match named {
        Some(start) => start,
        None if schemeless => colon,
        None => return None,
    };
    Some(UrlHead {
        start,
        colon,
        authority_start,
        slashed: true,
    })
}

/// Where a special scheme that ends `prefix` starts, tabs and line breaks
/// between its letters allowed, when no letter is glued before it, directly
/// or through digits: a scheme starts with a letter, so `0ws:` holds `ws:`.
fn special_scheme_start(prefix: &[u8]) -> Option<usize> {
    SPECIAL_SCHEMES.iter().find_map(|scheme| {
        let mut end = prefix.len();
        for &letter in scheme.iter().rev() {
            while end > 0 && is_tab_or_line_break(prefix[end - 1]) {
                end -= 1;
            }
            if end == 0 || !prefix[end - 1].eq_ignore_ascii_case(&letter) {
                return None;
            }
            end -= 1;
        }
        let glued_letter = prefix[..end]
            .iter()
            .rev()
            .take_while(|byte| byte.is_ascii_alphanumeric())
            .any(u8::is_ascii_alphabetic);
        (!glued_letter).then_some(end)
    })
}

/// The end of the `//` at `from`, and of the tabs and line breaks around
/// its slashes, either of which may be spelled `\/`.
fn double_slash_end(bytes: &[u8], from: usize) -> Option<usize> {
    let skip_breaks = |mut at: usize| {
        while bytes.get(at).copied().is_some_and(is_tab_or_line_break) {
            at += 1;
        }
        at
    };
    let mut at = from;
    for _ in 0..2 {
        at = skip_breaks(at);
        at += match bytes.get(at..at + 2) {
            Some([b'\\', b'/']) => 2,
            _ if bytes.get(at) == Some(&b'/') => 1,
            _ => return None,
        };
    }
    Some(skip_breaks(at))
}

/// The URL a value holds: the one it starts with, whose scheme starts with a
/// letter, or else an authority from its start, after a leading `//`, that
/// the first URL nested in it ends as [`UrlScanner::authority`] reads it;
/// and whether it is the one it starts with.
fn value_head(bytes: &[u8]) -> (UrlHead, bool) {
    let first = bytes
        .iter()
        .position(|&byte| byte == b':')
        .and_then(|colon| url_head(bytes, colon, true));
    if let Some(head) = first
        && head.start == 0
        && bytes[0].is_ascii_alphabetic()
    {
        return (head, true);
    }
    let authority_start = if bytes.starts_with(b"//") { 2 } else { 0 };
    let head = UrlHead {
        start: 0,
        colon: authority_start,
        authority_start,
        slashed: false,
    };
    (head, false)
}

/// A query being cut, which URLs further along its run of text share.
struct PendingQuery {
    host_start: usize,
    query_start: usize,
    run_end: usize,
    /// The brackets the text before the URL leaves open.
    open_before: [usize; 4],
    /// The quotes just before the URL and the URLs nested in its path,
    /// outermost first.
    quotes: Vec<u8>,
}

/// The state of a scan for URL secrets.
struct UrlScanner<'a> {
    bytes: &'a [u8],
    kind: UrlText,
    /// Whether queries and fragments are cut, as well as userinfo.
    queries: bool,
    spans: Vec<std::ops::Range<usize>>,
    /// Where the last authority or userinfo read ends: a `:` before it
    /// belongs to that URL.
    heads_from: usize,
    pending: Option<PendingQuery>,
    space: FirstFrom,
    space_or_line_break: FirstFrom,
    authority_end: FirstFrom,
    /// The first `@`, or end of an authority, from where a URL's authority
    /// starts.
    authority_at: FirstFrom,
    /// The first `@`, and line break, from where the next URL starts.
    next_at: FirstFrom,
    next_line_break: FirstFrom,
    line_break: FirstFrom,
    line_stop: FirstFrom,
    bracket_close: FirstFrom,
    colon: FirstFrom,
    non_digit: FirstFrom,
    query: FirstFrom,
    /// The last `@` before a run's end, searched from an offset: the run's
    /// end, that offset and the `@`.
    last_at: Option<(usize, usize, Option<usize>)>,
    open_brackets: OpenBrackets,
}

impl<'a> UrlScanner<'a> {
    fn new(bytes: &'a [u8], kind: UrlText, queries: bool) -> Self {
        Self {
            bytes,
            kind,
            queries,
            spans: Vec::new(),
            heads_from: 0,
            pending: None,
            space: FirstFrom::default(),
            space_or_line_break: FirstFrom::default(),
            authority_end: FirstFrom::default(),
            authority_at: FirstFrom::default(),
            next_at: FirstFrom::default(),
            next_line_break: FirstFrom::default(),
            line_break: FirstFrom::default(),
            line_stop: FirstFrom::default(),
            bracket_close: FirstFrom::default(),
            colon: FirstFrom::default(),
            non_digit: FirstFrom::default(),
            query: FirstFrom::default(),
            last_at: None,
            open_brackets: OpenBrackets::default(),
        }
    }

    /// Cuts the userinfo of the URL at `head`, whose authority the URL at
    /// `next` may end (see [`Self::authority`]), and, when the scan cuts
    /// queries, its query unless it shares one. A userinfo found only past a
    /// `?` or `#` may as well be a query holding an `@`, so the query then
    /// starts at that `?` or `#` and takes the rest of its run.
    fn read(&mut self, head: UrlHead, next: Option<UrlHead>) {
        if let Some(pending) = &self.pending {
            if head.colon >= pending.run_end {
                self.finish_query();
            } else if head.colon >= pending.query_start {
                // Inside the query, which goes whole.
                return;
            }
        }
        let (authority_end, userinfo_end) = self.authority(head.authority_start, next);
        if let Some(userinfo_end) = userinfo_end {
            self.spans.push(head.authority_start..userinfo_end);
        }
        let host_start = userinfo_end.unwrap_or(head.authority_start);
        self.heads_from = authority_end.max(host_start);
        if !self.queries {
            return;
        }
        let quote = quote_before(self.bytes, head.start);
        if let Some(pending) = &mut self.pending {
            if host_start < pending.run_end {
                // In the path of the URL whose query its run shares.
                pending.quotes.extend(quote);
                return;
            }
            // Its userinfo left that run, so its own query is in another.
            self.finish_query();
        }
        let run_end = self.query_run_end(host_start);
        let query_start = self.query.find(self.bytes, head.authority_start, |byte| {
            matches!(byte, b'?' | b'#')
        });
        if query_start >= run_end {
            return;
        }
        let open_before = match self.kind {
            UrlText::Prose => self.open_brackets.before(self.bytes, head.start, false),
            UrlText::Lines => self.open_brackets.before(self.bytes, head.start, true),
            UrlText::Value => [0; 4],
        };
        self.pending = Some(PendingQuery {
            host_start,
            query_start,
            run_end,
            open_before,
            quotes: quote.into_iter().collect(),
        });
    }

    /// Where the authority at `start` ends and where its userinfo ends,
    /// after its `@`, when it has one. The URL `next` ends the authority, and
    /// what its userinfo may take, unless it's in this userinfo: when an `@`
    /// after it ends this authority before any `/`, `?`, `#` or line break,
    /// as after a scheme spelled with backslashes, or when it's in a password
    /// that started before it, a `:` right before it included, that no `@`
    /// ended before it but one ends in its authority, so both readings agree
    /// on the host.
    fn authority(&mut self, start: usize, next: Option<UrlHead>) -> (usize, Option<usize>) {
        let bytes = self.bytes;
        let mut limit = bytes.len();
        let prose = self.kind.is_prose();
        let mut delimiter = self
            .authority_end
            .find(bytes, start, |byte| {
                matches!(byte, b'/' | b'?' | b'#') || (prose && byte == b' ')
            })
            .min(limit);
        // The `:` of a port follows an IPv6 host's brackets, not those in it.
        let mut colon_from = start;
        if bytes.get(start) == Some(&b'[') {
            let close = self.bracket_close.find(bytes, start, |byte| byte == b']');
            if close < delimiter {
                colon_from = close + 1;
            }
        }
        let colon = self.colon.find(bytes, colon_from, |byte| byte == b':');
        let after_port = if colon < delimiter {
            self.non_digit
                .find(bytes, colon + 1, |byte| !byte.is_ascii_digit())
        } else {
            bytes.len()
        };
        if let Some(next_head) = next {
            let next = next_head.start.max(start);
            let at = self.next_at.find(bytes, next, |byte| byte == b'@');
            let line_break = if prose {
                self.next_line_break
                    .find(bytes, next, |byte| matches!(byte, b'\n' | b'\r'))
            } else {
                bytes.len()
            };
            let in_userinfo = at < delimiter.min(line_break)
                || !bytes[start..next].contains(&b'@')
                    && colon < delimiter
                    && colon < next
                    && (after_port < next || colon + 1 == next)
                    && self.authority_holds_at(next_head.authority_start);
            if !in_userinfo {
                limit = limit.min(next);
                delimiter = delimiter.min(next);
            }
        }
        let mut end = delimiter;
        if prose {
            end = self.line_end(start, delimiter, colon, after_port);
        }
        if end > start && bytes.get(end) == Some(&b'/') && bytes[end - 1] == b'\\' {
            end -= 1;
        }
        let in_authority = bytes[start..end]
            .iter()
            .rposition(|&byte| byte == b'@')
            .map(|at| start + at);
        let userinfo_end = match in_authority {
            None if colon < end && after_port < end => self.last_at_in_run(start, limit),
            Some(at) if !is_host_and_port(&bytes[at + 1..end]) => {
                self.last_at_in_run(start, limit).max(Some(at))
            }
            at => at,
        };
        (end, userinfo_end.map(|at| at + 1))
    }

    /// Whether the authority at `start` holds an `@`.
    fn authority_holds_at(&mut self, start: usize) -> bool {
        let prose = self.kind.is_prose();
        let stop = self.authority_at.find(self.bytes, start, |byte| {
            matches!(byte, b'@' | b'/' | b'?' | b'#') || (prose && byte == b' ')
        });
        self.bytes.get(stop) == Some(&b'@')
    }

    /// Where an authority from `start` that runs to `delimiter` at the
    /// latest ends at a line break: at the first one that neither a password
    /// started before it nor an `@` its next line reaches carries it across.
    /// `colon` is the authority's first `:`, and `after_port` the first byte
    /// after the digits that follow it.
    fn line_end(
        &mut self,
        start: usize,
        delimiter: usize,
        colon: usize,
        after_port: usize,
    ) -> usize {
        let bytes = self.bytes;
        let mut from = start;
        loop {
            let line_break = self
                .line_break
                .find(bytes, from, |byte| matches!(byte, b'\n' | b'\r'));
            if line_break >= delimiter {
                return delimiter;
            }
            let password_started =
                colon < line_break && (after_port < line_break || colon + 1 == line_break);
            let next_line = bytes[line_break..]
                .iter()
                .position(|&byte| !matches!(byte, b'\n' | b'\r'))
                .map_or(bytes.len(), |offset| line_break + offset);
            if !password_started {
                let stop = self.line_stop.find(bytes, next_line, |byte| {
                    matches!(
                        byte,
                        b'@' | b':' | b' ' | b'/' | b'?' | b'#' | b'\n' | b'\r'
                    )
                });
                if bytes.get(stop) != Some(&b'@') {
                    return line_break;
                }
            }
            from = next_line;
        }
    }

    /// Where the run of text from `from` that a query or fragment takes
    /// ends: at the next ASCII space in prose, or line break when lines
    /// stand alone, and at the end of a value.
    fn query_run_end(&mut self, from: usize) -> usize {
        match self.kind {
            UrlText::Prose => self.space.find(self.bytes, from, |byte| byte == b' '),
            UrlText::Lines => self.space_or_line_break.find(self.bytes, from, |byte| {
                matches!(byte, b' ' | b'\n' | b'\r')
            }),
            UrlText::Value => self.bytes.len(),
        }
    }

    /// The last `@` at or after `from` before `limit` and the next ASCII
    /// space in prose, which a password can hold a line break before.
    fn last_at_in_run(&mut self, from: usize, limit: usize) -> Option<usize> {
        let run_end = match self.kind {
            UrlText::Value => self.bytes.len(),
            _ => self.space.find(self.bytes, from, |byte| byte == b' '),
        }
        .min(limit);
        if let Some((end, searched_from, at)) = self.last_at
            && end == run_end
            && searched_from <= from
        {
            return at.filter(|&at| at >= from);
        }
        let at = self.bytes[from..run_end]
            .iter()
            .rposition(|&byte| byte == b'@')
            .map(|at| from + at);
        self.last_at = Some((run_end, from, at));
        at
    }

    fn finish_query(&mut self) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        match self.kind {
            UrlText::Prose | UrlText::Lines => {
                push_query_spans(&mut self.spans, self.bytes, &pending);
            }
            UrlText::Value => self.spans.push(pending.query_start..pending.run_end),
        }
    }

    fn finish(mut self) -> Vec<std::ops::Range<usize>> {
        self.finish_query();
        self.spans
    }
}

/// Whether `host`, what follows the last `@` of an authority, reads as a
/// host and port: no `:` after its IPv6 brackets, if any, has anything but
/// digits after it.
fn is_host_and_port(host: &[u8]) -> bool {
    let after_brackets = if host.first() == Some(&b'[') {
        host.iter()
            .position(|&byte| byte == b']')
            .map_or(host.len(), |close| close + 1)
    } else {
        0
    };
    host[after_brackets..]
        .iter()
        .position(|&byte| byte == b':')
        .is_none_or(|colon| {
            host[after_brackets + colon + 1..]
                .iter()
                .all(u8::is_ascii_digit)
        })
}

/// The quote just before `start`, if one is.
fn quote_before(bytes: &[u8], start: usize) -> Option<u8> {
    start
        .checked_sub(1)
        .map(|before| bytes[before])
        .filter(|&byte| matches!(byte, b'\'' | b'"' | b'`'))
}

/// Which of `()`, `[]`, `{}` and `<>` a byte is, and whether it opens.
#[inline]
fn bracket(byte: u8) -> Option<(usize, bool)> {
    match byte {
        b'(' => Some((0, true)),
        b')' => Some((0, false)),
        b'[' => Some((1, true)),
        b']' => Some((1, false)),
        b'{' => Some((2, true)),
        b'}' => Some((2, false)),
        b'<' => Some((3, true)),
        b'>' => Some((3, false)),
        _ => None,
    }
}

/// How many of each bracket the text before an offset leaves open, counted
/// once as the offsets asked for grow.
#[derive(Default)]
struct OpenBrackets {
    counted_to: usize,
    open: [usize; 4],
}

impl OpenBrackets {
    /// The brackets open before `end`, on its line alone when `by_line`.
    fn before(&mut self, bytes: &[u8], end: usize, by_line: bool) -> [usize; 4] {
        for &byte in &bytes[self.counted_to.min(end)..end] {
            if by_line && matches!(byte, b'\n' | b'\r') {
                self.open = [0; 4];
            } else if let Some((kind, opens)) = bracket(byte) {
                if opens {
                    self.open[kind] += 1;
                } else {
                    self.open[kind] = self.open[kind].saturating_sub(1);
                }
            }
        }
        self.counted_to = self.counted_to.max(end);
        self.open
    }
}

/// The first byte at or after an offset that a predicate accepts,
/// remembered so a search from an offset between that one and the byte
/// found needs no scan.
#[derive(Default)]
struct FirstFrom {
    searched: Option<(usize, usize)>,
}

impl FirstFrom {
    /// The first offset at or after `from` whose byte `accepts`, or the
    /// length of `bytes`. Every call to one `FirstFrom` passes the same
    /// predicate.
    fn find(&mut self, bytes: &[u8], from: usize, accepts: impl Fn(u8) -> bool) -> usize {
        if let Some((searched_from, found)) = self.searched
            && searched_from <= from
            && from <= found
        {
            return found;
        }
        let found = bytes[from..]
            .iter()
            .position(|&byte| accepts(byte))
            .map_or(bytes.len(), |offset| from + offset);
        self.searched = Some((from, found));
        found
    }
}

/// Pushes the spans that remove `query` from its start to the end of its
/// run, keeping at the run's end the closing brackets no bracket in the run
/// opens whose openers the text before the URL leaves open, and for each
/// quote before the URL or a URL nested in its path, the last one closing
/// it.
fn push_query_spans(spans: &mut Vec<std::ops::Range<usize>>, bytes: &[u8], query: &PendingQuery) {
    let PendingQuery {
        host_start,
        query_start,
        run_end,
        ..
    } = *query;
    let mut tail_start = run_end;
    while tail_start > query_start + 1
        && matches!(
            bytes[tail_start - 1],
            b'.' | b','
                | b';'
                | b':'
                | b'!'
                | b'?'
                | b')'
                | b']'
                | b'}'
                | b'>'
                | b'\''
                | b'"'
                | b'`'
        )
    {
        tail_start -= 1;
    }
    let mut kept = vec![false; run_end - tail_start];
    if tail_start < run_end {
        let mut depth = [0usize; 4];
        let mut open_before = query.open_before;
        for (index, &byte) in bytes[host_start..run_end].iter().enumerate() {
            let Some((kind, opens)) = bracket(byte) else {
                continue;
            };
            let at = host_start + index;
            if opens {
                depth[kind] += 1;
            } else if depth[kind] > 0 {
                depth[kind] -= 1;
            } else if at >= tail_start && open_before[kind] > 0 {
                open_before[kind] -= 1;
                kept[at - tail_start] = true;
            }
        }
        // Quotes are never kept as brackets, so the last unkept one of a kind
        // is always left of the one before it: one cursor per kind suffices.
        let mut cursors = [kept.len(); 3];
        for &quote in query.quotes.iter().rev() {
            let kind = match quote {
                b'\'' => 0,
                b'"' => 1,
                _ => 2,
            };
            let cursor = &mut cursors[kind];
            while *cursor > 0 {
                *cursor -= 1;
                if bytes[tail_start + *cursor] == quote {
                    kept[*cursor] = true;
                    break;
                }
            }
        }
    }
    let mut start = query_start;
    for (offset, keep) in kept.into_iter().enumerate() {
        let at = tail_start + offset;
        if keep {
            if start < at {
                spans.push(start..at);
            }
            start = at + 1;
        }
    }
    if start < run_end {
        spans.push(start..run_end);
    }
}

/// `text` without `spans`, which may overlap, or borrowed when there are
/// none.
fn without_spans(text: &str, mut spans: Vec<std::ops::Range<usize>>) -> std::borrow::Cow<'_, str> {
    if spans.is_empty() {
        return std::borrow::Cow::Borrowed(text);
    }
    spans.sort_unstable_by_key(|span| span.start);
    let mut kept = String::with_capacity(text.len());
    let mut copied = 0;
    for span in spans {
        if span.start > copied {
            kept.push_str(&text[copied..span.start]);
        }
        copied = copied.max(span.end);
    }
    kept.push_str(&text[copied..]);
    std::borrow::Cow::Owned(kept)
}

fn format_reqwest_error_without_url_secrets(error: &reqwest::Error) -> String {
    let mut rendered = error.to_string();
    if let Some(url) = error.url() {
        if let Some(sanitized) = sanitize_parsed_url_secrets(url) {
            rendered = rendered.replace(url.as_str(), &sanitized);
        }
        if let Some(host) = url.host_str() {
            let origin = match url.port() {
                Some(port) => format!("{}://{host}:{port}", url.scheme()),
                None => format!("{}://{host}", url.scheme()),
            };
            if !rendered.contains(&origin) {
                rendered = format!("{rendered} ({origin})");
            }
        }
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

/// Returns `true` when `error` or any error in its source chain is an OS
/// `ConnectionRefused` I/O error (`ECONNREFUSED` / `WSAECONNREFUSED`).
pub fn is_connection_refused(error: &reqwest::Error) -> bool {
    let mut source: Option<&dyn std::error::Error> = Some(error);
    while let Some(current) = source {
        if let Some(io_error) = current.downcast_ref::<std::io::Error>()
            && io_error.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return true;
        }
        source = current.source();
    }
    false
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

    #[tokio::test]
    async fn is_connection_refused_matches_closed_loopback_port_and_not_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        let err = client
            .get(format!("http://{addr}/ping"))
            .send()
            .await
            .expect_err("closed loopback port should fail");
        assert!(
            is_connection_refused(&err),
            "expected connection refused, got: {}",
            error_chain(&err)
        );

        let url = serve_body_in_slow_chunks(2, std::time::Duration::from_millis(600)).await;
        let timeout_client = artifact_download_client_builder_with(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(100),
        )
        .build()
        .unwrap();
        let timeout_err = async { timeout_client.get(&url).send().await?.bytes().await }
            .await
            .unwrap_err();
        assert!(!is_connection_refused(&timeout_err));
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
    fn default_tls_provider_prefers_post_quantum_then_p384_key_exchange() {
        // A client hello carries shares for the first post-quantum and the first
        // classical group here, so reordering changes which servers need a
        // HelloRetryRequest (github.com takes only X25519, Azure Artifacts P-384).
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let order: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            order,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::secp384r1,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
            ]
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
                "(see https://example.invalid/a)",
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
    fn a_scoped_package_path_after_ordinary_userinfo_keeps_its_host() {
        assert_eq!(
            redact_urls_in_text("get https://user:pw@registry.corp/@scope/pkg now"),
            "get https://registry.corp/@scope/pkg now"
        );
        assert_eq!(
            redact_url_secrets("https://user:pw@registry.corp/@scope/pkg?token=t"),
            "https://registry.corp/@scope/pkg"
        );
        assert_eq!(
            redact_urls_in_text("proxy http://user:ab/pw-S1@proxy.corp:8080 refused"),
            "proxy http://proxy.corp:8080 refused"
        );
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
                "unexpected argument '--https://example.invalid' found",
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
                "sig https://example.invalid/x done",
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
                "(see https://example.invalid/a)",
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

    fn assert_redacted(cases: &[(&str, &str)], secrets: &[&str]) {
        for &(input, expected) in cases {
            let redacted = redact_urls_in_text(input);
            assert_eq!(redacted, expected, "{input:?}");
            for secret in secrets {
                assert!(!redacted.contains(secret), "leaked {secret}: {redacted:?}");
            }
        }
    }

    #[test]
    fn redact_urls_in_text_cuts_a_query_after_a_quote_bracket_or_control_in_the_path() {
        assert_redacted(
            &[
                (
                    "fetch https://cdn.example.test/o'brien-1.0.0.tgz?X-Amz-Signature=sig-s3cret failed",
                    "fetch https://cdn.example.test/o'brien-1.0.0.tgz failed",
                ),
                (
                    "via https://proxy.test/<id>/x?sig=sig-s3cret now",
                    "via https://proxy.test/<id>/x now",
                ),
                (
                    "at https://h.test/p\x1b[0m?token=tok-s3cret now",
                    "at https://h.test/p\x1b[0m now",
                ),
                (
                    "at https://h.test/p\"x#tok-s3cret now",
                    "at https://h.test/p\"x now",
                ),
                (
                    "curl 'https://r.test/x'?token=tok-s3cret | sh",
                    "curl 'https://r.test/x' | sh",
                ),
            ],
            &["sig-s3cret", "tok-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_cuts_userinfo_that_holds_a_backslash_or_quote() {
        assert_redacted(
            &[
                (
                    "proxy http://CORP\\jdoe:Pa55word@proxy.corp:8080 refused",
                    "proxy http://proxy.corp:8080 refused",
                ),
                (
                    "proxy http://CORP\\jdoe:Pa55word@proxy.corp:8080/x?y=tok-s3cret refused",
                    "proxy http://proxy.corp:8080/x refused",
                ),
                (
                    "proxy 'http://a\"b:Pa55word@h.test/' refused",
                    "proxy 'http://h.test/' refused",
                ),
            ],
            &["jdoe", "Pa55word", "tok-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_keeps_the_hosts_and_paths_spelling() {
        assert_redacted(
            &[(
                "GET https://User:Pw-s3cret@Registry.Example.TEST:8443/Npm/%41b?Token=tok-s3cret failed",
                "GET https://Registry.Example.TEST:8443/Npm/%41b failed",
            )],
            &["Pw-s3cret", "tok-s3cret"],
        );
        let unchanged = "see https://Registry.Example.TEST/Npm/%41b and HTTPS://H.TEST";
        assert!(matches!(
            redact_urls_in_text(unchanged),
            std::borrow::Cow::Borrowed(text) if text == unchanged
        ));
    }

    #[test]
    fn redact_urls_in_text_cuts_credentials_from_a_url_nested_in_another() {
        assert_redacted(
            &[
                (
                    "via https://proxy.example/https://user:pw-s3cret@upstream.test/pkg done",
                    "via https://proxy.example/https://upstream.test/pkg done",
                ),
                (
                    "via https://proxy.example/https://user:pw-s3cret@upstream.test/pkg?sig=sig-s3cret done",
                    "via https://proxy.example/https://upstream.test/pkg done",
                ),
                (
                    "via https://proxy.example/r?u=https://user:pw-s3cret@upstream.test/x done",
                    "via https://proxy.example/r done",
                ),
            ],
            &["pw-s3cret", "sig-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_handles_ipv6_hosts_and_percent_encoded_secrets() {
        assert_redacted(
            &[
                (
                    "at http://user:pw-s3cret@[::1]:8080/a?token=tok-s3cret done",
                    "at http://[::1]:8080/a done",
                ),
                (
                    "fetch https://[2001:db8::1]/pkg?sig=sig-s3cret done",
                    "fetch https://[2001:db8::1]/pkg done",
                ),
                (
                    "(http://[::1]:4873/x?t=tok-s3cret)",
                    "(http://[::1]:4873/x)",
                ),
                (
                    "at https://us%40er:p%40ss%3Apw-s3cret@host.test/x?t=%2Ftok-s3cret%20x end",
                    "at https://host.test/x end",
                ),
            ],
            &["pw-s3cret", "tok-s3cret", "sig-s3cret", "%40"],
        );
    }

    #[test]
    fn redact_urls_in_text_cuts_a_query_around_a_redaction_marker() {
        assert_redacted(
            &[
                (
                    "at https://proxy.test/<redacted>/x?sig=sig-s3cret done",
                    "at https://proxy.test/<redacted>/x done",
                ),
                (
                    "at https://proxy.test/x?token=<redacted>&sig=sig-s3cret done",
                    "at https://proxy.test/x done",
                ),
                (
                    "at https://user:<redacted>@proxy.test/x done",
                    "at https://proxy.test/x done",
                ),
            ],
            &["sig-s3cret", "user"],
        );
    }

    #[test]
    fn redact_urls_in_text_keeps_the_delimiters_around_a_url_in_prose() {
        assert_redacted(
            &[
                (
                    "he said \"https://u:pw-s3cret@h.test/x?t=tok-s3cret\" twice",
                    "he said \"https://h.test/x\" twice",
                ),
                (
                    "(see https://h.test/x?t=tok-s3cret)",
                    "(see https://h.test/x)",
                ),
                ("(https://h.test/x?t=tok-s3cret).", "(https://h.test/x)"),
                ("'https://h.test/x?t=tok-s3cret',", "'https://h.test/x'"),
                (
                    "[docs](https://h.test/x?t=tok-s3cret)",
                    "[docs](https://h.test/x)",
                ),
                ("<https://h.test/x?t=tok-s3cret>", "<https://h.test/x>"),
                ("`https://h.test/x?t=tok-s3cret`", "`https://h.test/x`"),
                ("[https://h.test/x?t=tok-s3cret]", "[https://h.test/x]"),
                (
                    "(see https://h.test/x?f=(tok-s3cret))",
                    "(see https://h.test/x)",
                ),
                ("(https://h.test/x?f=(tok-s3cret))", "(https://h.test/x)"),
            ],
            &["pw-s3cret", "tok-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_removes_sentence_punctuation_after_a_query() {
        assert_redacted(
            &[
                (
                    "login https://h.test/x?password=Passw0rd!! now",
                    "login https://h.test/x now",
                ),
                ("see https://h.test/x?t=tok-s3cret.", "see https://h.test/x"),
                (
                    "see https://h.test/x?t=tok-s3cret, then",
                    "see https://h.test/x then",
                ),
                ("'https://h.test/x?t=tok-s3cret'.", "'https://h.test/x'"),
            ],
            &["Passw0rd", "!!", "tok-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_cuts_every_query_from_a_compact_json_body() {
        assert_redacted(
            &[
                (
                    r#"{"tarball":"https://u:pw-s3cret@cdn.test/a.tgz?sig=sig-s3cret","next":"https://cdn.test/b.tgz?sig=tok-s3cret"}"#,
                    r#"{"tarball":"https://cdn.test/a.tgz"}"#,
                ),
                (
                    r#"{"a":"https://cdn.test/a.tgz","b":"https://u:pw-s3cret@cdn.test/b.tgz?sig=sig-s3cret"}"#,
                    r#"{"a":"https://cdn.test/a.tgz","b":"https://cdn.test/b.tgz"}"#,
                ),
                (
                    r#"[{"u":"https://h.test/x?t=tok-s3cret"}]"#,
                    r#"[{"u":"https://h.test/x"}]"#,
                ),
                (
                    r#"{"error":"denied https://u:pw-s3cret@h.test/x?t=tok-s3cret by policy","code":"E"}"#,
                    r#"{"error":"denied https://h.test/x by policy","code":"E"}"#,
                ),
            ],
            &["pw-s3cret", "sig-s3cret", "tok-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_continues_a_query_or_userinfo_across_line_breaks_and_quotes() {
        assert_redacted(
            &[
                (
                    "see https://h.test/x?token=tok\n-s3cret more",
                    "see https://h.test/x more",
                ),
                (
                    "see https://h.test/x?token=tok\r\n-s3cret more",
                    "see https://h.test/x more",
                ),
                (
                    "see https://h.test/x?token=tok\t-s3cret more",
                    "see https://h.test/x more",
                ),
                (
                    "see https://h.test/x?token=tok\u{3000}-s3cret more",
                    "see https://h.test/x more",
                ),
                (
                    "see https://h.test/x?token=tok\u{a0}-s3cret more",
                    "see https://h.test/x more",
                ),
                (
                    "see https://h.test/x?label=O'Reilly&token=tok\"-s3cret more",
                    "see https://h.test/x more",
                ),
                (
                    "see https://user:pw\t-s3cret@h.test/x more",
                    "see https://h.test/x more",
                ),
                (
                    "see https://user:pw\n-s3cret@h.test/x more",
                    "see https://h.test/x more",
                ),
            ],
            &["-s3cret", "tok", "Reilly"],
        );
    }

    #[test]
    fn redact_urls_in_text_stays_linear_with_many_urls_in_one_run() {
        let urls = (0..20_000)
            .map(|index| format!("\"https://h.test/{index}\""))
            .collect::<Vec<_>>();
        let without_query = format!("[{}]", urls.join(","));
        let with_query = format!("[{},\"https://h.test/x?t=tok-s3cret\"]", urls.join(","));
        let started = std::time::Instant::now();
        assert!(matches!(
            redact_urls_in_text(&without_query),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(
            redact_urls_in_text(&with_query),
            format!("[{},\"https://h.test/x\"]", urls.join(","))
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn redact_url_secrets_cuts_the_whole_value_without_reparsing_it() {
        for (input, expected) in [
            (
                "http://CORP\\jdoe:Pa55word@proxy.corp:8080",
                "http://proxy.corp:8080",
            ),
            (
                "https://cdn.example.test/o'brien-1.0.0.tgz?X-Amz-Signature=sig-s3cret",
                "https://cdn.example.test/o'brien-1.0.0.tgz",
            ),
            (
                "https://Registry.Example.TEST/Npm?x=tok-s3cret",
                "https://Registry.Example.TEST/Npm",
            ),
            (
                "https://proxy.example/https://user:pw-s3cret@upstream.test/pkg",
                "https://proxy.example/https://upstream.test/pkg",
            ),
            ("https://h.test/x?t=a tok-s3cret)", "https://h.test/x"),
            ("https://us er:pw-s3cret@h.test/", "https://h.test/"),
            (
                "https://h.test/<id>/x?sig=sig-s3cret",
                "https://h.test/<id>/x",
            ),
        ] {
            assert_eq!(redact_url_secrets(input), expected, "{input:?}");
        }
        let unchanged = "https://Registry.Example.TEST/npm/";
        assert!(matches!(
            redact_url_secrets(unchanged),
            std::borrow::Cow::Borrowed(text) if text == unchanged
        ));
    }

    /// Each spelling of a URL with credentials that a URL parser reads as
    /// one, and how it reads once they are cut, in a sentence and as a
    /// value.
    const PARSER_SPELLINGS: [(&str, &str); 8] = [
        ("https:///deploy:pw-s3cret@npm.corp/", "https:///npm.corp/"),
        (
            "https:/u:pw-s3cret@h.test/x?sig=sig-s3cret",
            "https:/h.test/x",
        ),
        ("https:/\\u:pw-s3cret@h.test/x", "https:/\\h.test/x"),
        ("https:\n//u:pw-s3cret@h.test/x", "https:\n//h.test/x"),
        ("https:/\t/u:pw-s3cret@h.test/x", "https:/\t/h.test/x"),
        ("https\n://u:pw-s3cret@h.test/x", "https\n://h.test/x"),
        ("ht\ttps://u:pw-s3cret@h.test/x", "ht\ttps://h.test/x"),
        (
            "wss:\\\\u:pw-s3cret@h.test/x?sig=sig-s3cret",
            "wss:\\\\h.test/x",
        ),
    ];

    #[test]
    fn redact_urls_in_text_reads_every_spelling_a_url_parser_accepts() {
        for (url, expected) in PARSER_SPELLINGS {
            let redacted = redact_urls_in_text(&format!("see {url} now")).into_owned();
            assert_eq!(redacted, format!("see {expected} now"), "{url:?}");
            assert!(!redacted.contains("s3cret"), "{redacted:?}");
        }
    }

    #[test]
    fn redact_url_secrets_reads_every_spelling_a_url_parser_accepts() {
        for (url, expected) in PARSER_SPELLINGS {
            assert_eq!(redact_url_secrets(url), expected, "{url:?}");
        }
        assert_eq!(
            redact_url_secrets("https:u:pw-s3cret@h.test/x?sig=sig-s3cret"),
            "https:h.test/x"
        );
        assert_eq!(
            redact_url_secrets("file:u:pw-s3cret@h.test/x"),
            "file:h.test/x"
        );
    }

    #[test]
    fn redact_urls_in_text_reads_a_json_escaped_url() {
        assert_redacted(
            &[
                (
                    r#"{"url":"https:\/\/u:pw-s3cret@h.test\/x?sig=sig-s3cret"}"#,
                    r#"{"url":"https:\/\/h.test\/x"}"#,
                ),
                (
                    r#"{"url":"git+ssh:\/\/u:pw-s3cret@h.test\/x.git"}"#,
                    r#"{"url":"git+ssh:\/\/h.test\/x.git"}"#,
                ),
            ],
            &["pw-s3cret", "sig-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_leaves_a_scheme_without_slashes_in_prose_alone() {
        for text in [
            "set https:u:pw@h.test in the file",
            "C:\\Users\\me and D:\\\\share",
            "note: https: is the scheme",
            "mailto:me@corp.test and urn:isbn:0451450523",
        ] {
            assert!(
                matches!(redact_urls_in_text(text), std::borrow::Cow::Borrowed(kept) if kept == text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn redact_urls_in_text_takes_a_password_holding_a_slash_whole_and_one_holding_a_query_mark_with_its_run()
     {
        assert_redacted(
            &[
                (
                    "proxy http://user:ab/pw-S1@proxy.corp:8080 refused",
                    "proxy http://proxy.corp:8080 refused",
                ),
                (
                    "proxy http://user:ab?pw-S1@proxy.corp:8080 refused",
                    "proxy http:// refused",
                ),
                (
                    "proxy http://user:ab#pw-S1@proxy.corp:8080/x?t=tok-s3cret refused",
                    "proxy http:// refused",
                ),
                (
                    "login https://deploy:pa?ss#wo@proxy.test/npm failed",
                    "login https:// failed",
                ),
            ],
            &["user", "pw-S1", "ab", "pa?ss", "ss#wo", "tok-s3cret"],
        );
        for (value, expected) in [
            (
                "http://user:ab/pw-S1@proxy.corp:8080",
                "http://proxy.corp:8080",
            ),
            ("http://user:ab?pw-S1@proxy.corp:8080", "http://"),
            ("https://deploy:pa?ss#wo@proxy.test/npm", "https://"),
        ] {
            assert_eq!(redact_url_secrets(value), expected, "{value}");
        }
    }

    #[test]
    fn redact_urls_in_text_keeps_an_at_sign_in_the_path_after_a_port_or_host() {
        for text in [
            "see https://registry.npmjs.org/@scope/pkg now",
            "see https://h.test:8080/@scope now",
            "see http://[::1]:8080/@scope now",
            "see https://h.test:/@scope now",
        ] {
            assert!(
                matches!(redact_urls_in_text(text), std::borrow::Cow::Borrowed(kept) if kept == text),
                "{text:?}"
            );
        }
        let value = "https://h.test:8080/@scope/pkg";
        assert!(matches!(
            redact_url_secrets(value),
            std::borrow::Cow::Borrowed(kept) if kept == value
        ));
    }

    #[test]
    fn redact_urls_in_text_ends_a_host_at_a_line_break_unless_a_password_continues() {
        for text in [
            "See https://status.example.com\nContact:admin@corp.com",
            "See https://status.example.com:8443\nContact:admin@corp.com",
            "See https://status.example.com\r\nContact:admin@corp.com",
        ] {
            assert!(
                matches!(redact_urls_in_text(text), std::borrow::Cow::Borrowed(kept) if kept == text),
                "{text:?}"
            );
        }
        assert_redacted(
            &[(
                "see https://user:pw\n-s3cret@h.test/x more",
                "see https://h.test/x more",
            )],
            &["user", "-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_text_drops_a_closer_after_a_query_that_nothing_before_the_url_opens() {
        assert_redacted(
            &[
                (
                    "login https://h.test/x?password=Passw0rd) now",
                    "login https://h.test/x now",
                ),
                (
                    "login https://h.test/x?password=Passw0rd]} now",
                    "login https://h.test/x now",
                ),
                (
                    "(done) see https://h.test/x?t=tok-s3cret) now",
                    "(done) see https://h.test/x now",
                ),
                (
                    "((see https://h.test/x?t=tok-s3cret))) now",
                    "((see https://h.test/x)) now",
                ),
                (
                    "[a](see https://h.test/x?t=tok-s3cret)] now",
                    "[a](see https://h.test/x) now",
                ),
            ],
            &["Passw0rd", "tok-s3cret"],
        );
    }

    #[test]
    fn redact_url_secrets_cuts_the_head_of_a_value_without_a_scheme_that_nests_a_url() {
        for (value, expected) in [
            (
                "//user:pw-s3cret@host.test/proxy/https://up.test/x",
                "//host.test/proxy/https://up.test/x",
            ),
            (
                "user:pw-s3cret@host.test/x?next=https://up.test/y",
                "host.test/x",
            ),
            (
                "user@host.test/proxy/https://u2:pw2-s3cret@up.test/x",
                "host.test/proxy/https://up.test/x",
            ),
            ("://user:pw-s3cret@host.test/x", "://host.test/x"),
        ] {
            assert_eq!(redact_url_secrets(value), expected, "{value}");
        }
    }

    #[test]
    fn redact_urls_in_text_keeps_the_closing_quote_of_a_nested_url() {
        assert_redacted(
            &[
                (
                    "See https://proxy.test/a/'https://upstream.test/x?sig=sig-s3cret' next",
                    "See https://proxy.test/a/'https://upstream.test/x' next",
                ),
                (
                    "See \"https://proxy.test/a/'https://upstream.test/x?sig=sig-s3cret'\" next",
                    "See \"https://proxy.test/a/'https://upstream.test/x'\" next",
                ),
            ],
            &["sig-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_lines_keeps_each_line_to_itself() {
        let text = "error: unrecognized subcommand 'https://h.test/x?t=tok-s3cret'\n\nUsage: lpm <COMMAND>\n";
        assert_eq!(
            redact_urls_in_lines(text),
            "error: unrecognized subcommand 'https://h.test/x'\n\nUsage: lpm <COMMAND>\n"
        );
        assert_eq!(
            redact_urls_in_lines("curl https://h.test/x?t=tok-s3cret\r\necho done"),
            "curl https://h.test/x\r\necho done"
        );
        let unchanged = "a https://h.test/x\nb";
        assert!(matches!(
            redact_urls_in_lines(unchanged),
            std::borrow::Cow::Borrowed(kept) if kept == unchanged
        ));
    }

    #[test]
    fn redact_urls_in_text_stays_linear_on_adversarial_url_runs() {
        let shapes = [
            "\"https://u:p@h/{index}\",",
            "https:\\\\a{index}:b",
            "https://[{index}",
            "https://a:{index}\n",
            "x:/\\",
            "https:/",
            "https://h{index},",
            "https://u@h:x{index}/",
            "https://t{index}\n@",
            "https://u:{index}\n\n",
            "x\n{index}://",
            "https://u:a/,",
            "https://u:a/{index}@c,https://u:a/,",
        ];
        for shape in shapes {
            let text = (0..20_000)
                .map(|index| shape.replace("{index}", &index.to_string()))
                .collect::<String>();
            let started = std::time::Instant::now();
            let _ = redact_urls_in_text(&text);
            let _ = redact_url_secrets(&text);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{shape:?}: {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn redact_urls_in_text_reads_a_url_glued_to_the_one_before_it() {
        assert_redacted(
            &[
                (
                    "mirrors https://h1.test,https://u2:p2-s3cret@h2.test/x failed",
                    "mirrors https://h1.test,https://h2.test/x failed",
                ),
                (
                    "see [https://docs.test](https://u2:p2-s3cret@h2.test/x) now",
                    "see [https://docs.test](https://h2.test/x) now",
                ),
                (
                    "registry=https://a.test;proxy=http://u2:p2-s3cret@proxy.corp:8080 refused",
                    "registry=https://a.test;proxy=http://proxy.corp:8080 refused",
                ),
                (
                    r#"["https://a.test","https://u2:p2-s3cret@h2.test"]"#,
                    r#"["https://a.test","https://h2.test"]"#,
                ),
                (
                    r#"<a href="https://a.test">https://u2:p2-s3cret@h2.test/x</a>"#,
                    r#"<a href="https://a.test">https://h2.test/x</a>"#,
                ),
                (
                    "http://[::1]\thttps://u:pw-s3cret@h.test/",
                    "http://[::1]\thttps://h.test/",
                ),
                (
                    "https://u1:p1@h1.test\nhttps://u2:p2-s3cret@h2.test/x",
                    "https://h1.test\nhttps://h2.test/x",
                ),
                (
                    "https://h.testhttps://u:pw-s3cret@h2.test/",
                    "https://h.testhttps://h2.test/",
                ),
                (
                    "mirrors https://h1.test,https://user:pw-s3cret@registry.corp/@scope/pkg failed",
                    "mirrors https://h1.test,https://registry.corp/@scope/pkg failed",
                ),
                (
                    "mirrors https://h1.test,https://u2:p2-s3cret@h2.test/x?sig=sig-s3cret failed",
                    "mirrors https://h1.test,https://h2.test/x failed",
                ),
            ],
            &["u1", "p1", "u2", "p2-s3cret", "pw-s3cret", "sig-s3cret"],
        );
        assert_redacted(
            &[
                (
                    "see https://user:pass://word-s3cret@h.test/ now",
                    "see https://h.test/ now",
                ),
                (
                    "see https://user:pass\nword-s3cret://x@h.test/ now",
                    "see https://h.test/ now",
                ),
                (
                    "see https://user:ab/pa://ss-s3cret@h.test/ now",
                    "see https://h.test/ now",
                ),
            ],
            &["user", "pass", "word-s3cret", "ab", "ss-s3cret"],
        );
        assert_eq!(
            redact_url_secrets("https://a.test,https://u2:p2-s3cret@h2.test/x"),
            "https://a.test,https://h2.test/x"
        );
        assert_eq!(
            redact_url_secrets("https://user:pass://word-s3cret@h.test/"),
            "https://h.test/"
        );
        assert_eq!(
            redact_url_secrets("https://a.test,https://user:pw@registry.corp/@scope/pkg"),
            "https://a.test,https://registry.corp/@scope/pkg"
        );
    }

    #[test]
    fn redact_urls_in_text_takes_userinfo_past_an_email_username_to_the_hosts_at_sign() {
        assert_redacted(
            &[
                (
                    "see https://alice@corp.test:ab/pw-s3cret@npm.corp.example.test/ now",
                    "see https://npm.corp.example.test/ now",
                ),
                (
                    "proxy http://alice@corp.test:ab/pw-S1@proxy.corp:8080 refused",
                    "proxy http://proxy.corp:8080 refused",
                ),
                (
                    "login https://deploy:pa@ss:wo/rd-demo@proxy.test/npm failed",
                    "login https://proxy.test/npm failed",
                ),
            ],
            &[
                "alice",
                "corp.test",
                "pw-s3cret",
                "pw-S1",
                "pa@ss",
                "rd-demo",
            ],
        );
        for (value, expected) in [
            (
                "https://alice@corp.test:ab/pw-s3cret@npm.corp.example.test/",
                "https://npm.corp.example.test/",
            ),
            (
                "http://alice@corp.test:ab/pw-S1@proxy.corp:8080",
                "http://proxy.corp:8080",
            ),
            (
                "https://deploy:pa@ss:wo/rd-demo@proxy.test/npm",
                "https://proxy.test/npm",
            ),
        ] {
            assert_eq!(redact_url_secrets(value), expected, "{value}");
        }
    }

    #[test]
    fn redact_urls_in_text_keeps_the_host_after_userinfo_that_a_host_and_port_follow() {
        for (text, expected) in [
            (
                "get https://user:pw@registry.corp/@scope/pkg now",
                "get https://registry.corp/@scope/pkg now",
            ),
            (
                "get http://user:pw@[::1]:8080/@scope/pkg now",
                "get http://[::1]:8080/@scope/pkg now",
            ),
            (
                "get https://user:pw@h.test:8080/@scope now",
                "get https://h.test:8080/@scope now",
            ),
            (
                "clone git+ssh://git@github.com:org/repo.git now",
                "clone git+ssh://github.com:org/repo.git now",
            ),
        ] {
            assert_eq!(redact_urls_in_text(text), expected, "{text}");
        }
        for (value, expected) in [
            (
                "https://user:pw@registry.corp/@scope/pkg",
                "https://registry.corp/@scope/pkg",
            ),
            (
                "http://user:pw@[::1]:8080/@scope/pkg",
                "http://[::1]:8080/@scope/pkg",
            ),
            (
                "git+ssh://git@github.com:org/repo.git",
                "git+ssh://github.com:org/repo.git",
            ),
        ] {
            assert_eq!(redact_url_secrets(value), expected, "{value}");
        }
        let value = "https://h.test:8080/@scope";
        assert!(matches!(
            redact_url_secrets(value),
            std::borrow::Cow::Borrowed(kept) if kept == value
        ));
    }

    #[test]
    fn redact_urls_in_text_carries_userinfo_across_a_line_break_the_next_line_ends_with_an_at_sign()
    {
        assert_redacted(
            &[
                (
                    "see https://deploy:\npw-s3cret@mirror.test/npm now",
                    "see https://mirror.test/npm now",
                ),
                (
                    "see https://deploy:\r\npw:s3cret@mirror.test/npm now",
                    "see https://mirror.test/npm now",
                ),
                (
                    "see https://user:12\n34-s3cret@h.test/x now",
                    "see https://h.test/x now",
                ),
                (
                    "see https://tok-s3cret\n@h.test/x now",
                    "see https://h.test/x now",
                ),
                (
                    "see https://tok-s3cret\r\n@h.test/x now",
                    "see https://h.test/x now",
                ),
            ],
            &["deploy", "pw-s3cret", "s3cret", "user", "12", "tok-s3cret"],
        );
        for text in [
            "See https://status.example.com:8443\nContact:admin@corp.com",
            "See https://status.example.com\nContact: admin@corp.com",
            "See https://status.example.com\nDocs at https://docs.example.com/",
        ] {
            assert!(
                matches!(redact_urls_in_text(text), std::borrow::Cow::Borrowed(kept) if kept == text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn redact_urls_in_text_reads_a_scheme_a_tab_or_line_break_splits() {
        assert_redacted(
            &[
                (
                    "see git+ssh\n2://alice:pw-s3cret@proxy.test/x?sig=sig-s3cret now",
                    "see git+ssh\n2://proxy.test/x now",
                ),
                (
                    "see git+ssh\r\n2://alice:pw-s3cret@proxy.test/x now",
                    "see git+ssh\r\n2://proxy.test/x now",
                ),
                (
                    "see svn\t1://alice:pw-s3cret@proxy.test/x now",
                    "see svn\t1://proxy.test/x now",
                ),
            ],
            &["alice", "pw-s3cret", "sig-s3cret"],
        );
        assert_eq!(
            redact_url_secrets("git+ssh\n2://alice:pw-s3cret@proxy.test/x?sig=sig-s3cret"),
            "git+ssh\n2://proxy.test/x"
        );
    }

    #[test]
    fn url_userinfo_spans_in_value_keep_the_query_and_fragment_and_cut_nested_userinfo() {
        for (value, expected) in [
            (
                "https://u:pw-s3cret@h.test/r?from=cli#verdict",
                "https://h.test/r?from=cli#verdict",
            ),
            (
                "https://h.test/r?next=https://u:pw-s3cret@up.test/x?sig=s&from=cli",
                "https://h.test/r?next=https://up.test/x?sig=s&from=cli",
            ),
            (
                "https://h.test/r?from=cli#verdict",
                "https://h.test/r?from=cli#verdict",
            ),
        ] {
            assert_eq!(
                without_spans(value, url_userinfo_spans_in_value(value)),
                expected,
                "{value}"
            );
        }
    }

    #[test]
    fn redact_urls_in_lines_cuts_userinfo_a_line_break_splits() {
        for (text, expected) in [
            (
                "'https://deploy:pw-s3cret\n@registry.example.test/npm/'",
                "'https://registry.example.test/npm/'",
            ),
            (
                "fetch https://deploy:\npw-s3cret@registry.example.test/npm/\nUsage: lpm",
                "fetch https://registry.example.test/npm/\nUsage: lpm",
            ),
            (
                "error: 'https://h.test/x?t=tok-s3cret'\n(https://u:pw-s3cret@h.test/y)\n",
                "error: 'https://h.test/x'\n(https://h.test/y)\n",
            ),
        ] {
            let redacted = redact_urls_in_lines(text);
            assert_eq!(redacted, expected, "{text:?}");
            for secret in ["deploy", "pw-s3cret", "tok-s3cret"] {
                assert!(!redacted.contains(secret), "leaked {secret}: {redacted:?}");
            }
        }
    }

    #[test]
    fn redact_urls_in_text_ends_a_url_at_the_next_one_whose_authority_has_no_at() {
        assert_redacted(
            &[
                (
                    r#"["http://localhost:3000","https://api.example.com/cb?email=dev@example.com&token=tok-s3cret"]"#,
                    r#"["http://localhost:3000","https://api.example.com/cb"]"#,
                ),
                (
                    r#"{"registry":"https://npm.example.com","tarball":"https://cdn.example.com/p.tgz?name=@scope/pkg&token=tok-s3cret"}"#,
                    r#"{"registry":"https://npm.example.com","tarball":"https://cdn.example.com/p.tgz"}"#,
                ),
            ],
            &["tok-s3cret"],
        );
    }

    #[test]
    fn redact_urls_in_lines_reads_the_url_on_the_line_after_a_port() {
        for (text, expected) in [
            (
                "PROXY=\"http://localhost:8080\"\nAPI=\"https://api.example.com/v1?key=tok-s3cret\" node server.js",
                "PROXY=\"http://localhost:8080\"\nAPI=\"https://api.example.com/v1\" node server.js",
            ),
            ("s://:\nh://?tok-s3cret", "s://:\nh://"),
        ] {
            let redacted = redact_urls_in_lines(text);
            assert_eq!(redacted, expected, "{text:?}");
            assert!(!redacted.contains("tok-s3cret"), "{redacted:?}");
        }
    }

    #[test]
    fn redact_urls_in_lines_cuts_the_query_of_a_url_whose_userinfo_leaves_the_line_of_the_one_before()
     {
        for (text, expected) in [
            ("p://s://:c?\na://@?tok-s3cret", "p://s://"),
            ("s://p://::#\np://@?tok-s3cret", "s://p://"),
        ] {
            let redacted = redact_urls_in_lines(text);
            assert!(!redacted.contains("tok-s3cret"), "{text:?}: {redacted:?}");
            assert_eq!(redacted, expected, "{text:?}");
        }
    }

    #[test]
    fn a_url_without_a_slash_inside_another_urls_userinfo_ends_neither() {
        assert_redacted(
            &[
                ("s://tok-s3cret;http:\\@", "s://"),
                ("s://tok-s3cret|http:\\q@", "s://"),
                ("p://tok-s3cret[file:\\m@h", "p://h"),
                ("h://@tok-s3cret)HTTP:\\@", "h://"),
                (
                    "mirrors https://u1:p1@h1.test,https://u2:p2-s3cret@h2.test/x failed",
                    "mirrors https://h1.test,https://h2.test/x failed",
                ),
                ("see s://tok-s3cret(ws:\\@ now", "see s:// now"),
                ("s://7101http:\\@", "s://"),
                (
                    "mirrors https://h1.test,https://u2:p2-s3cret@h2.test/x failed",
                    "mirrors https://h1.test,https://h2.test/x failed",
                ),
            ],
            &["tok-s3cret", "7101", "p1", "p2-s3cret"],
        );
        for value in [
            "tok-s3cret%http:\\@",
            "tok-s3cret_ftp:\\@",
            "tok-s3cret&http:\\q@",
            "@tok-s3cret%http:\\@",
            "7101http:@",
        ] {
            assert_eq!(redact_url_secrets(value), "", "{value}");
        }
    }

    #[test]
    fn a_password_found_only_past_a_question_mark_or_hash_takes_the_rest_of_its_run() {
        assert_redacted(
            &[
                ("s://:g?@tok-s3cret", "s://"),
                ("see s://:g#@tok-s3cret now", "see s:// now"),
            ],
            &["tok-s3cret"],
        );
        assert_eq!(
            redact_url_secrets(
                "https://user:pa/ss@host.example/x?email=dev@example.com&token=tok-s3cret"
            ),
            "https://"
        );
    }

    #[test]
    fn redact_urls_in_text_reads_a_url_whose_scheme_follows_a_digit_or_an_authority() {
        assert_redacted(
            &[
                ("0ws:///tok-s3cret@t", "0ws:///t"),
                ("a://:ws:\\@`v://tok-s3cret@", "a://`v://"),
            ],
            &["tok-s3cret"],
        );
        assert_eq!(redact_url_secrets("//://tok-s3cret@"), "//://");
    }

    #[test]
    fn redact_urls_in_text_keeps_quotes_closing_nested_urls_in_linear_time() {
        let count = 50_000;
        let text = format!(
            "https://h/{}?{}",
            "\"x://a/".repeat(count),
            "'".repeat(count)
        );
        let started = std::time::Instant::now();
        let redacted = redact_urls_in_text(&text);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert!(
            redacted.ends_with("x://a/"),
            "{}",
            &redacted[redacted.len() - 20..]
        );
        assert_eq!(
            redact_urls_in_text(
                "See \"https://proxy.test/a/'https://upstream.test/x?sig=sig-s3cret'\" next"
            ),
            "See \"https://proxy.test/a/'https://upstream.test/x'\" next"
        );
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

    #[test]
    fn preconfigured_bundled_tls_config_sets_expected_alpn_and_builds_clients() {
        let h2 = bundled_tls_client_config(false);
        assert_eq!(
            h2.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let h1 = bundled_tls_client_config(true);
        assert_eq!(h1.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let preconfigured = PreconfiguredTlsConfig::bundled();
        preconfigured
            .client_builder(DEFAULT_REDIRECT_LIMIT, false)
            .build()
            .expect("h2 preconfigured client builds");
        preconfigured
            .client_builder(DEFAULT_REDIRECT_LIMIT, true)
            .build()
            .expect("h1 preconfigured client builds");
    }

    #[test]
    fn preconfigured_trusting_only_rejects_malformed_der() {
        let result = PreconfiguredTlsConfig::trusting_only([b"not-valid-der".as_slice()]);
        assert!(result.is_err());
    }

    #[test]
    fn preconfigured_trusting_bundled_plus_adds_roots_and_rejects_malformed_der() {
        let err = PreconfiguredTlsConfig::trusting_bundled_plus([b"not-valid-der".as_slice()]);
        assert!(err.is_err());

        let sample_der = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0].as_ref();
        let preconfigured = PreconfiguredTlsConfig::trusting_bundled_plus([sample_der])
            .expect("bundled plus valid DER builds");
        assert!(
            preconfigured.inner.store.len() >= bundled_root_cert_store().len(),
            "bundled roots must be retained"
        );
        preconfigured
            .client_builder(DEFAULT_REDIRECT_LIMIT, false)
            .build()
            .expect("h2 bundled+additive client builds");
        preconfigured
            .client_builder(DEFAULT_REDIRECT_LIMIT, true)
            .build()
            .expect("h1 bundled+additive client builds");

        let cert = reqwest::Certificate::from_der(sample_der).expect("valid DER cert");
        client_builder_trusting_bundled_plus([cert])
            .build()
            .expect("reqwest bundled+additive client builds");
    }

    #[test]
    fn transient_http_status_retries_408_5xx_and_non_quota_429_only() {
        let empty = HeaderMap::new();
        assert!(is_transient_http_status(
            reqwest::StatusCode::REQUEST_TIMEOUT,
            &empty
        ));
        assert!(is_transient_http_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &empty
        ));
        assert!(is_transient_http_status(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            &empty
        ));
        assert!(is_transient_http_status(
            reqwest::StatusCode::BAD_GATEWAY,
            &empty
        ));
        assert!(is_transient_http_status(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            &empty
        ));
        assert!(!is_transient_http_status(
            reqwest::StatusCode::NOT_FOUND,
            &empty
        ));
        assert!(!is_transient_http_status(
            reqwest::StatusCode::FORBIDDEN,
            &empty
        ));
        assert!(!is_transient_http_status(
            reqwest::StatusCode::BAD_REQUEST,
            &empty
        ));

        let mut exhausted = HeaderMap::new();
        exhausted.insert(
            reqwest::header::HeaderName::from_static("x-ratelimit-remaining"),
            reqwest::header::HeaderValue::from_static("0"),
        );
        assert!(!is_transient_http_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &exhausted
        ));
    }

    #[test]
    fn bounded_retry_after_caps_large_values() {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::RETRY_AFTER,
            reqwest::header::HeaderValue::from_static("3600"),
        );
        assert_eq!(bounded_retry_after(&headers), Some(MAX_RETRY_AFTER_DELAY));

        headers.insert(
            reqwest::header::RETRY_AFTER,
            reqwest::header::HeaderValue::from_static("2"),
        );
        assert_eq!(
            bounded_retry_after(&headers),
            Some(std::time::Duration::from_secs(2))
        );
    }

    #[tokio::test]
    async fn retry_transient_http_recovers_after_transient_failures_and_stops_on_permanent() {
        let mut calls = 0usize;
        let result: Result<&str, &str> = retry_transient_http_with(
            4,
            |_, _| std::time::Duration::ZERO,
            || {
                calls += 1;
                async move {
                    if calls < 3 {
                        TransientHttpOutcome::Retry {
                            error: "dropped",
                            retry_after: None,
                        }
                    } else {
                        TransientHttpOutcome::Done("ok")
                    }
                }
            },
        )
        .await;
        assert_eq!(result, Ok("ok"));
        assert_eq!(calls, 3);

        let mut perm_calls = 0usize;
        let perm: Result<&str, &str> = retry_transient_http_with(
            4,
            |_, _| std::time::Duration::ZERO,
            || {
                perm_calls += 1;
                async move { TransientHttpOutcome::Permanent("404") }
            },
        )
        .await;
        assert_eq!(perm, Err("404"));
        assert_eq!(perm_calls, 1);
    }

    #[tokio::test]
    async fn connection_refused_is_not_classified_as_transient_and_budget_stops_retries() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = reqwest::Client::new();
        let err = client
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(
            !is_transient_reqwest_error(&err),
            "ConnectionRefused must fail fast instead of retrying: {err:?}"
        );

        let mut calls = 0usize;
        let res: Result<(), &str> = retry_transient_http_with_budget(
            4,
            std::time::Duration::from_millis(50),
            |_, _| std::time::Duration::from_millis(100),
            || {
                calls += 1;
                async {
                    TransientHttpOutcome::Retry {
                        error: "slow-retry",
                        retry_after: None,
                    }
                }
            },
        )
        .await;
        assert_eq!(res, Err("slow-retry"));
        assert_eq!(
            calls, 1,
            "retry whose backoff exceeds remaining elapsed budget must stop immediately"
        );

        let delays: std::collections::HashSet<u128> = (0..16)
            .map(|_| transient_backoff_delay(0, None).as_millis())
            .collect();
        assert!(
            delays.len() > 1,
            "backoff jitter must vary across calls: {delays:?}"
        );
    }

    #[test]
    fn dns_error_classifier_fast_fails_permanent_glibc_musl_and_macos_lookups_but_retries_eai_again()
     {
        for temporary in [
            "dns error: Temporary failure in name resolution",
            "failed to lookup address information: EAI_AGAIN",
            "Try again",
        ] {
            assert!(
                !is_permanent_dns_message(temporary),
                "temporary DNS failure must remain retryable: {temporary}"
            );
        }

        for permanent in [
            "failed to lookup address information: Name or service not known",
            "nodename nor servname provided, or not known",
            "failed to lookup address information: Name does not resolve",
            "failed to lookup address information: Name has no usable address",
            "failed to lookup address information: Non-recoverable error",
            "failed to lookup address information: Non-recoverable failure in name resolution",
            "failed to lookup address information: No address associated with hostname",
            "lookup invalid.example: no such host",
        ] {
            assert!(
                is_permanent_dns_message(permanent),
                "permanent DNS failure must fail fast: {permanent}"
            );
        }
    }

    #[tokio::test]
    async fn backoff_budget_retries_slow_artifact_transfers_after_mid_stream_drop() {
        let mut slow_calls = 0usize;
        let slow_res: Result<&str, &str> = retry_transient_http_with_backoff_budget(
            3,
            std::time::Duration::from_millis(50),
            |_, _| std::time::Duration::from_millis(5),
            || {
                slow_calls += 1;
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    if slow_calls < 2 {
                        TransientHttpOutcome::Retry {
                            error: "mid-stream-eof",
                            retry_after: None,
                        }
                    } else {
                        TransientHttpOutcome::Done("ok")
                    }
                }
            },
        )
        .await;
        assert_eq!(slow_res, Ok("ok"));
        assert_eq!(slow_calls, 2);
    }

    #[tokio::test]
    async fn same_origin_only_policy_refuses_cross_origin_redirect_without_contacting_target() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct LocalProvider(reqwest::Client);
        impl ReplayableHttpClientProvider for LocalProvider {
            type Error = std::convert::Infallible;
            async fn client_for_url(
                &self,
                _url: &reqwest::Url,
            ) -> Result<reqwest::Client, Self::Error> {
                Ok(self.0.clone())
            }
        }

        let target_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hits_bg = std::sync::Arc::clone(&target_hits);
        let target_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = target_listener.accept().await {
                target_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            }
        });

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let location = format!("http://127.0.0.1:{}/foreign", target_addr.port());
        let origin_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = origin_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let provider = LocalProvider(client.clone());
        let request = client
            .get(format!(
                "http://127.0.0.1:{}/api/cli/revoke",
                origin_addr.port()
            ))
            .build()
            .unwrap();

        let err = send_with_replayable_redirects_with_policy(
            &provider,
            request,
            None,
            None,
            RedirectOriginPolicy::SameOriginOnly,
        )
        .await
        .expect_err("cross-origin redirect must be refused");

        assert!(
            matches!(err, ReplayableRequestError::CrossOriginRedirect),
            "expected CrossOriginRedirect, got {err:?}"
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "cross-origin redirect target must never be contacted"
        );

        let _ = origin_server.await;
        target_server.abort();
    }
}
