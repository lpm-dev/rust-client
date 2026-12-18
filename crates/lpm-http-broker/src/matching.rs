//! Host/authority validation, CONNECT target safety, path canonicalization and
//! folding, method-override refusal, and placement-bound credential substitution.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::header::{AUTHORIZATION, HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri};
use lpm_env_companion::brokered::{
    FORBIDDEN_WILDCARD_SUFFIXES, HttpBinding, HttpPathPolicy, HttpPlacement,
};
use percent_encoding::{percent_decode_str, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::catalog::is_minting_route_denied;
use crate::placeholder::{QUERY_VALUE_ENCODE_SET, validate_real_secret};

pub const BROKER_PORT_BLOCK_START: u16 = 23_552;
pub const BROKER_PORT_BLOCK_END: u16 = 23_615;

const METHOD_OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-method-override",
    "x-http-method",
];

const FOLDED_FORMAT_EXTENSIONS: &[&str] = &[
    ".json", ".xml", ".yaml", ".yml", ".txt", ".csv", ".html", ".htm", ".ndjson",
];

/// A single active HTTP credential binding in a session.
#[derive(Clone)]
pub struct ActiveHttpBinding {
    pub env_key: String,
    pub binding: HttpBinding,
    pub standin: String,
    pub real_secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for ActiveHttpBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveHttpBinding")
            .field("env_key", &self.env_key)
            .field("hosts", &self.binding.hosts)
            .field("preset_id", &self.binding.preset_id)
            .field("standin_len", &self.standin.len())
            .field("real_secret", &"[REDACTED]")
            .finish()
    }
}

/// Structured refusal produced by request matching / substitution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRejection {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub binding_key: Option<String>,
}

impl RequestRejection {
    pub fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        binding_key: Option<String>,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            binding_key,
        }
    }
}

/// Outcome of inspecting and substituting a decrypted request on a bound host.
#[derive(Debug, Clone, Default)]
pub struct SubstitutionOutcome {
    /// Env keys whose stand-in was substituted in this request.
    pub substituted_keys: Vec<String>,
    /// Any dynamic Basic `user:real` base64 strings injected during this request
    /// so the response scrubber can add them if they weren't pre-computed.
    pub extra_scrub_forms: Vec<Zeroizing<Vec<u8>>>,
    /// Canonical path recorded for session logging (never contains query string).
    pub canonical_path: String,
}

/// Normalizes a hostname: lowercase and strip a single trailing dot.
pub fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Returns true if `ip` is loopback, link-local, unspecified, or IPv4-mapped local.
pub fn is_disallowed_connect_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => is_disallowed_v6(v6),
    }
}

fn is_disallowed_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
}

fn is_disallowed_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() {
        return true;
    }
    // fe80::/10 link-local unicast
    if (v6.segments()[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_disallowed_v4(v4);
    }
    false
}

/// Validates a CONNECT target `(host, port)` against local/link-local/self
/// targeting BEFORE DNS resolution.
pub fn validate_connect_target(
    host: &str,
    port: u16,
    own_listen_addr: SocketAddr,
) -> Result<(), &'static str> {
    if host.is_empty() || port == 0 {
        return Err("empty host or zero port");
    }
    let clean = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let norm = normalize_host(clean);
    if norm == "localhost" || norm.ends_with(".localhost") {
        return Err("CONNECT to localhost is refused");
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        if is_disallowed_connect_ip(ip) {
            return Err("CONNECT to loopback, link-local, or unspecified IP is refused");
        }
        if ip == own_listen_addr.ip() && port == own_listen_addr.port() {
            return Err("CONNECT to proxy's own address is refused");
        }
        return Ok(());
    }
    // Reject decimal/octal/hex IPv4 integer shorthands (`2130706433`, `0x7f000001`,
    // `127.1`, `0177.0.0.1`).
    if looks_like_numeric_ip_shorthand(&norm) {
        return Err("CONNECT to numeric IP shorthand is refused");
    }
    Ok(())
}

/// Validates a resolved upstream `SocketAddr` after DNS lookup (blocks DNS names
/// like `localtest.me` that resolve to loopback/link-local/unspecified or the
/// proxy's own address).
pub fn validate_resolved_connect_addr(
    addr: SocketAddr,
    own_listen_addr: SocketAddr,
) -> Result<(), &'static str> {
    if is_disallowed_connect_ip(addr.ip()) {
        return Err("CONNECT target resolved to loopback, link-local, or unspecified address");
    }
    if addr == own_listen_addr {
        return Err("CONNECT target resolved to proxy's own address");
    }
    Ok(())
}

/// Validates a chained corporate upstream proxy address.
///
/// Non-LPM loopback proxies (cntlm, Px, Zscaler) are permitted; only LPM's own
/// listener or the broker port block (`23552..=23615`) on local addresses is
/// refused.
pub fn validate_chained_proxy_target(
    host: &str,
    port: u16,
    own_listen_addr: SocketAddr,
) -> Result<(), &'static str> {
    if host.is_empty() || port == 0 {
        return Err("chained proxy host or port is invalid");
    }
    let clean = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let norm = normalize_host(clean);
    let is_local = norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.parse::<IpAddr>().is_ok_and(is_local_bind_ip)
        || looks_like_numeric_ip_shorthand(&norm);
    if is_local
        && (port == own_listen_addr.port()
            || (BROKER_PORT_BLOCK_START..=BROKER_PORT_BLOCK_END).contains(&port))
    {
        return Err("chained upstream proxy cannot target LPM's listener or broker port block");
    }
    Ok(())
}

/// Validates a DNS-resolved chained corporate proxy `SocketAddr`.
pub fn validate_resolved_chained_proxy_addr(
    addr: SocketAddr,
    own_listen_addr: SocketAddr,
) -> Result<(), &'static str> {
    if is_local_bind_ip(addr.ip())
        && (addr.port() == own_listen_addr.port()
            || (BROKER_PORT_BLOCK_START..=BROKER_PORT_BLOCK_END).contains(&addr.port()))
    {
        return Err("chained upstream proxy resolved to LPM's listener or broker port block");
    }
    Ok(())
}

fn is_local_bind_ip(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified()),
            IpAddr::V4(_) => false,
        }
}

fn looks_like_numeric_ip_shorthand(norm: &str) -> bool {
    if norm.is_empty() {
        return false;
    }
    // Single-label integer or hex (`2130706433`, `0x7f000001`).
    if !norm.contains('.') {
        return norm.bytes().all(|b| b.is_ascii_digit())
            || (norm.starts_with("0x")
                && norm.len() > 2
                && norm[2..].bytes().all(|b| b.is_ascii_hexdigit()));
    }
    // Multi-label where final label is purely digits or 0x-hex (`127.1`, `0177.0.0.1`).
    if let Some(last) = norm.rsplit('.').next() {
        return !last.is_empty()
            && (last.bytes().all(|b| b.is_ascii_digit())
                || (last.starts_with("0x")
                    && last.len() > 2
                    && last[2..].bytes().all(|b| b.is_ascii_hexdigit())));
    }
    false
}

/// Checks whether a CONNECT `host` matches a binding's allowed host patterns.
///
/// Wildcards (`*.example.com`) match strictly one single subdomain label and are
/// never honored on multi-tenant suffixes.
pub fn host_matches_pattern(connect_host: &str, pattern: &str) -> bool {
    let host = normalize_host(connect_host);
    let pat = normalize_host(pattern);
    if let Some(base) = pat.strip_prefix("*.") {
        if FORBIDDEN_WILDCARD_SUFFIXES
            .iter()
            .any(|s| base == *s || base.ends_with(&format!(".{s}")))
        {
            return false;
        }
        return host.strip_suffix(base).is_some_and(|prefix| {
            prefix.len() > 1 && prefix.ends_with('.') && !prefix[..prefix.len() - 1].contains('.')
        });
    }
    host == pat
}

pub fn binding_matches_host(binding: &HttpBinding, connect_host: &str) -> bool {
    binding
        .hosts
        .iter()
        .any(|pat| host_matches_pattern(connect_host, pat))
}

/// Validates that `Host` / `:authority` (and absolute-form URI if present) match
/// the CONNECT `(connect_host, connect_port)`, normalizing `:443`.
///
/// Mismatches, missing `Host`, or duplicate `Host` headers return `421`.
pub fn validate_request_authority(
    uri: &Uri,
    headers: &HeaderMap,
    is_http2: bool,
    connect_host: &str,
    connect_port: u16,
) -> Result<(), RequestRejection> {
    let expected_host = normalize_host(connect_host);
    let host_headers: Vec<&HeaderValue> = headers.get_all(HOST).iter().collect();
    if host_headers.len() > 1 {
        return Err(RequestRejection::new(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected_request",
            "duplicate Host header on bound tunnel",
            None,
        ));
    }

    let uri_auth = uri.authority().map(|a| a.as_str());
    let header_host = match host_headers.first() {
        Some(hv) => {
            let s = hv.to_str().map_err(|_| {
                RequestRejection::new(
                    StatusCode::MISDIRECTED_REQUEST,
                    "misdirected_request",
                    "non-UTF8 Host header on bound tunnel",
                    None,
                )
            })?;
            Some(s)
        }
        None => None,
    };

    if is_http2 {
        if uri_auth.is_none() && header_host.is_none() {
            return Err(RequestRejection::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
                "missing :authority on HTTP/2 request",
                None,
            ));
        }
    } else if header_host.is_none() {
        return Err(RequestRejection::new(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected_request",
            "missing Host header on HTTP/1.1 request",
            None,
        ));
    }

    if let Some(auth) = uri_auth {
        check_authority_matches(auth, &expected_host, connect_port)?;
    }
    if let Some(h) = header_host {
        check_authority_matches(h, &expected_host, connect_port)?;
    }
    Ok(())
}

fn check_authority_matches(
    authority: &str,
    expected_host: &str,
    expected_port: u16,
) -> Result<(), RequestRejection> {
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(RequestRejection::new(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected_request",
            "invalid Host/:authority value",
            None,
        ));
    }
    let (host_part, port_part) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return Err(RequestRejection::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
                "malformed bracketed Host/:authority",
                None,
            ));
        };
        if tail.is_empty() {
            (h, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (h, Some(p))
        } else {
            return Err(RequestRejection::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
                "malformed Host/:authority port",
                None,
            ));
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(RequestRejection::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
                "ambiguous Host/:authority",
                None,
            ));
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    let norm_host = normalize_host(host_part);
    let actual_port = match port_part {
        None => 443u16,
        Some(p) => p.parse::<u16>().map_err(|_| {
            RequestRejection::new(
                StatusCode::MISDIRECTED_REQUEST,
                "misdirected_request",
                "invalid port in Host/:authority",
                None,
            )
        })?,
    };

    if norm_host != expected_host || actual_port != expected_port {
        return Err(RequestRejection::new(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected_request",
            "Host/:authority does not match CONNECT tunnel host",
            None,
        ));
    }
    Ok(())
}

/// Canonicalized + folded representations of a request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPath {
    /// Case-sensitive canonical path preserving empty segments (for allowlists).
    pub canonical: String,
    /// Individual case-sensitive decoded segments (empty segments preserved).
    pub canonical_segments: Vec<String>,
    /// Lowercase folded segments with empty segments collapsed, `;params`
    /// stripped, and format extension stripped from the final segment (for deny
    /// lists and preset minting rules).
    pub folded_segments: Vec<String>,
    pub folded: String,
}

/// Validates, canonicalizes, and folds a raw URI path on a bound host.
///
/// Rejects (`400 credential_path_rejected`) dot segments (`.` / `..` / `.;` / `..;`),
/// backslashes, NUL, encoded `/` or `\`, overlong UTF-8 percent escapes, invalid
/// percent escapes, and double-encoded `.` / `/` / `\` / NUL.
pub fn canonicalize_and_fold_path(raw_path: &str) -> Result<ParsedPath, RequestRejection> {
    let reject = |msg: &str| {
        RequestRejection::new(
            StatusCode::BAD_REQUEST,
            "credential_path_rejected",
            msg,
            None,
        )
    };
    if raw_path.is_empty() || !raw_path.starts_with('/') {
        return Err(reject("request path must start with '/'"));
    }
    if raw_path
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b.is_ascii_control())
    {
        return Err(reject(
            "request path contains backslash, NUL, or control byte",
        ));
    }

    // Validate percent-escapes strictly, checking for forbidden single-encoded
    // and double-encoded characters (`.`, `/`, `\`, NUL) and overlong UTF-8.
    let bytes = raw_path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(reject("truncated percent-escape in request path"));
            }
            let Some(b) = decode_hex_pair(bytes[i + 1], bytes[i + 2]) else {
                return Err(reject("invalid hex in percent-escape in request path"));
            };
            if matches!(b, 0 | b'/' | b'\\') {
                return Err(reject("encoded slash, backslash, or NUL in request path"));
            }
            // Check for double-encoded (or deeper) `.`, `/`, `\`, or NUL (`%25...`).
            if b == b'%' {
                let mut look = i + 3;
                // Peel repeated `25` prefixes to catch `%252e`, `%25252e`, etc.
                while look + 1 < bytes.len()
                    && decode_hex_pair(bytes[look], bytes[look + 1]) == Some(b'%')
                {
                    look += 2;
                }
                if look + 1 < bytes.len()
                    && let Some(inner) = decode_hex_pair(bytes[look], bytes[look + 1])
                    && matches!(inner, 0 | b'.' | b'/' | b'\\')
                {
                    return Err(reject(
                        "double-encoded dot, slash, backslash, or NUL in request path",
                    ));
                }
            }
            i += 3;
        } else {
            i += 1;
        }
    }

    let mut canonical_segments = Vec::new();
    let mut folded_segments = Vec::new();

    for raw_seg in raw_path[1..].split('/') {
        let decoded_bytes = percent_decode_str(raw_seg).collect::<Vec<u8>>();
        // Rust's `from_utf8` strictly rejects overlong UTF-8 (e.g., `%c0%ae`).
        let decoded = std::str::from_utf8(&decoded_bytes)
            .map_err(|_| reject("invalid or overlong UTF-8 sequence in request path"))?;
        if decoded
            .bytes()
            .any(|b| b == 0 || b == b'/' || b == b'\\' || b.is_ascii_control())
        {
            return Err(reject("decoded path segment contains disallowed byte"));
        }
        // Refuse any remaining valid `%HH` percent-escape after single decoding
        // (catches mixed double/triple encodings such as `%25%32%65` and `%25%32%66`).
        if contains_percent_escape(decoded.as_bytes()) {
            return Err(reject("double-encoded percent-escape in request path"));
        }
        // Check dot-segments and matrix-param dot-segments (`.;`, `..;`).
        let before_semi = decoded.split(';').next().unwrap_or(decoded);
        if before_semi == "." || before_semi == ".." {
            return Err(reject("dot-segment is forbidden in request path"));
        }

        canonical_segments.push(decoded.to_owned());

        if !decoded.is_empty() {
            let folded_seg = before_semi.to_ascii_lowercase();
            if !folded_seg.is_empty() {
                folded_segments.push(folded_seg);
            }
        }
    }

    // Strip known format extension on the final folded segment (e.g. `.json`, `.xml`).
    if let Some(last) = folded_segments.last_mut() {
        for ext in FOLDED_FORMAT_EXTENSIONS {
            if let Some(stripped) = last.strip_suffix(ext)
                && !stripped.is_empty()
            {
                *last = stripped.to_owned();
                break;
            }
        }
    }

    let canonical = if canonical_segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", canonical_segments.join("/"))
    };
    let folded = if folded_segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", folded_segments.join("/"))
    };

    Ok(ParsedPath {
        canonical,
        canonical_segments,
        folded_segments,
        folded,
    })
}

fn decode_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = from_hex_digit(hi)?;
    let l = from_hex_digit(lo)?;
    Some((h << 4) | l)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn contains_percent_escape(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' && decode_hex_pair(bytes[i + 1], bytes[i + 2]).is_some() {
            return true;
        }
        i += 1;
    }
    false
}

/// Checks if a request carries a method-override header or `_method` query param
/// (including `;`-delimited query strings and percent-encoded query keys such as
/// `%5Fmethod` or `_m%65thod`).
pub fn has_method_override(headers: &HeaderMap, query: Option<&str>) -> bool {
    for &name in METHOD_OVERRIDE_HEADERS {
        if headers.contains_key(name) {
            return true;
        }
    }
    if let Some(q) = query
        && form_pairs_have_method_override(q)
    {
        return true;
    }
    false
}

/// Checks whether a request body carries a `_method` override parameter in
/// `application/x-www-form-urlencoded`, any `multipart/*` type (`form-data`,
/// `mixed`, `related`), or an untyped body. Operates directly on raw bytes so
/// non-UTF-8 bytes or chunk boundaries can never make the check fail open.
pub fn body_has_form_method_override(content_type: Option<&str>, body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let media_type = extract_media_type(content_type);
    if media_type.is_empty() {
        return form_bytes_have_method_override(body) || multipart_bytes_have_method_override(body);
    }
    if is_multipart_media_type(media_type) {
        return multipart_bytes_have_method_override(body);
    }
    if media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return form_bytes_have_method_override(body);
    }
    false
}

/// C `isspace` whitespace class (` `, `\t`, `\r`, `\n`, `\x0b` VT, `\x0c` FF)
/// shared between form and multipart method-override scanners so parser rules
/// cannot drift across buffered and streamed paths.
#[inline]
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
}

#[inline]
fn is_mp_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Returns true iff lowercase byte `lower` matches the expected character of
/// `_method` or `.method` at position `idx`. Neither target contains `n`, so
/// killing any live multipart candidate on the first prefix mismatch ensures
/// it can never swallow the start of a following `name=` parameter.
#[inline]
fn matches_target_prefix_byte(idx: usize, lower: u8) -> bool {
    match idx {
        0 => lower == b'_' || lower == b'.',
        1 => lower == b'm',
        2 => lower == b'e',
        3 => lower == b't',
        4 => lower == b'h',
        5 => lower == b'o',
        6 => lower == b'd',
        _ => false,
    }
}

#[inline]
fn is_unquoted_multipart_delim(b: u8) -> bool {
    is_c_space(b)
        || matches!(
            b,
            0 | b';'
                | b'"'
                | b'/'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'@'
                | b','
                | b':'
                | b'\\'
                | b'['
                | b']'
                | b'?'
                | b'='
        )
}

/// Maximum non-whitespace scan window for a single multipart `name*=` or
/// escaped-quote candidate before failing closed.
pub const MULTIPART_OVERRIDE_WINDOW: usize = 128;

/// Returns true if `content_type` is a form or `multipart/*` type (or missing)
/// where a `_method` override could appear past the pre-buffered body prefix.
pub fn content_type_may_carry_method_override(content_type: Option<&str>) -> bool {
    let media_type = extract_media_type(content_type);
    media_type.is_empty()
        || media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || is_multipart_media_type(media_type)
}

#[inline]
pub fn is_multipart_media_type(media_type: &str) -> bool {
    media_type
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("multipart/"))
}

#[inline]
pub fn extract_media_type(content_type: Option<&str>) -> &str {
    content_type.map_or("", |ct| {
        ct.trim_start()
            .split([';', ',', ' ', '\t'])
            .next()
            .unwrap_or("")
            .trim()
    })
}

/// Streaming O(1)-memory scanner for `application/x-www-form-urlencoded`
/// `_method` / `.method` override keys across arbitrary frame boundaries.
///
/// Tracks `&`/`;` and `=` boundaries continuously so splitting a legitimate
/// key like `payment_method=card` across frames never causes a false positive,
/// while splitting `&_method=DELETE` (even with percent-encoding or whitespace
/// padding) across arbitrary frames is always detected.
#[derive(Clone, Debug)]
pub struct FormOverrideScanner {
    in_key: bool,
    len: usize,
    started: bool,
    trailing_ws: bool,
    mismatch: bool,
    nul_seen: bool,
    pct_state: u8,
    pct_hi: u8,
}

impl Default for FormOverrideScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl FormOverrideScanner {
    pub fn new() -> Self {
        Self {
            in_key: true,
            len: 0,
            started: false,
            trailing_ws: false,
            mismatch: false,
            nul_seen: false,
            pct_state: 0,
            pct_hi: 0,
        }
    }

    fn reset_key(&mut self) {
        self.in_key = true;
        self.len = 0;
        self.started = false;
        self.trailing_ws = false;
        self.mismatch = false;
        self.nul_seen = false;
        self.pct_state = 0;
        self.pct_hi = 0;
    }

    fn push_decoded_byte(&mut self, b: u8) {
        if self.mismatch || self.nul_seen {
            return;
        }
        if b == 0 {
            self.nul_seen = true;
            return;
        }
        if is_c_space(b) {
            if self.started {
                self.trailing_ws = true;
            }
            return;
        }
        let lower = b.to_ascii_lowercase();
        if self.trailing_ws || !matches_target_prefix_byte(self.len, lower) {
            self.mismatch = true;
            return;
        }
        self.started = true;
        self.len += 1;
    }

    fn flush_incomplete_pct(&mut self) {
        match self.pct_state {
            1 => {
                self.pct_state = 0;
                self.push_decoded_byte(b'%');
            }
            2 => {
                let hi = self.pct_hi;
                self.pct_state = 0;
                self.push_decoded_byte(b'%');
                self.push_decoded_byte(hi);
            }
            _ => {}
        }
    }

    fn current_key_matches(&mut self) -> bool {
        if !self.in_key {
            return false;
        }
        self.flush_incomplete_pct();
        !self.mismatch && self.len == 7
    }

    /// Feeds one raw byte into the current key without interpreting `=`, `&`,
    /// or `;` as delimiters (used by RFC 2231 `name*=` value decoding).
    fn push_key_byte(&mut self, raw: u8) {
        if self.mismatch || self.nul_seen {
            return;
        }
        match self.pct_state {
            0 => {
                if raw == b'%' {
                    self.pct_state = 1;
                } else if raw == b'+' {
                    self.push_decoded_byte(b' ');
                } else {
                    self.push_decoded_byte(raw);
                }
            }
            1 => {
                if raw.is_ascii_hexdigit() {
                    self.pct_hi = raw;
                    self.pct_state = 2;
                } else {
                    self.pct_state = 0;
                    self.push_decoded_byte(b'%');
                    if raw == b'%' {
                        self.pct_state = 1;
                    } else if raw == b'+' {
                        self.push_decoded_byte(b' ');
                    } else {
                        self.push_decoded_byte(raw);
                    }
                }
            }
            _ => {
                if let Some(dec) = decode_hex_pair(self.pct_hi, raw) {
                    self.pct_state = 0;
                    self.push_decoded_byte(dec);
                } else {
                    let hi = self.pct_hi;
                    self.pct_state = 0;
                    self.push_decoded_byte(b'%');
                    self.push_decoded_byte(hi);
                    if raw == b'%' {
                        self.pct_state = 1;
                    } else if raw == b'+' {
                        self.push_decoded_byte(b' ');
                    } else {
                        self.push_decoded_byte(raw);
                    }
                }
            }
        }
    }

    /// Feeds `chunk` and returns `true` as soon as a `_method` / `.method` key
    /// is completed by `=`, `&`, or `;`.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        for &raw in chunk {
            if raw == b'&' || raw == b';' {
                if self.current_key_matches() {
                    return true;
                }
                self.reset_key();
                continue;
            }
            if !self.in_key {
                continue;
            }
            if raw == b'=' {
                if self.current_key_matches() {
                    return true;
                }
                self.in_key = false;
                continue;
            }
            self.push_key_byte(raw);
        }
        false
    }

    /// Finalizes at end-of-body so a bare `_method` key without `=` is caught.
    pub fn finish(&mut self) -> bool {
        self.current_key_matches()
    }
}

#[derive(Clone, Debug)]
enum MpState {
    Idle,
    MatchName(u8),
    AfterName {
        is_ext: bool,
        ws_after_star: bool,
    },
    AfterEq,
    Quoted {
        quote: u8,
        len: usize,
        started: bool,
        trailing_ws: bool,
        escaped: bool,
        non_ws_steps: usize,
    },
    Unquoted {
        len: usize,
    },
}

/// Single-pass, O(1)-memory carried-state scanner for multipart `name`
/// `_method` / `.method` override parameters across arbitrary frame splits.
///
/// Produces identical results regardless of how the request body is chunked,
/// visits every input byte once, kills non-matching candidates on the first
/// mismatched byte so a following `name=` is never swallowed, and fails closed
/// immediately on any RFC 2231 extended or continuation `name*=` / `name*<digit>`
/// parameter (while leaving `filename*=` / `filename*0=` unaffected via the
/// identifier-boundary check).
#[derive(Clone, Debug)]
pub struct MultipartOverrideScanner {
    state: MpState,
    prev_was_ident: bool,
}

impl Default for MultipartOverrideScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl MultipartOverrideScanner {
    pub fn new() -> Self {
        Self {
            state: MpState::Idle,
            prev_was_ident: false,
        }
    }

    #[inline]
    fn enter_idle(&mut self, b: u8) {
        if !self.prev_was_ident && b.eq_ignore_ascii_case(&b'n') {
            self.state = MpState::MatchName(1);
        } else {
            self.state = MpState::Idle;
        }
    }

    fn push_unquoted(&mut self, b: u8, mut len: usize) -> bool {
        if is_unquoted_multipart_delim(b) {
            let matched = len == 7;
            self.state = MpState::Idle;
            matched
        } else if !matches_target_prefix_byte(len, b.to_ascii_lowercase()) {
            self.enter_idle(b);
            false
        } else {
            len += 1;
            self.state = MpState::Unquoted { len };
            false
        }
    }

    fn push_byte(&mut self, b: u8) -> bool {
        let state = std::mem::replace(&mut self.state, MpState::Idle);
        let matched = match state {
            MpState::Idle => {
                self.enter_idle(b);
                false
            }
            MpState::MatchName(m) => {
                let expected = b"name"[m as usize];
                if b.eq_ignore_ascii_case(&expected) {
                    if m == 3 {
                        self.state = MpState::AfterName {
                            is_ext: false,
                            ws_after_star: false,
                        };
                    } else {
                        self.state = MpState::MatchName(m + 1);
                    }
                } else {
                    self.enter_idle(b);
                }
                false
            }
            MpState::AfterName {
                is_ext,
                ws_after_star,
            } => {
                if !is_ext && b == b'*' {
                    self.state = MpState::AfterName {
                        is_ext: true,
                        ws_after_star: false,
                    };
                    false
                } else if is_ext && !ws_after_star && b.is_ascii_digit() {
                    // Fail closed on RFC 2231 continuations (`name*0=`, `name *0=`, `name*0*=`, `name*1=`)
                    // while allowing `name * 2` (whitespace between `*` and digit).
                    self.state = MpState::Idle;
                    true
                } else if is_c_space(b) {
                    self.state = MpState::AfterName {
                        is_ext,
                        ws_after_star: ws_after_star || is_ext,
                    };
                    false
                } else if b == b'=' {
                    if is_ext {
                        // Fail closed on any RFC 2231 extended `name*=` parameter:
                        // legitimate API field names are plain ASCII (`filename*=`
                        // is already excluded by the preceding-identifier check),
                        // whereas backend parsers diverge wildly on `name*=` charsets,
                        // quoting, NULs, and embedded delimiters.
                        self.state = MpState::Idle;
                        true
                    } else {
                        self.state = MpState::AfterEq;
                        false
                    }
                } else {
                    self.enter_idle(b);
                    false
                }
            }
            MpState::AfterEq => {
                if is_c_space(b) {
                    self.state = MpState::AfterEq;
                    false
                } else if b == b'"' || b == b'\'' {
                    self.state = MpState::Quoted {
                        quote: b,
                        len: 0,
                        started: false,
                        trailing_ws: false,
                        escaped: false,
                        non_ws_steps: 0,
                    };
                    false
                } else {
                    self.push_unquoted(b, 0)
                }
            }
            MpState::Quoted {
                quote,
                mut len,
                mut started,
                mut trailing_ws,
                mut escaped,
                mut non_ws_steps,
            } => {
                if escaped {
                    escaped = false;
                    non_ws_steps += 1;
                    if non_ws_steps > MULTIPART_OVERRIDE_WINDOW {
                        self.state = MpState::Idle;
                        true
                    } else if b == 0 {
                        let matched = len == 7;
                        self.state = MpState::Idle;
                        matched
                    } else if is_c_space(b) {
                        if started {
                            trailing_ws = true;
                        }
                        self.state = MpState::Quoted {
                            quote,
                            len,
                            started,
                            trailing_ws,
                            escaped,
                            non_ws_steps,
                        };
                        false
                    } else if trailing_ws
                        || !matches_target_prefix_byte(len, b.to_ascii_lowercase())
                    {
                        self.enter_idle(b);
                        false
                    } else {
                        started = true;
                        len += 1;
                        self.state = MpState::Quoted {
                            quote,
                            len,
                            started,
                            trailing_ws,
                            escaped,
                            non_ws_steps,
                        };
                        false
                    }
                } else if b == quote || b == 0 || (started && (b == b'\r' || b == b'\n')) {
                    let matched = len == 7;
                    self.state = MpState::Idle;
                    matched
                } else if b == b'\\' {
                    non_ws_steps += 1;
                    if non_ws_steps > MULTIPART_OVERRIDE_WINDOW {
                        self.state = MpState::Idle;
                        true
                    } else {
                        self.state = MpState::Quoted {
                            quote,
                            len,
                            started,
                            trailing_ws,
                            escaped: true,
                            non_ws_steps,
                        };
                        false
                    }
                } else if is_c_space(b) {
                    if started {
                        trailing_ws = true;
                    }
                    self.state = MpState::Quoted {
                        quote,
                        len,
                        started,
                        trailing_ws,
                        escaped,
                        non_ws_steps,
                    };
                    false
                } else {
                    non_ws_steps += 1;
                    if non_ws_steps > MULTIPART_OVERRIDE_WINDOW {
                        self.state = MpState::Idle;
                        true
                    } else if trailing_ws
                        || !matches_target_prefix_byte(len, b.to_ascii_lowercase())
                    {
                        self.enter_idle(b);
                        false
                    } else {
                        started = true;
                        len += 1;
                        self.state = MpState::Quoted {
                            quote,
                            len,
                            started,
                            trailing_ws,
                            escaped,
                            non_ws_steps,
                        };
                        false
                    }
                }
            }
            MpState::Unquoted { len } => self.push_unquoted(b, len),
        };
        self.prev_was_ident = is_mp_ident(b);
        matched
    }

    /// Feeds `chunk` and returns `true` as soon as a `_method` / `.method`
    /// multipart parameter (or fail-closed RFC 2231 `name*=` / `name*<digit>`)
    /// is detected.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        for &b in chunk {
            if self.push_byte(b) {
                return true;
            }
        }
        false
    }

    /// Finalizes at end-of-body so an unterminated parameter at EOF is checked.
    pub fn finish(&mut self) -> bool {
        let state = std::mem::replace(&mut self.state, MpState::Idle);
        match state {
            MpState::Quoted { len, .. } | MpState::Unquoted { len } => len == 7,
            _ => false,
        }
    }
}

fn form_pairs_have_method_override(pairs: &str) -> bool {
    form_bytes_have_method_override(pairs.as_bytes())
}

fn form_bytes_have_method_override(bytes: &[u8]) -> bool {
    let mut scanner = FormOverrideScanner::new();
    scanner.push(bytes) || scanner.finish()
}

fn multipart_bytes_have_method_override(bytes: &[u8]) -> bool {
    let mut scanner = MultipartOverrideScanner::new();
    scanner.push(bytes) || scanner.finish()
}

/// Evaluates `HttpPathPolicy` against `(method_upper, parsed_path)`.
pub fn check_path_policy(policy: &HttpPathPolicy, method_upper: &str, path: &ParsedPath) -> bool {
    let folded_refs: Vec<&str> = path.folded_segments.iter().map(String::as_str).collect();
    match policy {
        HttpPathPolicy::DenyList { denied } => {
            for rule in denied {
                if !rule.methods.is_empty() && !rule.methods.iter().any(|m| m == method_upper) {
                    continue;
                }
                let rule_segs: Vec<&str> = rule
                    .path_prefix
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect();
                let matched = if rule.exact {
                    folded_refs == rule_segs
                } else {
                    folded_refs.len() >= rule_segs.len()
                        && folded_refs[..rule_segs.len()] == rule_segs[..]
                };
                if matched {
                    return false;
                }
            }
            true
        }
        HttpPathPolicy::AllowList { allowed } => {
            // Allowlists match strictly case-sensitively, segment-by-segment,
            // refusing empty segments (`//`) and trailing-slash mismatches.
            if path.canonical_segments.iter().any(|s| s.is_empty()) && path.canonical != "/" {
                return false;
            }
            let canon_refs: Vec<&str> = if path.canonical == "/" {
                Vec::new()
            } else {
                path.canonical_segments.iter().map(String::as_str).collect()
            };
            for rule in allowed {
                if !rule.methods.is_empty() && !rule.methods.iter().any(|m| m == method_upper) {
                    continue;
                }
                let rule_segs: Vec<&str> = rule
                    .path_prefix
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect();
                let matched = if rule.exact {
                    canon_refs == rule_segs
                } else {
                    canon_refs.len() >= rule_segs.len()
                        && canon_refs[..rule_segs.len()] == rule_segs[..]
                };
                if matched {
                    return true;
                }
            }
            false
        }
    }
}

/// Inspects a decrypted HTTP request on a bound host, validates authority and
/// path, enforces endpoint/placement/path/minting/method-override policies, and
/// substitutes stand-ins in-place with real credentials.
pub fn inspect_and_substitute_request(
    method: &Method,
    uri: &mut Uri,
    headers: &mut HeaderMap,
    is_http2: bool,
    connect_host: &str,
    connect_port: u16,
    bindings: &[ActiveHttpBinding],
) -> Result<SubstitutionOutcome, RequestRejection> {
    inspect_and_substitute_request_with_scanner(
        method,
        uri,
        headers,
        is_http2,
        connect_host,
        connect_port,
        bindings,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_and_substitute_request_with_scanner(
    method: &Method,
    uri: &mut Uri,
    headers: &mut HeaderMap,
    is_http2: bool,
    connect_host: &str,
    connect_port: u16,
    bindings: &[ActiveHttpBinding],
    scanner: Option<&StandinScanner>,
) -> Result<SubstitutionOutcome, RequestRejection> {
    validate_request_authority(uri, headers, is_http2, connect_host, connect_port)?;

    let raw_path = uri.path().to_owned();
    let raw_query = uri.query().map(ToOwned::to_owned);
    let parsed_path = canonicalize_and_fold_path(&raw_path)?;
    let method_upper = method.as_str().to_ascii_uppercase();

    // First scan EVERY binding in the session to detect endpoint mismatches
    // (sending a stand-in bound to host B over host A's tunnel) and unauthorized
    // placements anywhere in path, headers, or query.
    let decoded_basics = decode_all_basic_auths(headers);
    let decoded_query = raw_query
        .as_deref()
        .and_then(|q| percent_decode_str(q).decode_utf8().ok());
    let mut matched_bindings: Vec<usize> = Vec::new();

    if let Some(scanner) = scanner {
        let present_indices = scanner.find_present_bindings_in_request(
            &raw_path,
            &parsed_path.canonical,
            raw_query.as_deref(),
            decoded_query.as_ref(),
            headers,
            &decoded_basics,
            bindings.len(),
        );
        for idx in present_indices {
            let active = &bindings[idx];
            if !binding_matches_host(&active.binding, connect_host) {
                return Err(RequestRejection::new(
                    StatusCode::FORBIDDEN,
                    "credential_endpoint_mismatch",
                    format!(
                        "stand-in for {} sent to non-bound host {}",
                        active.env_key, connect_host
                    ),
                    Some(active.env_key.clone()),
                ));
            }
            matched_bindings.push(idx);
        }
    } else {
        for (idx, active) in bindings.iter().enumerate() {
            let s = active.standin.as_str();
            if s.is_empty() {
                continue;
            }
            let present = request_contains_standin(
                &raw_path,
                &parsed_path.canonical,
                raw_query.as_deref(),
                decoded_query.as_deref(),
                headers,
                &decoded_basics,
                s,
            );
            if !present {
                continue;
            }
            if !binding_matches_host(&active.binding, connect_host) {
                return Err(RequestRejection::new(
                    StatusCode::FORBIDDEN,
                    "credential_endpoint_mismatch",
                    format!(
                        "stand-in for {} sent to non-bound host {}",
                        active.env_key, connect_host
                    ),
                    Some(active.env_key.clone()),
                ));
            }
            matched_bindings.push(idx);
        }
    }

    if matched_bindings.is_empty() {
        return Ok(SubstitutionOutcome {
            canonical_path: parsed_path.canonical,
            ..Default::default()
        });
    }

    // Method-override headers or `_method` query param are refused on any request
    // carrying a stand-in.
    if has_method_override(headers, raw_query.as_deref()) {
        return Err(RequestRejection::new(
            StatusCode::BAD_REQUEST,
            "credential_method_override_refused",
            "method-override header or _method query parameter is refused on authenticated requests",
            matched_bindings
                .first()
                .map(|&i| bindings[i].env_key.clone()),
        ));
    }

    let folded_refs: Vec<&str> = parsed_path
        .folded_segments
        .iter()
        .map(String::as_str)
        .collect();

    // Verify every matched binding's path policy, preset minting rules, and exact
    // placement BEFORE modifying any header or query parameter.
    let mut planned: Vec<PlannedSubstitution> = Vec::new();

    for &idx in &matched_bindings {
        let active = &bindings[idx];
        // Stand-in must NEVER appear in the request path.
        if raw_path.contains(&active.standin) || parsed_path.canonical.contains(&active.standin) {
            return Err(RequestRejection::new(
                StatusCode::FORBIDDEN,
                "credential_placement_mismatch",
                format!(
                    "stand-in for {} is not allowed in the URL path",
                    active.env_key
                ),
                Some(active.env_key.clone()),
            ));
        }

        // Check every occurrence of this stand-in across headers and query params.
        let plan =
            plan_binding_substitution(idx, active, headers, raw_query.as_deref(), &parsed_path)?;

        // Check preset minting rules on folded path.
        if is_minting_route_denied(
            active.binding.preset_id.as_deref(),
            &method_upper,
            &folded_refs,
        ) {
            return Err(RequestRejection::new(
                StatusCode::FORBIDDEN,
                "credential_path_mismatch",
                format!(
                    "request path is refused as a credential-minting route for {}",
                    active.env_key
                ),
                Some(active.env_key.clone()),
            ));
        }

        // Check binding path policy (DenyList on folded path; AllowList on canonical).
        if !check_path_policy(&active.binding.path_policy, &method_upper, &parsed_path) {
            return Err(RequestRejection::new(
                StatusCode::FORBIDDEN,
                "credential_path_mismatch",
                format!(
                    "request path is outside the allowed policy for {}",
                    active.env_key
                ),
                Some(active.env_key.clone()),
            ));
        }

        // Validate real secret contains no CR, LF, or NUL.
        if validate_real_secret(&active.real_secret).is_err() {
            return Err(RequestRejection::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_unusable",
                format!(
                    "stored credential for {} contains CR, LF, or NUL and cannot be injected",
                    active.env_key
                ),
                Some(active.env_key.clone()),
            ));
        }

        planned.push(plan);
    }

    // Apply all planned substitutions.
    let mut outcome = SubstitutionOutcome {
        canonical_path: parsed_path.canonical,
        ..Default::default()
    };
    let mut query_rewrites: Vec<(usize, String, String)> = Vec::new();

    for plan in planned {
        let active = &bindings[plan.binding_idx];
        let real_str = std::str::from_utf8(&active.real_secret).map_err(|_| {
            RequestRejection::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_unusable",
                format!(
                    "stored credential for {} is not valid UTF-8",
                    active.env_key
                ),
                Some(active.env_key.clone()),
            )
        })?;
        for target in plan.targets {
            match target {
                SubstitutionTarget::HeaderReplace { name, new_value } => {
                    let hv = HeaderValue::from_str(&new_value).map_err(|_| {
                        RequestRejection::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "credential_unusable",
                            format!("substituted header value for {} is invalid", active.env_key),
                            Some(active.env_key.clone()),
                        )
                    })?;
                    headers.insert(name, hv);
                }
                SubstitutionTarget::QueryParamReplace {
                    pair_idx,
                    param_name,
                } => {
                    let encoded = utf8_percent_encode(real_str, QUERY_VALUE_ENCODE_SET).to_string();
                    query_rewrites.push((pair_idx, param_name, encoded));
                }
            }
        }
        outcome.extra_scrub_forms.extend(plan.extra_scrub_forms);
        outcome.substituted_keys.push(active.env_key.clone());
    }

    if !query_rewrites.is_empty()
        && let Some(orig_q) = raw_query.as_deref()
    {
        let mut new_pairs = Vec::new();
        for (pair_idx, pair) in orig_q.split('&').enumerate() {
            if let Some((_, param_name, new_val)) =
                query_rewrites.iter().find(|(idx, _, _)| *idx == pair_idx)
            {
                new_pairs.push(format!("{param_name}={new_val}"));
            } else {
                new_pairs.push(pair.to_owned());
            }
        }
        let new_query = new_pairs.join("&");
        let new_path_and_query = format!("{raw_path}?{new_query}");
        let mut parts = uri.clone().into_parts();
        parts.path_and_query = Some(new_path_and_query.parse().map_err(|_| {
            RequestRejection::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_unusable",
                "failed to rebuild URI after query substitution",
                None,
            )
        })?);
        *uri = Uri::from_parts(parts).map_err(|_| {
            RequestRejection::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_unusable",
                "failed to assemble URI after query substitution",
                None,
            )
        })?;
    }

    Ok(outcome)
}

struct PlannedSubstitution {
    binding_idx: usize,
    targets: Vec<SubstitutionTarget>,
    extra_scrub_forms: Vec<Zeroizing<Vec<u8>>>,
}

enum SubstitutionTarget {
    HeaderReplace { name: HeaderName, new_value: String },
    QueryParamReplace { pair_idx: usize, param_name: String },
}

/// Precompiled O(N) Aho-Corasick scanner for detecting any active session
/// binding's stand-in inside HTTP request bodies (both pre-buffered and streamed).
pub struct StandinScanner {
    ac: Option<AhoCorasick>,
    pattern_to_binding: Vec<usize>,
    max_standin_len: usize,
}

impl StandinScanner {
    pub fn new(bindings: &[ActiveHttpBinding]) -> Result<Self, String> {
        let mut patterns: Vec<&[u8]> = Vec::new();
        let mut pattern_to_binding: Vec<usize> = Vec::new();
        let mut max_standin_len = 0usize;
        for (idx, active) in bindings.iter().enumerate() {
            let b = active.standin.as_bytes();
            if b.is_empty() {
                continue;
            }
            max_standin_len = max_standin_len.max(b.len());
            patterns.push(b);
            pattern_to_binding.push(idx);
        }
        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&patterns)
                    .map_err(|e| format!("failed to build stand-in scanner: {e}"))?,
            )
        };
        Ok(Self {
            ac,
            pattern_to_binding,
            max_standin_len,
        })
    }

    pub fn max_standin_len(&self) -> usize {
        self.max_standin_len
    }

    /// Finds all binding indices whose stand-in appears anywhere in the request
    /// metadata (path, query, headers, or decoded Basic auth credentials) in
    /// sorted binding-index order using one linear Aho-Corasick pass per field.
    #[allow(clippy::too_many_arguments)]
    fn find_present_bindings_in_request(
        &self,
        raw_path: &str,
        canonical_path: &str,
        raw_query: Option<&str>,
        decoded_query: Option<&std::borrow::Cow<'_, str>>,
        headers: &HeaderMap,
        decoded_basics: &[(String, String)],
        binding_count: usize,
    ) -> Vec<usize> {
        let Some(ref ac) = self.ac else {
            return Vec::new();
        };
        let mut mask: u64 = 0;
        let mut overflow: Vec<bool> = Vec::new();
        let mut scan = |haystack: &[u8]| {
            if haystack.is_empty() {
                return;
            }
            for m in ac.find_overlapping_iter(haystack) {
                let idx = self.pattern_to_binding[m.pattern().as_usize()];
                assert!(
                    idx < binding_count,
                    "StandinScanner must be constructed from the same bindings slice"
                );
                if idx < 64 {
                    mask |= 1u64 << idx;
                } else {
                    if overflow.is_empty() {
                        overflow.resize(binding_count - 64, false);
                    }
                    overflow[idx - 64] = true;
                }
            }
        };
        scan(raw_path.as_bytes());
        if canonical_path != raw_path {
            scan(canonical_path.as_bytes());
        }
        if let Some(q) = raw_query {
            scan(q.as_bytes());
        }
        if let Some(std::borrow::Cow::Owned(dq)) = decoded_query {
            scan(dq.as_bytes());
        }
        for val in headers.values() {
            if let Ok(v) = val.to_str() {
                scan(v.as_bytes());
            }
        }
        for (u, p) in decoded_basics {
            scan(u.as_bytes());
            scan(p.as_bytes());
        }
        if mask == 0 && overflow.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(mask.count_ones() as usize + overflow.len().min(8));
        let mut bits = mask;
        while bits != 0 {
            let idx = bits.trailing_zeros() as usize;
            out.push(idx);
            bits &= bits - 1;
        }
        for (offset, present) in overflow.into_iter().enumerate() {
            if present {
                out.push(64 + offset);
            }
        }
        out
    }

    /// Scans `body` in linear time for any session stand-in.
    ///
    /// - Stand-in for another bound host -> `403 credential_endpoint_mismatch`.
    /// - Stand-in for this bound host -> `403 credential_placement_mismatch`.
    pub fn check_bytes(
        &self,
        body: &[u8],
        connect_host: &str,
        bindings: &[ActiveHttpBinding],
    ) -> Result<(), RequestRejection> {
        if body.is_empty() {
            return Ok(());
        }
        let Some(ref ac) = self.ac else {
            return Ok(());
        };
        if let Some(m) = ac.find(body) {
            let binding_idx = self.pattern_to_binding[m.pattern().as_usize()];
            let active = &bindings[binding_idx];
            if !binding_matches_host(&active.binding, connect_host) {
                return Err(RequestRejection::new(
                    StatusCode::FORBIDDEN,
                    "credential_endpoint_mismatch",
                    format!(
                        "stand-in for {} sent in body to non-bound host {}",
                        active.env_key, connect_host
                    ),
                    Some(active.env_key.clone()),
                ));
            }
            return Err(RequestRejection::new(
                StatusCode::FORBIDDEN,
                "credential_placement_mismatch",
                format!(
                    "stand-in for {} is not allowed in the request body",
                    active.env_key
                ),
                Some(active.env_key.clone()),
            ));
        }
        Ok(())
    }
}

/// Inspects a request body buffer for ANY active session binding's stand-in.
///
/// A stand-in in an HTTP request body is never an allowed placement:
/// - Stand-in for another bound host -> `403 credential_endpoint_mismatch`.
/// - Stand-in for this bound host -> `403 credential_placement_mismatch`.
pub fn check_body_for_standins(
    body: &[u8],
    connect_host: &str,
    bindings: &[ActiveHttpBinding],
) -> Result<(), RequestRejection> {
    let scanner = StandinScanner::new(bindings).map_err(|msg| {
        RequestRejection::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "credential_unusable",
            msg,
            None,
        )
    })?;
    scanner.check_bytes(body, connect_host, bindings)
}

fn decode_all_basic_auths(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for hv in headers.get_all(AUTHORIZATION) {
        if let Ok(v) = hv.to_str()
            && let Some(pair) = decode_basic_auth(v)
        {
            out.push(pair);
        }
    }
    out
}

fn request_contains_standin(
    raw_path: &str,
    canonical_path: &str,
    raw_query: Option<&str>,
    decoded_query: Option<&str>,
    headers: &HeaderMap,
    decoded_basics: &[(String, String)],
    standin: &str,
) -> bool {
    if raw_path.contains(standin) || canonical_path.contains(standin) {
        return true;
    }
    if raw_query.is_some_and(|q| q.contains(standin))
        || decoded_query.is_some_and(|dq| dq.contains(standin))
    {
        return true;
    }
    for val in headers.values() {
        if let Ok(v) = val.to_str()
            && v.contains(standin)
        {
            return true;
        }
    }
    for (u, p) in decoded_basics {
        if u.contains(standin) || p.contains(standin) {
            return true;
        }
    }
    false
}

fn plan_binding_substitution(
    binding_idx: usize,
    active: &ActiveHttpBinding,
    headers: &HeaderMap,
    raw_query: Option<&str>,
    parsed_path: &ParsedPath,
) -> Result<PlannedSubstitution, RequestRejection> {
    // We find the index later; caller fills or we store dummy 0 and overwrite.
    let mismatch = |msg: String| {
        RequestRejection::new(
            StatusCode::FORBIDDEN,
            "credential_placement_mismatch",
            msg,
            Some(active.env_key.clone()),
        )
    };
    let standin = active.standin.as_str();
    let real_str = std::str::from_utf8(&active.real_secret).map_err(|_| {
        RequestRejection::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "credential_unusable",
            format!(
                "stored credential for {} is not valid UTF-8",
                active.env_key
            ),
            Some(active.env_key.clone()),
        )
    })?;

    let mut targets = Vec::new();
    let mut extra_scrub_forms = Vec::new();

    // 1. Inspect every header carrying this stand-in.
    for name in headers.keys() {
        let values: Vec<&HeaderValue> = headers.get_all(name).iter().collect();
        let mut header_hits = 0usize;
        for hv in &values {
            let Ok(v) = hv.to_str() else {
                continue;
            };
            let direct_hit = v.contains(standin);
            let basic_hit = name == AUTHORIZATION
                && decode_basic_auth(v)
                    .is_some_and(|(u, p)| u.contains(standin) || p.contains(standin));
            if direct_hit || basic_hit {
                header_hits += 1;
            }
        }
        if header_hits == 0 {
            continue;
        }
        // Multiple values for the same header when carrying a stand-in is ambiguous -> refuse.
        if values.len() > 1 {
            return Err(mismatch(format!(
                "duplicate {} header carrying stand-in for {}",
                name.as_str(),
                active.env_key
            )));
        }
        let val_str = values[0].to_str().unwrap_or("");
        let name_lc = name.as_str().to_ascii_lowercase();

        if name == AUTHORIZATION {
            if let Some(new_val) = match_authorization_placement(
                val_str,
                standin,
                real_str,
                &active.binding.placements,
                &mut extra_scrub_forms,
            ) {
                targets.push(SubstitutionTarget::HeaderReplace {
                    name: AUTHORIZATION,
                    new_value: new_val,
                });
            } else {
                return Err(mismatch(format!(
                    "Authorization header format is not an allowed placement for {}",
                    active.env_key
                )));
            }
        } else {
            let allowed_header = active.binding.placements.iter().any(
                |p| matches!(p, HttpPlacement::Header { name: expected } if expected == &name_lc),
            );
            if !allowed_header || val_str.trim() != standin {
                return Err(mismatch(format!(
                    "header {} is not an allowed placement for {}",
                    name.as_str(),
                    active.env_key
                )));
            }
            targets.push(SubstitutionTarget::HeaderReplace {
                name: name.clone(),
                new_value: real_str.to_owned(),
            });
        }
    }

    // 2. Inspect query string for this stand-in.
    if let Some(q) = raw_query {
        let mut matched_param: Option<(usize, String)> = None;
        for (pair_idx, pair) in q.split('&').enumerate() {
            if pair.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let decoded_k = percent_decode_str(raw_k).decode_utf8_lossy();
            let decoded_v = percent_decode_str(raw_v).decode_utf8_lossy();
            if decoded_k.contains(standin) {
                return Err(mismatch(format!(
                    "stand-in for {} is not allowed in a query parameter name",
                    active.env_key
                )));
            }
            if !raw_v.contains(standin) && !decoded_v.contains(standin) {
                continue;
            }
            // Value must match the stand-in exactly (not embedded inside another value).
            if decoded_v != standin {
                return Err(mismatch(format!(
                    "stand-in for {} embedded inside query parameter {}",
                    active.env_key, raw_k
                )));
            }
            let allowed_qp = active.binding.placements.iter().any(|p| match p {
                HttpPlacement::QueryParam { name, path_prefix } => {
                    if !name.eq_ignore_ascii_case(raw_k) {
                        return false;
                    }
                    match path_prefix {
                        None => true,
                        Some(prefix) => {
                            canonical_path_matches_prefix(&parsed_path.canonical, prefix)
                        }
                    }
                }
                _ => false,
            });
            if !allowed_qp {
                return Err(mismatch(format!(
                    "query parameter {} is not an allowed placement for {}",
                    raw_k, active.env_key
                )));
            }
            if matched_param.is_some() {
                return Err(mismatch(format!(
                    "duplicate query parameter carrying stand-in for {}",
                    active.env_key
                )));
            }
            matched_param = Some((pair_idx, raw_k.to_owned()));
        }
        if let Some((pair_idx, param_name)) = matched_param {
            targets.push(SubstitutionTarget::QueryParamReplace {
                pair_idx,
                param_name,
            });
        }
    }

    if targets.is_empty() {
        return Err(mismatch(format!(
            "stand-in for {} appeared in a disallowed placement",
            active.env_key
        )));
    }

    Ok(PlannedSubstitution {
        binding_idx,
        targets,
        extra_scrub_forms,
    })
}

fn canonical_path_matches_prefix(canonical: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
        return true;
    }
    let c = canonical.trim_end_matches('/');
    c == p || c.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
}

fn match_authorization_placement(
    header_val: &str,
    standin: &str,
    real_str: &str,
    placements: &[HttpPlacement],
    extra_scrub_forms: &mut Vec<Zeroizing<Vec<u8>>>,
) -> Option<String> {
    let trimmed = header_val.trim();
    // Refuse multiple comma-separated auth schemes or multiple spaces/tokens.
    if trimmed.contains(',') {
        return None;
    }

    // 1. RawAuthorization (no scheme prefix)
    if trimmed == standin
        && placements
            .iter()
            .any(|p| matches!(p, HttpPlacement::RawAuthorization {}))
    {
        return Some(real_str.to_owned());
    }

    let (scheme, rest) = trimmed.split_once(' ')?;
    let credential = rest.trim_start();
    if credential.contains(' ') || credential.contains('\t') {
        return None;
    }

    // 2. Bearer
    if scheme.eq_ignore_ascii_case("bearer")
        && credential == standin
        && placements
            .iter()
            .any(|p| matches!(p, HttpPlacement::AuthorizationBearer {}))
    {
        return Some(format!("{scheme} {real_str}"));
    }

    // 3. Basic (BasicUsername or BasicPassword)
    if scheme.eq_ignore_ascii_case("basic")
        && let Some((user, pass)) = decode_basic_auth(trimmed)
    {
        if user == standin
            && pass.is_empty()
            && placements
                .iter()
                .any(|p| matches!(p, HttpPlacement::BasicUsername {}))
        {
            // Static `real:` form is already pre-registered in `add_session()`.
            let encoded = STANDARD.encode(format!("{real_str}:"));
            return Some(format!("{scheme} {encoded}"));
        }
        if pass == standin && !user.contains(standin) {
            let mut dynamic_username = false;
            let allowed_basic_pw = placements.iter().any(|p| match p {
                HttpPlacement::BasicPassword { username: None } => {
                    dynamic_username = true;
                    true
                }
                HttpPlacement::BasicPassword {
                    username: Some(expected),
                } => user == *expected,
                _ => false,
            });
            if allowed_basic_pw {
                let mut pair = Zeroizing::new(Vec::with_capacity(user.len() + 1 + real_str.len()));
                pair.extend_from_slice(user.as_bytes());
                pair.push(b':');
                pair.extend_from_slice(real_str.as_bytes());
                let encoded = STANDARD.encode(pair.as_slice());
                // Only dynamic (unpinned) usernames need runtime scrubber registration;
                // pinned usernames are already pre-registered in `add_session()`.
                if dynamic_username {
                    extra_scrub_forms.push(Zeroizing::new(encoded.as_bytes().to_vec()));
                }
                return Some(format!("{scheme} {encoded}"));
            }
        }
        return None;
    }

    // 4. Custom Authorization scheme (e.g. `Token`, `ApiKey`, `Bot`)
    if credential == standin
        && placements.iter().any(|p| {
            matches!(p, HttpPlacement::AuthorizationScheme { scheme: expected } if expected.eq_ignore_ascii_case(scheme))
        })
    {
        return Some(format!("{scheme} {real_str}"));
    }

    None
}

fn decode_basic_auth(header_val: &str) -> Option<(String, String)> {
    let trimmed = header_val.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(rest.trim().as_bytes()).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (user, pass) = s.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_env_companion::brokered::{
        HttpPathRule, HttpPlaceholderKind, HttpUpstreamTrust, PlaceholderCharset,
    };

    fn sample_openai_binding(standin: &str, real: &str) -> ActiveHttpBinding {
        ActiveHttpBinding {
            env_key: "OPENAI_API_KEY".to_owned(),
            binding: HttpBinding {
                hosts: vec!["api.openai.com".to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer {}],
                path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                preset_id: Some("openai".to_owned()),
                placeholder: HttpPlaceholderKind::SameClassRandom {
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: vec![],
                is_admin_class: false,
            },
            standin: standin.to_owned(),
            real_secret: Zeroizing::new(real.as_bytes().to_vec()),
        }
    }

    #[test]
    fn connect_target_refuses_loopback_link_local_shorthands_and_own_port() {
        let own: SocketAddr = "127.0.0.1:23552".parse().unwrap();
        for bad in [
            "127.0.0.1",
            "localhost",
            "foo.localhost",
            "[::1]",
            "169.254.169.254",
            "0.0.0.0",
            "[::ffff:127.0.0.1]",
            "[fe80::1]",
            "2130706433",
            "0x7f000001",
            "127.1",
            "0177.0.0.1",
        ] {
            assert!(
                validate_connect_target(bad, 443, own).is_err(),
                "expected refusal for {bad}"
            );
        }
        assert!(validate_connect_target("api.openai.com", 443, own).is_ok());

        // Chained proxy allows non-LPM loopback proxies (cntlm/Px/Zscaler) but
        // refuses LPM's listener and port block.
        assert!(validate_chained_proxy_target("127.0.0.1", 3128, own).is_ok());
        assert!(validate_chained_proxy_target("127.0.0.1", 23552, own).is_err());
        assert!(validate_chained_proxy_target("localhost", 23600, own).is_err());
    }

    #[test]
    fn path_canonicalizer_refuses_smuggling_and_folds_variants_for_minting_rules() {
        for bad in [
            "/rest/v1/../functions/v1/echo",
            "/rest/v1/%2e%2e/functions/v1",
            "/rest/v1/%2E%2E/functions/v1",
            "/rest/v1/./x",
            "/rest/v1/%2f/x",
            "/rest/v1/%5c/x",
            "/rest/v1/.;/x",
            "/rest/v1/..;foo=1/x",
            "/rest/v1/%00/x",
            "/rest/v1/%c0%ae%c0%ae/x",
            "/rest/v1\\functions",
            "/rest/v1/%252e%252e/functions/v1/echo",
            "/rest/v1/%252f/x",
            "/rest/v1/%255c/x",
            "/rest/v1/%2500/x",
        ] {
            let err = canonicalize_and_fold_path(bad).expect_err(&format!("must reject {bad}"));
            assert_eq!(err.code, "credential_path_rejected");
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
        }

        // Folded path collapses `//`, lowercases, strips `;params` and `.json`/`.xml`.
        let p = canonicalize_and_fold_path("/V1/Organization//Admin_Api_Keys;x=1.json").unwrap();
        assert_eq!(p.folded, "/v1/organization/admin_api_keys");
        let p2 = canonicalize_and_fold_path("/2010-04-01/Accounts/AC1/Keys.xml").unwrap();
        assert_eq!(p2.folded, "/2010-04-01/accounts/ac1/keys");
        // Canonical path preserves case and empty segments for strict allowlist matching.
        let p3 = canonicalize_and_fold_path("//functions/v1/echo").unwrap();
        assert_eq!(p3.canonical, "//functions/v1/echo");
        assert_eq!(p3.folded, "/functions/v1/echo");
    }

    #[test]
    fn request_matching_enforces_host_421_endpoint_placement_minting_and_method_override() {
        let bindings = vec![sample_openai_binding(
            "standin_openai_1234567890123456",
            "real_openai_secret_9876543210",
        )];

        // 1. Host mismatch -> 421
        let mut uri: Uri = "/v1/models".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.anthropic.com"));
        let err = inspect_and_substitute_request(
            &Method::GET,
            &mut uri,
            &mut headers,
            false,
            "api.openai.com",
            443,
            &bindings,
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::MISDIRECTED_REQUEST);

        // 2. Endpoint mismatch -> 403 credential_endpoint_mismatch
        let mut uri: Uri = "/v1/messages".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.anthropic.com"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer standin_openai_1234567890123456"),
        );
        let err = inspect_and_substitute_request(
            &Method::POST,
            &mut uri,
            &mut headers,
            false,
            "api.anthropic.com",
            443,
            &bindings,
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_endpoint_mismatch");

        // 3. Placement mismatch (in X-Debug) -> 403 credential_placement_mismatch
        let mut uri: Uri = "/v1/models".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.openai.com"));
        headers.insert(
            "x-debug",
            HeaderValue::from_static("standin_openai_1234567890123456"),
        );
        let err = inspect_and_substitute_request(
            &Method::GET,
            &mut uri,
            &mut headers,
            false,
            "api.openai.com",
            443,
            &bindings,
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_placement_mismatch");

        // 4. Method override on authenticated request -> 400 credential_method_override_refused
        let mut uri: Uri = "/v1/organization/admin_api_keys".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.openai.com"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer standin_openai_1234567890123456"),
        );
        headers.insert("x-http-method-override", HeaderValue::from_static("POST"));
        let err = inspect_and_substitute_request(
            &Method::GET,
            &mut uri,
            &mut headers,
            false,
            "api.openai.com",
            443,
            &bindings,
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_method_override_refused");

        // 5. Minting variant with mixed case, `//`, `;param`, `.json` -> 403 credential_path_mismatch
        let mut uri: Uri = "/V1/Organization//Admin_Api_Keys;x=1.json".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.openai.com"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("bearer standin_openai_1234567890123456"),
        );
        let err = inspect_and_substitute_request(
            &Method::POST,
            &mut uri,
            &mut headers,
            false,
            "api.openai.com",
            443,
            &bindings,
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_path_mismatch");

        // 6. Valid request with uppercase Host + trailing dot and lowercase `bearer` -> substituted!
        let mut uri: Uri = "/v1/chat/completions".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("API.OPENAI.COM."));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("bearer standin_openai_1234567890123456"),
        );
        let out = inspect_and_substitute_request(
            &Method::POST,
            &mut uri,
            &mut headers,
            false,
            "api.openai.com",
            443,
            &bindings,
        )
        .expect("valid request substituted");
        assert_eq!(out.substituted_keys, vec!["OPENAI_API_KEY"]);
        assert_eq!(
            headers.get(AUTHORIZATION).unwrap().to_str().unwrap(),
            "bearer real_openai_secret_9876543210"
        );
    }

    #[test]
    fn allowlist_policy_is_case_sensitive_and_segment_strict() {
        let policy = HttpPathPolicy::AllowList {
            allowed: vec![HttpPathRule {
                methods: vec!["GET".to_owned()],
                path_prefix: "/rest/v1".to_owned(),
                exact: false,
            }],
        };
        assert!(check_path_policy(
            &policy,
            "GET",
            &canonicalize_and_fold_path("/rest/v1/widgets").unwrap()
        ));
        assert!(!check_path_policy(
            &policy,
            "GET",
            &canonicalize_and_fold_path("/REST/v1/widgets").unwrap()
        ));
        assert!(!check_path_policy(
            &policy,
            "GET",
            &canonicalize_and_fold_path("/rest/v10/widgets").unwrap()
        ));
        assert!(!check_path_policy(
            &policy,
            "GET",
            &canonicalize_and_fold_path("//rest/v1/widgets").unwrap()
        ));
    }

    #[test]
    fn method_override_detects_semicolon_query_and_form_body_parameters() {
        let headers = HeaderMap::new();
        assert!(has_method_override(&headers, Some("a=1;_method=POST")));
        assert!(has_method_override(&headers, Some("a=1;%5Fmethod=DELETE")));
        assert!(!has_method_override(&headers, Some("a=1;method=POST")));

        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded; charset=utf-8"),
            b"foo=bar&_method=DELETE"
        ));
        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded"),
            b"foo=bar;%5Fmethod=PUT"
        ));
        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded"),
            b"a=\xff&_method=DELETE"
        ));
        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded"),
            b"a=1& _method=DELETE"
        ));
        assert!(body_has_form_method_override(None, b"a=1&_method=DELETE"));
        assert!(body_has_form_method_override(
            Some("multipart/form-data; boundary=abc"),
            b"--abc\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--abc--"
        ));
        assert!(body_has_form_method_override(
            Some("multipart/mixed; boundary=abc"),
            b"--abc\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--abc--"
        ));
        assert!(body_has_form_method_override(
            Some("multipart/related; boundary=abc"),
            b"--abc\r\nContent-Disposition: form-data; name=\"_meth\\od\"\r\n\r\nDELETE\r\n--abc--"
        ));
        assert!(body_has_form_method_override(
            Some("multipart/form-data; boundary=abc"),
            b"--abc\r\nContent-Disposition: form-data; name*=UTF-8''_method\r\n\r\nDELETE\r\n--abc--"
        ));
        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded, text/plain"),
            b"a=1&+_method=DELETE"
        ));
        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded"),
            b"a=1&.method=DELETE"
        ));
        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded"),
            b"a=1&_method%00x=DELETE"
        ));
        assert!(body_has_form_method_override(
            Some("multipart/form-data; boundary=abc"),
            b"--abc\r\nContent-Disposition: form-data; name=\" _method \"\r\n\r\nDELETE\r\n--abc--"
        ));
        assert!(body_has_form_method_override(
            Some("multipart/form-data; boundary=abc"),
            b"--abc\r\nContent-Disposition: form-data; name=\"_method\0x\"\r\n\r\nDELETE\r\n--abc--"
        ));
        assert!(body_has_form_method_override(
            None,
            b"--abc\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--abc--"
        ));
        assert!(!body_has_form_method_override(
            Some("application/json"),
            b"_method=DELETE"
        ));

        // Padded whitespace (spaces, tabs, FF, VT, folded CRLF lines), long
        // RFC 2231 language tags, unterminated quotes, x-name, and arbitrary
        // chunk splits must produce identical results in single-shot and
        // streaming 1-byte / 2-way splits.
        let ws200 = " ".repeat(200);
        let ff200 = "\x0c".repeat(200);
        let vt200 = "\x0b".repeat(200);
        let fold50 = "\r\n ".repeat(50);
        let alt_ws_ff = " \x0c".repeat(75);
        let lang200 = "a".repeat(200);
        let lang120 = "a".repeat(120);
        let cases: Vec<(&str, Vec<u8>, bool)> = vec![
            (
                "spaces after =",
                format!("; name={ws200}\"_method\"").into_bytes(),
                true,
            ),
            (
                "spaces before =",
                format!("; name{ws200}=\"_method\"").into_bytes(),
                true,
            ),
            (
                "spaces before unquoted",
                format!("; name={ws200}_method\r\n").into_bytes(),
                true,
            ),
            (
                "form feed after =",
                format!("; name={ff200}\"_method\"").into_bytes(),
                true,
            ),
            (
                "vertical tab after =",
                format!("; name={vt200}\"_method\"").into_bytes(),
                true,
            ),
            (
                "folded CRLF lines after =",
                format!("; name={fold50}\"_method\"").into_bytes(),
                true,
            ),
            (
                "alternating space and FF",
                format!("; name={alt_ws_ff}\"_method\"").into_bytes(),
                true,
            ),
            (
                "long rfc2231 lang tag",
                format!("; name*=utf-8'{lang200}'_method\r\n").into_bytes(),
                true,
            ),
            (
                "120-byte rfc2231 lang tag",
                format!("; name*=utf-8'{lang120}'_method\r\n").into_bytes(),
                true,
            ),
            (
                "120-byte rfc2231 pct-encoded",
                format!("; name*=utf-8'{lang120}'%5F%6D%65%74%68%6F%64\r\n").into_bytes(),
                true,
            ),
            (
                "spaces after name*=",
                format!("; name*={ws200}utf-8''_method\r\n").into_bytes(),
                true,
            ),
            (
                "spaces inside quotes",
                format!("; name=\"{ws200}_method\"").into_bytes(),
                true,
            ),
            (
                "unterminated quote before CRLF",
                b"; name=\"_method\r\n".to_vec(),
                true,
            ),
            ("x-name hyphenated", b"; x-name=\"_method\"".to_vec(), true),
            (
                "live single-quote candidate before name=_method",
                b"name=';name=_method".to_vec(),
                true,
            ),
            (
                "live single-quote x before name=_method",
                b"name='x;name=_method".to_vec(),
                true,
            ),
            (
                "live unterminated double-quote before name=_method",
                b"name=\"x;name=_method".to_vec(),
                true,
            ),
            (
                "rfc2231 bang in lang tag",
                b"name*=utf-8'!'_method".to_vec(),
                true,
            ),
            (
                "rfc2231 space in lang tag",
                b"name*=utf-8' '_method".to_vec(),
                true,
            ),
            (
                "rfc2231 slash in lang tag",
                b"name*=utf-8'en/US'_method".to_vec(),
                true,
            ),
            (
                "rfc2231 star in charset",
                b"name*=utf-8*'en'_method".to_vec(),
                true,
            ),
            (
                "nested name= inside rfc2231 prefix",
                b"name*=foo name=_method".to_vec(),
                true,
            ),
            (
                "immediately nested name= after name*=",
                b"name*=name=_method".to_vec(),
                true,
            ),
            (
                "name*= without charset prefix",
                b"name*=_method".to_vec(),
                true,
            ),
            (
                "name*= quoted without charset prefix",
                b"name*=\"_method\"".to_vec(),
                true,
            ),
            (
                "name*= quoted with charset prefix",
                b"name*=\"utf-8''_method\"".to_vec(),
                true,
            ),
            (
                "unquoted tspecial slash terminator",
                b"name=_method/x".to_vec(),
                true,
            ),
            (
                "unquoted tspecial quote terminator",
                b"name=_method\"".to_vec(),
                true,
            ),
            (
                "rfc2231 quoted lang tag with semicolon",
                b"name*=\"utf-8';'_method\"".to_vec(),
                true,
            ),
            (
                "rfc2231 unquoted lang tag with quote and semicolon",
                b"name*=utf-8'\";'_method".to_vec(),
                true,
            ),
            (
                "rfc2231 quoted lang tag with inner quote",
                b"name*=\"utf-8'\"'_method".to_vec(),
                true,
            ),
            (
                "rfc2231 lang tag with NUL",
                b"name*=utf-8'\0'_method".to_vec(),
                true,
            ),
            (
                "rfc2231 lang tag with LF",
                b"name*=utf-8'\n'_method".to_vec(),
                true,
            ),
            (
                "rfc2231 lang tag with CR",
                b"name*=utf-8'\r'_method".to_vec(),
                true,
            ),
            (
                "unquoted ext value followed by space",
                b"name*=utf-8''_method x".to_vec(),
                true,
            ),
            (
                "unquoted ext value followed by slash",
                b"name*=utf-8''_method/x".to_vec(),
                true,
            ),
            (
                "unquoted ext value followed by paren",
                b"name*=utf-8''_method(c)".to_vec(),
                true,
            ),
            (
                "unprefixed ext value followed by space",
                b"name*=_method x".to_vec(),
                true,
            ),
            (
                "unprefixed ext value followed by slash",
                b"name*=_method/x".to_vec(),
                true,
            ),
            (
                "rfc2231 continuation name*0",
                b"name*0=_method".to_vec(),
                true,
            ),
            (
                "rfc2231 continuation split",
                b"name*0=\"_met\"; name*1=\"hod\"".to_vec(),
                true,
            ),
            (
                "rfc2231 continuation extended",
                b"name*0*=utf-8''_met; name*1*=hod".to_vec(),
                true,
            ),
            (
                "benign filename*0 continuation",
                b"filename*0=\"report\"; filename*1=\".pdf\"".to_vec(),
                false,
            ),
            ("quoted leading LF", b"name=\"\n_method\"".to_vec(), true),
            ("quoted leading CR", b"name=\"\r_method\"".to_vec(), true),
            (
                "ext value leading LF",
                b"name*=utf-8''\n_method".to_vec(),
                true,
            ),
            (
                "non-ascii charset cp037",
                b"name*=cp037''%6D%94%85%A3%88%96%84".to_vec(),
                true,
            ),
            (
                "non-ascii charset utf-16",
                b"name*=utf-16''%00%5f%00m".to_vec(),
                true,
            ),
            (
                "charset with trailing space",
                b"name*=utf-8 ''_method".to_vec(),
                true,
            ),
            (
                "charset with slash",
                b"name*=utf-8/''_method".to_vec(),
                true,
            ),
            (
                "charset with equals",
                b"name*=utf-8=''_method".to_vec(),
                true,
            ),
            ("charset with tab", b"name*=utf-\t8''_method".to_vec(), true),
            (
                "charset with space and pct value",
                b"name*=utf-8 ''%5Fmethod".to_vec(),
                true,
            ),
            (
                "charset with space and lang",
                b"name*=utf-8 'en'_method".to_vec(),
                true,
            ),
            (
                "charset with bare LF",
                b"name*=utf-8\n''_method".to_vec(),
                true,
            ),
            (
                "charset with bare CR",
                b"name*=utf-\r8''_method".to_vec(),
                true,
            ),
            (
                "quoted charset with inner quote",
                b"name*=\"utf-8\"''_method\"".to_vec(),
                true,
            ),
            (
                "quoted charset with semicolon",
                b"name*=\"utf-8;''_method\"".to_vec(),
                true,
            ),
            (
                "continuation after dead quoted prefix",
                b"x-name*=\"x\"; name*0=\"_method\"".to_vec(),
                true,
            ),
            (
                "extended continuation after dead quoted prefix",
                b"x-name*=\"x\"; name*0*=utf-8''_met; name*1=hod".to_vec(),
                true,
            ),
            (
                "continuation inside quoted prefix with single quote",
                b"x-name*=\"utf-8'\"; name*0=\"_method\"; y=\"'\"".to_vec(),
                true,
            ),
            (
                "unquoted semicolon after odd quote before charset",
                b"name*=utf-8\";''_method".to_vec(),
                true,
            ),
            (
                "nul inside charset prefix",
                b"name*=x\0''_method".to_vec(),
                true,
            ),
            (
                "quoted nul inside charset prefix",
                b"name*=\"x\0''_method\"".to_vec(),
                true,
            ),
            (
                "space before star in name *=",
                b"name *=utf-8''_method".to_vec(),
                true,
            ),
            (
                "tab before star in name *=",
                b"name\t*=\"_method\"".to_vec(),
                true,
            ),
            (
                "spaces around star in name * =",
                b"name * = utf-8''_method".to_vec(),
                true,
            ),
            (
                "space before star continuation name *0=",
                b"name *0=\"_method\"".to_vec(),
                true,
            ),
            (
                "space before extended star continuation name *0*=",
                b"name *0*=utf-8''_method".to_vec(),
                true,
            ),
            (
                "methodology not false positive",
                b"; name=\"_methodology\"".to_vec(),
                false,
            ),
            (
                "source code multiplication expression not false positive",
                b"let x = name * 2;\n".to_vec(),
                false,
            ),
            (
                "benign filename*= long lang",
                format!("; name=\"upload\"; filename*=UTF-8'{lang200}'report.pdf").into_bytes(),
                false,
            ),
        ];

        for (label, body, expected) in &cases {
            let one_shot =
                body_has_form_method_override(Some("multipart/form-data; boundary=abc"), body);
            assert_eq!(one_shot, *expected, "one-shot mismatch for case: {label}");

            // 1-byte streaming chunks must match one-shot identically.
            let mut s1 = MultipartOverrideScanner::new();
            let mut hit = false;
            for b in body {
                if s1.push(std::slice::from_ref(b)) {
                    hit = true;
                    break;
                }
            }
            if !hit {
                hit = s1.finish();
            }
            assert_eq!(hit, *expected, "1-byte chunk mismatch for case: {label}");

            // Every single 2-way split must match one-shot identically.
            for split in 0..=body.len() {
                let mut s2 = MultipartOverrideScanner::new();
                let mut hit2 = s2.push(&body[..split]);
                if !hit2 {
                    hit2 = s2.push(&body[split..]);
                }
                if !hit2 {
                    hit2 = s2.finish();
                }
                assert_eq!(
                    hit2, *expected,
                    "2-way split@{split} mismatch for case: {label}"
                );
            }
        }

        // Space-suffixed media type still triggers form scanning.
        assert!(body_has_form_method_override(
            Some("application/x-www-form-urlencoded x"),
            b"a=1&_method=DELETE"
        ));

        // Streaming FormOverrideScanner: splitting `payment_method=card` across
        // frames never false-positives, while splitting `&_method=DELETE` (even
        // inside `%5F`) across frames is always caught.
        let mut s_ok = FormOverrideScanner::new();
        assert!(!s_ok.push(b"a=1&payment"));
        assert!(!s_ok.push(b"_method=card&b=2"));
        assert!(!s_ok.finish());

        let mut s_bad = FormOverrideScanner::new();
        assert!(!s_bad.push(b"a=1&%5"));
        assert!(s_bad.push(b"Fmethod=DELETE"));

        // Bounded O(1) stack state (no heap allocations) and exact results on
        // 256 KiB adversarial inputs.
        assert!(
            std::mem::size_of::<MultipartOverrideScanner>() <= 48,
            "MultipartOverrideScanner must stay compact O(1) state, got {} bytes",
            std::mem::size_of::<MultipartOverrideScanner>()
        );
        for (label, input, expected) in [
            (
                "repeated name=x;",
                b"name=x;".repeat((256 * 1024) / 7),
                false,
            ),
            (
                "repeated filename*=utf-8''x;",
                b"filename*=utf-8''x;".repeat((256 * 1024) / 19),
                false,
            ),
            (
                "padded benign",
                format!("name={ws200}\"safe\";").repeat(1024).into_bytes(),
                false,
            ),
            ("unbroken name*=", b"name*=".repeat((256 * 1024) / 6), true),
            (
                "unbroken long rfc2231 tag",
                format!("name*=utf-8'{}", "a".repeat(256 * 1024)).into_bytes(),
                true,
            ),
        ] {
            let mut s = MultipartOverrideScanner::new();
            let hit = s.push(&input) || s.finish();
            assert_eq!(hit, expected, "scanner result mismatch: {label}");
        }
    }

    #[test]
    fn scanner_path_detects_endpoint_mismatch_across_header_query_decoded_query_and_basic_auth() {
        let standin = "standin_openai_1234567890123456";
        let bindings = vec![sample_openai_binding(
            standin,
            "real_openai_secret_9876543210",
        )];
        let scanner = StandinScanner::new(&bindings).unwrap();

        // 1. Wrong-host header leak
        let mut uri: Uri = "/v1/messages".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.anthropic.com"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {standin}")).unwrap(),
        );
        let err = inspect_and_substitute_request_with_scanner(
            &Method::POST,
            &mut uri,
            &mut headers,
            false,
            "api.anthropic.com",
            443,
            &bindings,
            Some(&scanner),
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_endpoint_mismatch");

        // 2. Wrong-host raw query leak
        let mut uri: Uri = format!("/v1/messages?key={standin}").parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.anthropic.com"));
        let err = inspect_and_substitute_request_with_scanner(
            &Method::GET,
            &mut uri,
            &mut headers,
            false,
            "api.anthropic.com",
            443,
            &bindings,
            Some(&scanner),
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_endpoint_mismatch");

        // 3. Wrong-host percent-encoded query leak
        let encoded = standin.replace('_', "%5F");
        let mut uri: Uri = format!("/v1/messages?key={encoded}").parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.anthropic.com"));
        let err = inspect_and_substitute_request_with_scanner(
            &Method::GET,
            &mut uri,
            &mut headers,
            false,
            "api.anthropic.com",
            443,
            &bindings,
            Some(&scanner),
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_endpoint_mismatch");

        // 4. Wrong-host Basic auth leak
        use base64::Engine as _;
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("user:{standin}"));
        let mut uri: Uri = "/v1/messages".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.anthropic.com"));
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic}")).unwrap(),
        );
        let err = inspect_and_substitute_request_with_scanner(
            &Method::GET,
            &mut uri,
            &mut headers,
            false,
            "api.anthropic.com",
            443,
            &bindings,
            Some(&scanner),
        )
        .unwrap_err();
        assert_eq!(err.code, "credential_endpoint_mismatch");

        // 5. Clean unauthenticated request passes with zero substitutions
        let mut uri: Uri = "/v1/models".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("api.openai.com"));
        let outcome = inspect_and_substitute_request_with_scanner(
            &Method::GET,
            &mut uri,
            &mut headers,
            false,
            "api.openai.com",
            443,
            &bindings,
            Some(&scanner),
        )
        .unwrap();
        assert!(outcome.substituted_keys.is_empty());
    }
}
