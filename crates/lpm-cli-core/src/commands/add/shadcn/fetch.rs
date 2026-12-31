//! Hardened HTTP fetcher for shadcn registries.
//!
//! Enforces HTTPS-only for remote URLs and transitive dependencies (permitting
//! explicit `http://localhost` / `http://127.0.0.1` / `http://[::1]` only for
//! direct local dev URLs or same-origin loopback dev registries), blocks all
//! non-global IP ranges on remote fetches and redirects via a custom
//! `reqwest::dns::Resolve` validator (reusing pooled HTTP/2 clients built on
//! `lpm_http::client_builder()`), strips auth headers and query parameters on
//! every redirect hop, and bounds response body sizes during streaming.

use super::schema::{RegistriesDirectory, RegistryItem};
use super::trust::{scrub_lpm_error, scrub_secrets};
use lpm_common::LpmError;
use reqwest::Url;
use reqwest::header::{ACCEPT, HeaderMap, HeaderName, HeaderValue, LOCATION, USER_AGENT};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

const SSRF_BLOCKED_MARKER: &str =
    "refusing shadcn registry request to private or non-global address";
const LOOPBACK_BLOCKED_MARKER: &str =
    "refusing local HTTP shadcn registry URL resolving to non-loopback address";

pub const DEFAULT_OFFICIAL_STYLE: &str = "new-york";
pub const DEFAULT_OFFICIAL_REGISTRY_BASE: &str = "https://ui.shadcn.com/r/styles";
pub const DEFAULT_REGISTRIES_INDEX_URL: &str = "https://ui.shadcn.com/r/registries.json";

/// Maximum size of a single shadcn `registry-item.json` payload (5 MiB).
pub const MAX_SHADCN_ITEM_BYTES: usize = 5 * 1024 * 1024;
/// Maximum size of `registries.json` directory payload (10 MiB).
pub const MAX_SHADCN_INDEX_BYTES: usize = 10 * 1024 * 1024;
/// Maximum number of HTTP redirects per fetch.
pub const MAX_REDIRECTS: usize = 5;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Origin identity `(scheme, normalized_host, effective_port)` used to detect
/// cross-origin transitions, scope env-var approvals, and bound loopback dev access.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UrlOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl UrlOrigin {
    pub fn from_url(url: &Url) -> Option<Self> {
        let host = url.host_str()?;
        let port = url.port_or_known_default()?;
        Some(Self {
            scheme: url.scheme().to_ascii_lowercase(),
            host: super::trust::normalize_host(host),
            port,
        })
    }

    pub fn is_loopback_http(&self) -> bool {
        self.scheme == "http" && is_explicit_loopback_hostname(&self.host)
    }

    /// Canonical key used in persisted env-var trust stores (`scheme://host:port`).
    pub fn trust_key(&self) -> String {
        let host = format_host_for_url(&self.host);
        format!("{}://{host}:{}", self.scheme, self.port)
    }

    /// Human-readable origin string (`https://ui.acme.com` or `http://127.0.0.1:4567`).
    pub fn display(&self) -> String {
        let host = format_host_for_url(&self.host);
        let is_default_port = (self.scheme == "https" && self.port == 443)
            || (self.scheme == "http" && self.port == 80);
        if is_default_port {
            format!("{}://{host}", self.scheme)
        } else {
            format!("{}://{host}:{}", self.scheme, self.port)
        }
    }

    /// Authority string recommended for `--allow-registry-env <authority>:<ENV_VAR>`.
    pub fn allow_flag_authority(&self) -> String {
        let host = format_host_for_url(&self.host);
        if self.scheme == "https" && self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn format_host_for_url(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Reusable, SSRF-hardened HTTP clients built on `lpm_http::client_builder()`
/// so all fetches in a shadcn graph share TLS sessions and HTTP/2 connections.
#[derive(Clone)]
pub struct ShadcnHttpClient {
    remote: reqwest::Client,
    loopback: reqwest::Client,
    exempt_proxy_hosts: Arc<HashSet<String>>,
}

impl ShadcnHttpClient {
    pub fn new() -> Result<Self, LpmError> {
        let exempt_proxy_hosts = Arc::new(configured_proxy_hosts());
        let remote = lpm_http::client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .dns_resolver(Arc::new(GlobalIpOnlyResolver {
                exempt_proxy_hosts: Arc::clone(&exempt_proxy_hosts),
            }))
            .build()
            .map_err(|error| {
                LpmError::Network(format!("failed to initialize shadcn HTTP client: {error}"))
            })?;
        let loopback = lpm_http::client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .no_proxy()
            .dns_resolver(Arc::new(LoopbackOnlyResolver))
            .build()
            .map_err(|error| {
                LpmError::Network(format!(
                    "failed to initialize shadcn loopback HTTP client: {error}"
                ))
            })?;
        Ok(Self {
            remote,
            loopback,
            exempt_proxy_hosts,
        })
    }

    fn client_for(&self, url: &Url) -> &reqwest::Client {
        if UrlOrigin::from_url(url).is_some_and(|origin| origin.is_loopback_http()) {
            &self.loopback
        } else {
            &self.remote
        }
    }
}

/// Extracts normalized hostnames of active HTTPS proxies mirroring
/// `lpm_http::client_builder()` proxy precedence so `GlobalIpOnlyResolver`
/// allows dialing a configured proxy without exempting inactive env vars.
fn configured_proxy_hosts() -> HashSet<String> {
    let mut hosts = HashSet::new();
    let parse_proxy_host = |raw: &str| -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let with_scheme = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("http://{trimmed}")
        };
        Url::parse(&with_scheme)
            .ok()
            .and_then(|parsed| parsed.host_str().map(super::trust::normalize_host))
    };

    // Match `lpm_http::apply_nested_session_proxy`: when `LPM_SESSION_PROXY` is
    // set, it overrides all standard proxy environment variables.
    if let Ok(raw) = std::env::var(lpm_http::LPM_SESSION_PROXY_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if trimmed != lpm_http::LPM_SESSION_PROXY_DIRECT
                && let Some(host) = parse_proxy_host(trimmed)
            {
                hosts.insert(host);
            }
            return hosts;
        }
    }

    // `ShadcnHttpClient::remote` only sends `https://` requests, so never
    // exempt `HTTP_PROXY` / `http_proxy`.
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(raw) = std::env::var(key)
            && let Some(host) = parse_proxy_host(&raw)
        {
            hosts.insert(host);
        }
    }
    hosts
}

struct GlobalIpOnlyResolver {
    exempt_proxy_hosts: Arc<HashSet<String>>,
}

impl reqwest::dns::Resolve for GlobalIpOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let is_proxy_host = self
            .exempt_proxy_hosts
            .contains(&super::trust::normalize_host(&host));
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "DNS resolution returned no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if !is_proxy_host {
                for addr in &addrs {
                    if !is_globally_routable_ip(addr.ip()) {
                        return Err(Box::new(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            SSRF_BLOCKED_MARKER,
                        ))
                            as Box<dyn std::error::Error + Send + Sync>);
                    }
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

struct LoopbackOnlyResolver;

impl reqwest::dns::Resolve for LoopbackOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "DNS resolution returned no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                let is_loopback = match addr.ip() {
                    IpAddr::V4(v4) => v4.is_loopback(),
                    IpAddr::V6(v6) => {
                        v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                    }
                };
                if !is_loopback {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        LOOPBACK_BLOCKED_MARKER,
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn find_ssrf_refusal_reason(error: &reqwest::Error) -> Option<&'static str> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        let msg = err.to_string();
        if msg.contains(SSRF_BLOCKED_MARKER) {
            return Some(SSRF_BLOCKED_MARKER);
        }
        if msg.contains(LOOPBACK_BLOCKED_MARKER) {
            return Some(LOOPBACK_BLOCKED_MARKER);
        }
        current = err.source();
    }
    None
}

/// Validates a custom header name declared in `components.json > registries`,
/// rejecting malformed names and hop-by-hop / smuggling / proxy headers.
pub fn validate_registry_header_name(name: &str) -> Result<HeaderName, LpmError> {
    let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
        LpmError::SourcePackage(format!(
            "invalid HTTP header name '{}' in components.json registry config",
            lpm_common::sanitize_terminal_inline(name)
        ))
    })?;
    if matches!(
        header_name.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "content-length"
            | "transfer-encoding"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade"
    ) {
        return Err(LpmError::SourcePackage(format!(
            "refusing forbidden HTTP header '{}' in components.json registry config",
            lpm_common::sanitize_terminal_inline(name)
        )));
    }
    Ok(header_name)
}

/// Strips query parameters, fragments, and userinfo from a URL before logging
/// or persisting it to `lpm-sources.json`.
pub fn redact_url_for_storage(url: &Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.to_string()
}

/// Validates a direct top-level URL passed on the command line (or via
/// `components.json` / `LPM_SHADCN_*` override).
pub fn validate_top_level_url(raw: &str) -> Result<Url, LpmError> {
    let parsed = Url::parse(raw).map_err(|_| LpmError::Usage {
        kind: lpm_common::UsageKind::InvalidValue,
        message: format!(
            "invalid shadcn registry URL '{}'",
            lpm_common::sanitize_terminal_inline(&lpm_http::redact_urls_in_text(raw))
        ),
    })?;
    validate_url_syntax(&parsed, None, true)?;
    Ok(parsed)
}

/// Validates a URL against scheme, userinfo, and literal-IP SSRF rules.
pub fn validate_url_syntax(
    url: &Url,
    allowed_loopback_origin: Option<&UrlOrigin>,
    allow_any_loopback_http: bool,
) -> Result<(), LpmError> {
    let redacted = redact_url_for_storage(url);
    if !url.username().is_empty() || url.password().is_some() {
        return Err(LpmError::SourcePackage(format!(
            "refusing shadcn registry URL with embedded credentials: '{redacted}'"
        )));
    }
    let Some(host_str) = url.host_str() else {
        return Err(LpmError::SourcePackage(format!(
            "shadcn registry URL is missing a host: '{redacted}'"
        )));
    };
    let origin = UrlOrigin::from_url(url).ok_or_else(|| {
        LpmError::SourcePackage(format!(
            "shadcn registry URL has an unsupported scheme or port: '{redacted}'"
        ))
    })?;

    match url.scheme() {
        "https" => {
            if is_explicit_loopback_hostname(&origin.host) || origin.host.ends_with(".localhost") {
                return Err(LpmError::SourcePackage(format!(
                    "refusing shadcn registry request to private or non-global address '{redacted}'"
                )));
            }
            if let Ok(ip) = parse_host_ip(host_str)
                && !is_globally_routable_ip(ip)
            {
                return Err(LpmError::SourcePackage(format!(
                    "refusing shadcn registry request to private or non-global address '{redacted}'"
                )));
            }
            Ok(())
        }
        "http" => {
            let loopback_ok = if allow_any_loopback_http {
                is_explicit_loopback_hostname(&origin.host)
            } else {
                allowed_loopback_origin
                    .is_some_and(|allowed| allowed == &origin && allowed.is_loopback_http())
            };
            if !loopback_ok {
                if is_explicit_loopback_hostname(&origin.host) {
                    return Err(LpmError::SourcePackage(format!(
                        "refusing insecure HTTP shadcn registry URL '{redacted}'; pass http://localhost or http://127.0.0.1 directly on the command line for local dev, or use HTTPS for stored registries"
                    )));
                }
                return Err(LpmError::SourcePackage(format!(
                    "refusing insecure HTTP shadcn registry URL '{redacted}'; HTTPS is required (only direct http://localhost or http://127.0.0.1 dev URLs are allowed)"
                )));
            }
            Ok(())
        }
        other => Err(LpmError::SourcePackage(format!(
            "unsupported scheme '{other}' in shadcn registry URL '{redacted}'; expected https://"
        ))),
    }
}

pub fn is_explicit_loopback_hostname(host: &str) -> bool {
    let normalized = super::trust::normalize_host(host);
    normalized == "localhost" || normalized == "127.0.0.1" || normalized == "::1"
}

fn parse_host_ip(host: &str) -> Result<IpAddr, std::net::AddrParseError> {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
}

/// Returns `true` only for globally routable unicast IPs, blocking loopback,
/// private RFC1918, link-local / cloud metadata (`169.254.0.0/16`), CGNAT,
/// documentation, multicast, broadcast, unspecified, IPv6 ULA (`fc00::/7`),
/// IPv6 link-local (`fe80::/10`), Teredo, 6to4, ORCHID, discard, benchmarking,
/// SIIT, and IPv4-mapped / NAT64 equivalents.
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    if a == 0 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    if a >= 240 {
        return false;
    }
    true
}

fn is_globally_routable_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    // IPv4-mapped ::ffff:a.b.c.d and deprecated IPv4-compatible ::a.b.c.d
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return is_globally_routable_v4(v4);
    }
    let segments = ip.segments();
    // IPv4-translated SIIT (::ffff:0:a.b.c.d)
    if segments[0..4] == [0, 0, 0, 0] && segments[4] == 0xffff && segments[5] == 0 {
        return false;
    }
    // Discard-only prefix (100::/64)
    if segments[0..4] == [0x0100, 0, 0, 0] {
        return false;
    }
    // Unique local addresses (fc00::/7)
    if (segments[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast (fe80::/10)
    if (segments[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Site-local deprecated (fec0::/10)
    if (segments[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Documentation (2001:db8::/32)
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return false;
    }
    // Teredo (2001::/32)
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        return false;
    }
    // Benchmarking (2001:2::/48)
    if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000 {
        return false;
    }
    // ORCHID (2001:10::/28) and ORCHIDv2 (2001:20::/28)
    if segments[0] == 0x2001
        && ((segments[1] & 0xfff0) == 0x0010 || (segments[1] & 0xfff0) == 0x0020)
    {
        return false;
    }
    // 6to4 (2002::/16) — can tunnel to private/loopback IPv4 addresses
    if segments[0] == 0x2002 {
        return false;
    }
    // Well-known NAT64 prefix (64:ff9b::/96) and local NAT64 (64:ff9b:1::/48)
    if segments[0] == 0x0064 && segments[1] == 0xff9b {
        if segments[2..6] == [0, 0, 0, 0] {
            let v4 = Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                (segments[6] & 0xff) as u8,
                (segments[7] >> 8) as u8,
                (segments[7] & 0xff) as u8,
            );
            return is_globally_routable_v4(v4);
        }
        return false;
    }
    true
}

async fn ensure_host_globally_routable(host: &str, display_url: &str) -> Result<(), LpmError> {
    if let Ok(ip) = parse_host_ip(host) {
        if !is_globally_routable_ip(ip) {
            return Err(LpmError::SourcePackage(format!(
                "{SSRF_BLOCKED_MARKER}: '{display_url}'"
            )));
        }
        return Ok(());
    }
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((unbracketed, 0))
        .await
        .map_err(|_| LpmError::SourcePackage(format!("{SSRF_BLOCKED_MARKER}: '{display_url}'")))?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|addr| !is_globally_routable_ip(addr.ip())) {
        return Err(LpmError::SourcePackage(format!(
            "{SSRF_BLOCKED_MARKER}: '{display_url}'"
        )));
    }
    Ok(())
}

/// Returns the percent-decoded non-empty `#fragment` of `url`, treating an
/// empty trailing `#` as absent so `add` and `remove` agree on URL identity.
pub fn decoded_non_empty_fragment(url: &Url) -> Option<std::borrow::Cow<'_, str>> {
    url.fragment()
        .filter(|f| !f.is_empty())
        .map(|f| urlencoding::decode(f).unwrap_or(std::borrow::Cow::Borrowed(f)))
}

/// Fetches a shadcn `registry-item.json` with SSRF protection, DNS validation,
/// redirect auth/query stripping, secret scrubbing, and a 5 MiB streaming body cap.
pub async fn fetch_registry_item(
    http: &ShadcnHttpClient,
    url: &Url,
    display_url: &str,
    headers: &BTreeMap<String, String>,
    allowed_loopback_origin: Option<&UrlOrigin>,
    allow_any_loopback_http: bool,
    secrets_to_scrub: &[String],
) -> Result<(RegistryItem, String, String, Option<UrlOrigin>, usize), LpmError> {
    let (bytes, final_display_url, final_origin) = fetch_json_bytes(
        http,
        url,
        display_url,
        headers,
        allowed_loopback_origin,
        allow_any_loopback_http,
        MAX_SHADCN_ITEM_BYTES,
        secrets_to_scrub,
    )
    .await?;
    let raw_bytes = bytes.len();
    let (item, digest) = RegistryItem::parse_and_digest(&bytes, &final_display_url)
        .map_err(|err| scrub_lpm_error(err, secrets_to_scrub))?;
    Ok((item, digest, final_display_url, final_origin, raw_bytes))
}

/// Fetches the public shadcn registry directory (`registries.json`).
pub async fn fetch_registries_directory(
    http: &ShadcnHttpClient,
    index_url: &Url,
) -> Result<RegistriesDirectory, LpmError> {
    let index_origin = UrlOrigin::from_url(index_url).filter(UrlOrigin::is_loopback_http);
    let display_url = redact_url_for_storage(index_url);
    let (bytes, redacted_url, _final_origin) = fetch_json_bytes(
        http,
        index_url,
        &display_url,
        &BTreeMap::new(),
        index_origin.as_ref(),
        index_origin.is_some(),
        MAX_SHADCN_INDEX_BYTES,
        &[],
    )
    .await?;
    serde_json::from_slice(&bytes).map_err(|error| {
        LpmError::SourcePackage(format!(
            "failed to parse shadcn registries index from '{redacted_url}': {error}"
        ))
    })
}

/// Resolves the official shadcn registry URL template for `style` (or
/// `LPM_SHADCN_REGISTRY_URL` when set).
pub fn official_item_url(style: Option<&str>, item_name: &str) -> Result<Url, LpmError> {
    validate_item_segment(item_name, "item name")?;
    let encoded_name = urlencoding::encode(item_name);
    let effective_style = style
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OFFICIAL_STYLE);
    validate_item_segment(effective_style, "components.json style")?;
    let encoded_style = urlencoding::encode(effective_style);

    if let Ok(override_url) = std::env::var("LPM_SHADCN_REGISTRY_URL") {
        let trimmed = override_url.trim();
        if !trimmed.is_empty() {
            let with_style = trimmed.replace("{style}", &encoded_style);
            let rendered = if with_style.contains("{name}") {
                with_style.replace("{name}", &encoded_name)
            } else if let Some((before_query, query)) = with_style.split_once('?') {
                format!(
                    "{}/{encoded_name}.json?{query}",
                    before_query.trim_end_matches('/')
                )
            } else {
                format!("{}/{encoded_name}.json", with_style.trim_end_matches('/'))
            };
            return validate_top_level_url(&rendered);
        }
    }

    let url = format!("{DEFAULT_OFFICIAL_REGISTRY_BASE}/{encoded_style}/{encoded_name}.json");
    validate_top_level_url(&url)
}

/// Resolves the public shadcn registries directory URL (defaulting to
/// `https://ui.shadcn.com/r/registries.json`, overridable via
/// `LPM_SHADCN_REGISTRIES_INDEX_URL`).
pub fn registries_index_url() -> Result<Url, LpmError> {
    if let Ok(override_url) = std::env::var("LPM_SHADCN_REGISTRIES_INDEX_URL") {
        let trimmed = override_url.trim();
        if !trimmed.is_empty() {
            return validate_top_level_url(trimmed);
        }
    }
    validate_top_level_url(DEFAULT_REGISTRIES_INDEX_URL)
}

/// Renders a registry URL template (such as `https://ui.acme.com/r/{style}/{name}.json`)
/// by substituting `{name}` and `{style}`, and validates the resulting URL
/// against the explicit loopback policy.
pub fn expand_registry_url_template(
    template: &str,
    item_name: &str,
    style: Option<&str>,
    extra_params: &BTreeMap<String, String>,
    allowed_loopback_origin: Option<&UrlOrigin>,
    allow_any_loopback_http: bool,
) -> Result<Url, LpmError> {
    validate_item_segment(item_name, "item name")?;
    let encoded_name = urlencoding::encode(item_name);
    let effective_style = style
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OFFICIAL_STYLE);
    validate_item_segment(effective_style, "components.json style")?;
    let encoded_style = urlencoding::encode(effective_style);

    let with_style = template.replace("{style}", &encoded_style);
    let rendered = if with_style.contains("{name}") {
        with_style.replace("{name}", &encoded_name)
    } else if let Some((before_query, query)) = with_style.split_once('?') {
        format!(
            "{}/{encoded_name}.json?{query}",
            before_query.trim_end_matches('/')
        )
    } else {
        format!("{}/{encoded_name}.json", with_style.trim_end_matches('/'))
    };
    let mut url = Url::parse(&rendered).map_err(|_| LpmError::Usage {
        kind: lpm_common::UsageKind::InvalidValue,
        message: format!(
            "invalid shadcn registry URL '{}'",
            lpm_common::sanitize_terminal_inline(&lpm_http::redact_urls_in_text(&rendered))
        ),
    })?;
    validate_url_syntax(&url, allowed_loopback_origin, allow_any_loopback_http)?;
    if !extra_params.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in extra_params {
            pairs.append_pair(key, value);
        }
    }
    Ok(url)
}

pub fn validate_item_segment(segment: &str, label: &str) -> Result<(), LpmError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
        || segment.contains('?')
        || segment.contains('#')
        || segment.contains("..")
    {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "invalid shadcn {label} '{}'",
                lpm_common::sanitize_terminal_inline(segment)
            ),
        });
    }
    Ok(())
}

fn host_echoes_secret_ci(url: &Url, secrets: &[String]) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    secrets
        .iter()
        .any(|secret| !secret.is_empty() && host_lower.contains(&secret.to_ascii_lowercase()))
}

fn custom_scheme_echoes_secret_ci(url: &Url, secrets: &[String]) -> bool {
    let scheme = url.scheme();
    if matches!(scheme, "http" | "https") {
        return false;
    }
    let scheme_lower = scheme.to_ascii_lowercase();
    secrets
        .iter()
        .any(|secret| !secret.is_empty() && scheme_lower.contains(&secret.to_ascii_lowercase()))
}

pub(super) fn find_echoed_host_secret_var<'a>(
    url: &Url,
    secret_entries: &'a [(String, String)],
) -> Option<&'a str> {
    let host_lower = url.host_str()?.to_ascii_lowercase();
    for (var_name, secret) in secret_entries {
        if !secret.is_empty() && host_lower.contains(&secret.to_ascii_lowercase()) {
            return Some(var_name.as_str());
        }
    }
    None
}

/// Scrubs `secrets` from a URL display string, including case-insensitive
/// matches inside the authority hostname and any non-HTTP(S) custom scheme
/// (WHATWG `Url` lowercases schemes and hosts, which would otherwise miss
/// mixed-case secrets).
pub(super) fn scrub_url_string_with_host(display: &str, url: &Url, secrets: &[String]) -> String {
    let mut result = display.to_string();
    if !secrets.is_empty() {
        let mut sorted: Vec<&String> = secrets.iter().filter(|s| !s.is_empty()).collect();
        sorted.sort_by_key(|s| std::cmp::Reverse(s.len()));

        if let Some(host) = url.host_str() {
            let host_lower = host.to_ascii_lowercase();
            let mut scrubbed_host = host_lower.clone();
            for secret in &sorted {
                let lower = secret.to_ascii_lowercase();
                if scrubbed_host.contains(&lower) {
                    scrubbed_host = scrubbed_host.replace(&lower, "[REDACTED]");
                }
            }
            if scrubbed_host != host_lower
                && let Some(scheme_end) = result.find("://")
            {
                let auth_start = scheme_end + 3;
                let auth_end = result[auth_start..]
                    .find(['/', '?', '#'])
                    .map_or(result.len(), |off| auth_start + off);
                let auth = &result[auth_start..auth_end];
                let host_base = auth.rfind('@').map_or(auth_start, |at| auth_start + at + 1);
                let host_slice = &result[host_base..auth_end];
                let host_slice_lower = host_slice.to_ascii_lowercase();
                if host_slice.is_ascii()
                    && let Some(host_rel) = host_slice_lower.find(&host_lower)
                {
                    let abs_start = host_base + host_rel;
                    result.replace_range(abs_start..abs_start + host_lower.len(), &scrubbed_host);
                }
            }
        }

        let scheme = url.scheme();
        if !matches!(scheme, "http" | "https")
            && let Some(scheme_end) = result.find(':')
            && result[..scheme_end].eq_ignore_ascii_case(scheme)
        {
            let scheme_lower = scheme.to_ascii_lowercase();
            let mut scrubbed_scheme = scheme_lower.clone();
            for secret in &sorted {
                let lower = secret.to_ascii_lowercase();
                if scrubbed_scheme.contains(&lower) {
                    scrubbed_scheme = scrubbed_scheme.replace(&lower, "[REDACTED]");
                }
            }
            if scrubbed_scheme != scheme_lower {
                result.replace_range(0..scheme_end, &scrubbed_scheme);
            }
        }
    }
    scrub_secrets(&result, secrets)
}

/// Scrubs `secrets` from `redact_url_for_storage(url)` including case-insensitive
/// matches inside the lowercased hostname label.
pub(super) fn scrub_url_for_display(url: &Url, secrets: &[String]) -> String {
    scrub_url_string_with_host(&redact_url_for_storage(url), url, secrets)
}

pub(super) fn scrub_lpm_error_for_url(error: LpmError, url: &Url, secrets: &[String]) -> LpmError {
    if secrets.is_empty() {
        return error;
    }
    let raw_redacted = redact_url_for_storage(url);
    let scrubbed_display = scrub_url_for_display(url, secrets);
    let custom_scheme_echo = custom_scheme_echoes_secret_ci(url, secrets).then(|| url.scheme());
    let scrub_msg = |mut msg: String| {
        if raw_redacted != scrubbed_display {
            msg = msg.replace(&raw_redacted, &scrubbed_display);
        }
        if let Some(scheme) = custom_scheme_echo {
            msg = msg.replace(&format!("'{scheme}'"), "'[REDACTED]'");
        }
        msg
    };
    let error = match error {
        LpmError::SourcePackage(msg) => LpmError::SourcePackage(scrub_msg(msg)),
        LpmError::Network(msg) => LpmError::Network(scrub_msg(msg)),
        LpmError::ProjectFile(msg) => LpmError::ProjectFile(scrub_msg(msg)),
        LpmError::Usage { kind, message } => LpmError::Usage {
            kind,
            message: scrub_msg(message),
        },
        other => other,
    };
    scrub_lpm_error(error, secrets)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal fetch loop keeps client, URLs, headers, loopback policy, byte cap, and secret scrub list explicit"
)]
async fn fetch_json_bytes(
    http: &ShadcnHttpClient,
    initial_url: &Url,
    initial_display_url: &str,
    initial_headers: &BTreeMap<String, String>,
    allowed_loopback_origin: Option<&UrlOrigin>,
    allow_any_loopback_http: bool,
    max_bytes: usize,
    secrets_to_scrub: &[String],
) -> Result<(Vec<u8>, String, Option<UrlOrigin>), LpmError> {
    validate_url_syntax(
        initial_url,
        allowed_loopback_origin,
        allow_any_loopback_http,
    )
    .map_err(|err| scrub_lpm_error_for_url(err, initial_url, secrets_to_scrub))?;

    let mut current_url = initial_url.clone();
    let mut current_display =
        scrub_url_string_with_host(initial_display_url, &current_url, secrets_to_scrub);
    let mut chain_used_https = current_url.scheme() == "https";
    let mut send_custom_headers = true;

    for hop in 0..=MAX_REDIRECTS {
        // Prevent a target/redirect URL whose host matches an exempt proxy
        // host from bypassing `GlobalIpOnlyResolver` (e.g. under `NO_PROXY`).
        if current_url.scheme() == "https"
            && let Some(host) = current_url.host_str()
            && http
                .exempt_proxy_hosts
                .contains(&super::trust::normalize_host(host))
        {
            ensure_host_globally_routable(host, &current_display).await?;
        }
        let client = http.client_for(&current_url);

        let mut header_map = HeaderMap::new();
        header_map.insert(ACCEPT, HeaderValue::from_static("application/json"));
        header_map.insert(USER_AGENT, HeaderValue::from_static(lpm_http::USER_AGENT));
        if send_custom_headers {
            for (name, value) in initial_headers {
                let header_name = validate_registry_header_name(name)?;
                let header_value = HeaderValue::from_str(value).map_err(|_| {
                    LpmError::SourcePackage(format!(
                        "invalid HTTP header value for '{}' in components.json registry config",
                        lpm_common::sanitize_terminal_inline(name)
                    ))
                })?;
                header_map.insert(header_name, header_value);
            }
        }

        let mut response = client
            .get(current_url.clone())
            .headers(header_map)
            .send()
            .await
            .map_err(|error| {
                if let Some(reason) = find_ssrf_refusal_reason(&error) {
                    return LpmError::SourcePackage(format!("{reason}: '{current_display}'"));
                }
                let clean_err = scrub_secrets(
                    &lpm_http::redact_urls_in_text(&error.without_url().to_string()),
                    secrets_to_scrub,
                );
                LpmError::Network(format!(
                    "failed to fetch shadcn registry URL '{current_display}': {clean_err}"
                ))
            })?;

        let status = response.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry request exceeded {MAX_REDIRECTS} redirects at '{current_display}'"
                )));
            }
            let Some(location) = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry redirect from '{current_display}' is missing a valid Location header"
                )));
            };
            // Strip query/fragment/userinfo from `current_url` before resolving
            // relative `Location` headers so secret query params cannot survive.
            let mut base_for_join = current_url.clone();
            base_for_join.set_query(None);
            base_for_join.set_fragment(None);
            let _ = base_for_join.set_username("");
            let _ = base_for_join.set_password(None);
            let mut next_url = base_for_join.join(location).map_err(|_| {
                LpmError::SourcePackage(format!(
                    "invalid redirect target from shadcn registry '{current_display}'"
                ))
            })?;
            let next_display = scrub_url_for_display(&next_url, secrets_to_scrub);
            if !secrets_to_scrub.is_empty()
                && UrlOrigin::from_url(&next_url) != UrlOrigin::from_url(&current_url)
                && (scrub_secrets(location, secrets_to_scrub) != location
                    || scrub_secrets(next_url.as_str(), secrets_to_scrub) != next_url.as_str()
                    || host_echoes_secret_ci(&next_url, secrets_to_scrub)
                    || custom_scheme_echoes_secret_ci(&next_url, secrets_to_scrub))
            {
                return Err(LpmError::SourcePackage(format!(
                    "refusing cross-origin shadcn registry redirect from '{current_display}' to '{next_display}' that echoes a resolved environment secret"
                )));
            }
            if chain_used_https && next_url.scheme() != "https" {
                return Err(LpmError::SourcePackage(format!(
                    "refusing HTTPS-to-HTTP redirect from '{current_display}' to '{next_display}'"
                )));
            }
            validate_url_syntax(&next_url, allowed_loopback_origin, false)
                .map_err(|err| scrub_lpm_error_for_url(err, &next_url, secrets_to_scrub))?;
            let _ = next_url.set_username("");
            let _ = next_url.set_password(None);
            send_custom_headers = false;
            chain_used_https |= next_url.scheme() == "https";
            current_url = next_url;
            current_display = next_display;
            continue;
        }

        if !status.is_success() {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry returned HTTP {} for '{current_display}'",
                status.as_u16()
            )));
        }

        if let Some(content_length) = response.content_length()
            && content_length > max_bytes as u64
        {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry response from '{current_display}' exceeds the {} byte size limit",
                max_bytes
            )));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            let clean_err = scrub_secrets(
                &lpm_http::redact_urls_in_text(&error.without_url().to_string()),
                secrets_to_scrub,
            );
            LpmError::Network(format!(
                "failed reading shadcn registry response from '{current_display}': {clean_err}"
            ))
        })? {
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry response from '{current_display}' exceeds the {} byte size limit",
                    max_bytes
                )));
            }
            body.extend_from_slice(&chunk);
        }

        return Ok((body, current_display, UrlOrigin::from_url(&current_url)));
    }

    unreachable!("redirect loop terminates on MAX_REDIRECTS")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_loopback_link_local_mapped_and_tunnel_ips() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0:127.0.0.1",
            "64:ff9b::169.254.169.254",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "100::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_globally_routable_ip(ip), "{blocked} must be blocked");
        }

        for allowed in ["1.1.1.1", "8.8.8.8", "76.76.21.21", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_globally_routable_ip(ip), "{allowed} should be allowed");
        }
    }

    #[test]
    fn top_level_url_allows_https_and_loopback_http_and_rejects_remote_http_or_creds() {
        assert!(
            validate_top_level_url("https://ui.shadcn.com/r/styles/new-york/button.json").is_ok()
        );
        assert!(validate_top_level_url("http://localhost:3000/r/button.json").is_ok());
        assert!(validate_top_level_url("http://127.0.0.1:4567/r/button.json").is_ok());
        assert!(validate_top_level_url("http://[::1]:4567/r/button.json").is_ok());

        assert!(validate_top_level_url("http://example.com/r/button.json").is_err());
        assert!(validate_top_level_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_top_level_url("https://169.254.169.254/r/button.json").is_err());
        assert!(validate_top_level_url("https://127.0.0.1/r/button.json").is_err());
        assert!(validate_top_level_url("https://user:pass@example.com/r/button.json").is_err());
    }

    #[test]
    fn expand_template_substitutes_style_and_enforces_loopback_origin() {
        let url = expand_registry_url_template(
            "https://c15t.com/r/{style}/{name}.json",
            "button",
            Some("new-york"),
            &BTreeMap::new(),
            None,
            false,
        )
        .unwrap();
        assert_eq!(url.as_str(), "https://c15t.com/r/new-york/button.json");

        // Remote index (allowed_loopback_origin = None, allow_any_loopback_http = false)
        // must refuse loopback HTTP templates.
        let err = expand_registry_url_template(
            "http://127.0.0.1:9999/r/{name}.json",
            "button",
            None,
            &BTreeMap::new(),
            None,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("insecure HTTP"), "{err}");
    }

    #[test]
    fn validates_and_rejects_forbidden_custom_headers() {
        assert!(validate_registry_header_name("Authorization").is_ok());
        assert!(validate_registry_header_name("X-Api-Key").is_ok());
        for forbidden in [
            "Host",
            "Connection",
            "Content-Length",
            "Transfer-Encoding",
            "Proxy-Authorization",
            "Upgrade",
            "Bad\r\nHeader",
        ] {
            assert!(
                validate_registry_header_name(forbidden).is_err(),
                "{forbidden} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn redirect_strips_authorization_header_and_relative_query_params() {
        use wiremock::matchers::{header_exists, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r/start.json"))
            .and(header_exists("authorization"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/r/final.json", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/r/final.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "button",
                "type": "registry:ui",
                "files": [{
                    "path": "ui/button.tsx",
                    "type": "registry:ui",
                    "content": "export const Button = () => null;\n"
                }]
            })))
            .mount(&server)
            .await;

        let http = ShadcnHttpClient::new().unwrap();
        let start = Url::parse(&format!("{}/r/start.json?token=secret", server.uri())).unwrap();
        let origin = UrlOrigin::from_url(&start).unwrap();
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer top-secret".to_string());

        let display = redact_url_for_storage(&start);
        let (item, _, _, _, _) = fetch_registry_item(
            &http,
            &start,
            &display,
            &headers,
            Some(&origin),
            true,
            &["top-secret".to_string()],
        )
        .await
        .unwrap();
        assert_eq!(item.name, "button");

        let requests = server.received_requests().await.unwrap();
        let final_req = requests
            .iter()
            .find(|r| r.url.path() == "/r/final.json")
            .expect("redirect target should be requested");
        assert!(
            !final_req.headers.contains_key("authorization"),
            "Authorization header must be stripped on redirect"
        );
        assert!(
            final_req.url.query().is_none(),
            "query string must not be forwarded across redirect"
        );
    }

    #[test]
    fn scrub_url_for_display_only_scrubs_authority_host_not_scheme() {
        let url = Url::parse("https://https/r/x.json").unwrap();
        let scrubbed = scrub_url_for_display(&url, &["HTTPS".to_string()]);
        assert_eq!(scrubbed, "https://[REDACTED]/r/x.json");
    }

    #[test]
    fn scrub_url_for_display_scrubs_custom_scheme_and_mixed_case_authority_host() {
        let custom = Url::parse("topsecrettoken999://h.example/x.json").unwrap();
        assert_eq!(
            scrub_url_for_display(&custom, &["TopSecretToken999".to_string()]),
            "[REDACTED]://h.example/x.json"
        );
        let parsed = Url::parse("https://mysecrettoken999.example/r/tok.json").unwrap();
        let template_display = "https://MySecretToken999.example/r/${TOK}.json";
        assert_eq!(
            scrub_url_string_with_host(
                template_display,
                &parsed,
                &["MYSECRETTOKEN999".to_string()]
            ),
            "https://[REDACTED].example/r/${TOK}.json"
        );
    }

    #[test]
    fn scrub_url_for_display_scrubs_opaque_custom_scheme_and_non_special_mixed_case_host() {
        let opaque = Url::parse("topsecrettoken999:pwned").unwrap();
        assert_eq!(
            scrub_url_for_display(&opaque, &["TopSecretToken999".to_string()]),
            "[REDACTED]:pwned"
        );
        let non_special = Url::parse("evil://MySecretToken999.example/x.json").unwrap();
        assert_eq!(
            scrub_url_for_display(&non_special, &["MYSECRETTOKEN999".to_string()]),
            "evil://[REDACTED].example/x.json"
        );
    }

    #[test]
    fn stored_loopback_http_shadcn_url_explains_direct_cli_dev_usage() {
        let url = Url::parse("http://127.0.0.1:4321/r/button.json").unwrap();
        let err = validate_url_syntax(&url, None, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("directly on the command line") && msg.contains("stored"),
            "stored loopback refusal must explain CLI-only dev allowance: {msg}"
        );
    }
}
