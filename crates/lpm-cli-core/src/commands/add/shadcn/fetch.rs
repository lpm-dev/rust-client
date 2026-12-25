//! Hardened HTTP fetcher for shadcn registries.
//!
//! Enforces HTTPS-only for remote URLs and transitive dependencies (permitting
//! explicit `http://localhost` / `http://127.0.0.1` / `http://[::1]` only for
//! direct local dev URLs or same-origin loopback dev registries), blocks all
//! non-global IP ranges on remote fetches and redirects (with DNS pinning via
//! `resolve_to_addrs`), strips auth headers and custom params on every redirect
//! hop, and bounds response body sizes during streaming.

use super::schema::{RegistriesDirectory, RegistryItem};
use lpm_common::LpmError;
use reqwest::Url;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, LOCATION, USER_AGENT,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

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
/// cross-origin transitions and loopback dev scoping.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
///
/// Permits `https://` for remote registries and explicit `http://localhost`,
/// `http://127.0.0.1`, or `http://[::1]` for local development. Rejects
/// embedded userinfo (`user:pass@host`) and non-loopback `http://`.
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
///
/// `allowed_loopback_origin`: when `Some(origin)`, allows `http://` only for
/// that exact loopback dev origin (for same-origin loopback dev registries).
/// When `allow_any_loopback_http` is true, permits explicit top-level
/// `http://localhost`, `http://127.0.0.1`, or `http://[::1]`.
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
/// IPv6 link-local (`fe80::/10`), and IPv4-mapped / NAT64 equivalents.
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
    // 0.0.0.0/8 ("this network")
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved for future use)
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

/// Fetches a shadcn `registry-item.json` with SSRF protection, DNS pinning,
/// redirect auth stripping, and a 5 MiB streaming body cap.
pub async fn fetch_registry_item(
    url: &Url,
    headers: &BTreeMap<String, String>,
    allowed_loopback_origin: Option<&UrlOrigin>,
    allow_any_loopback_http: bool,
) -> Result<(RegistryItem, String, String), LpmError> {
    let (bytes, final_redacted_url) = fetch_json_bytes(
        url,
        headers,
        allowed_loopback_origin,
        allow_any_loopback_http,
        MAX_SHADCN_ITEM_BYTES,
    )
    .await?;
    let (item, digest) = RegistryItem::parse_and_digest(&bytes, &final_redacted_url)?;
    Ok((item, digest, final_redacted_url))
}

/// Fetches the public shadcn registry directory (`registries.json`).
pub async fn fetch_registries_directory(index_url: &Url) -> Result<RegistriesDirectory, LpmError> {
    let allow_loopback = UrlOrigin::from_url(index_url).is_some_and(|o| o.is_loopback_http());
    let (bytes, redacted_url) = fetch_json_bytes(
        index_url,
        &BTreeMap::new(),
        None,
        allow_loopback,
        MAX_SHADCN_INDEX_BYTES,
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

    if let Ok(override_url) = std::env::var("LPM_SHADCN_REGISTRY_URL") {
        let trimmed = override_url.trim();
        if !trimmed.is_empty() {
            let rendered = if trimmed.contains("{name}") {
                trimmed.replace("{name}", &encoded_name)
            } else {
                format!("{}/{encoded_name}.json", trimmed.trim_end_matches('/'))
            };
            return validate_top_level_url(&rendered);
        }
    }

    let style = style
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OFFICIAL_STYLE);
    validate_item_segment(style, "components.json style")?;
    let encoded_style = urlencoding::encode(style);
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

/// Renders a registry URL template (such as `https://ui.acme.com/r/{name}.json`)
/// by substituting `{name}` with the URL-encoded item name.
pub fn expand_registry_url_template(
    template: &str,
    item_name: &str,
    extra_params: &BTreeMap<String, String>,
) -> Result<Url, LpmError> {
    validate_item_segment(item_name, "item name")?;
    let encoded_name = urlencoding::encode(item_name);
    let rendered = if template.contains("{name}") {
        template.replace("{name}", &encoded_name)
    } else {
        format!("{}/{encoded_name}.json", template.trim_end_matches('/'))
    };
    let mut url = validate_top_level_url(&rendered)?;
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

async fn fetch_json_bytes(
    initial_url: &Url,
    initial_headers: &BTreeMap<String, String>,
    allowed_loopback_origin: Option<&UrlOrigin>,
    allow_any_loopback_http: bool,
    max_bytes: usize,
) -> Result<(Vec<u8>, String), LpmError> {
    validate_url_syntax(
        initial_url,
        allowed_loopback_origin,
        allow_any_loopback_http,
    )?;

    let mut current_url = initial_url.clone();
    let mut chain_used_https = current_url.scheme() == "https";
    let mut send_custom_headers = true;

    for hop in 0..=MAX_REDIRECTS {
        let redacted = redact_url_for_storage(&current_url);
        let validated_addrs = resolve_and_validate_addrs(
            &current_url,
            allowed_loopback_origin,
            allow_any_loopback_http && hop == 0,
        )
        .await?;

        let host = current_url.host_str().ok_or_else(|| {
            LpmError::SourcePackage(format!("shadcn URL is missing a host: '{redacted}'"))
        })?;
        let mut client_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .resolve_to_addrs(host, &validated_addrs);
        if UrlOrigin::from_url(&current_url).is_some_and(|o| o.is_loopback_http()) {
            client_builder = client_builder.no_proxy();
        }
        let http = client_builder.build().map_err(|error| {
            LpmError::Network(format!("failed to initialize HTTP client: {error}"))
        })?;

        let mut header_map = HeaderMap::new();
        header_map.insert(ACCEPT, HeaderValue::from_static("application/json"));
        header_map.insert(
            USER_AGENT,
            HeaderValue::from_static(concat!("lpm/", env!("CARGO_PKG_VERSION"))),
        );
        if send_custom_headers {
            for (name, value) in initial_headers {
                let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    LpmError::SourcePackage(format!(
                        "invalid HTTP header name '{}' in components.json registry config",
                        lpm_common::sanitize_terminal_inline(name)
                    ))
                })?;
                let header_value = HeaderValue::from_str(value).map_err(|_| {
                    LpmError::SourcePackage(format!(
                        "invalid HTTP header value for '{}' in components.json registry config",
                        lpm_common::sanitize_terminal_inline(name)
                    ))
                })?;
                header_map.insert(header_name, header_value);
            }
        }

        let mut response = http
            .get(current_url.clone())
            .headers(header_map)
            .send()
            .await
            .map_err(|error| {
                LpmError::Network(format!(
                    "failed to fetch shadcn registry URL '{redacted}': {}",
                    lpm_http::redact_urls_in_text(&error.to_string())
                ))
            })?;

        let status = response.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECTS {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry request exceeded {MAX_REDIRECTS} redirects at '{redacted}'"
                )));
            }
            let Some(location) = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry redirect from '{redacted}' is missing a valid Location header"
                )));
            };
            let mut next_url = current_url.join(location).map_err(|_| {
                LpmError::SourcePackage(format!(
                    "invalid redirect target from shadcn registry '{redacted}'"
                ))
            })?;
            if chain_used_https && next_url.scheme() != "https" {
                return Err(LpmError::SourcePackage(format!(
                    "refusing HTTPS-to-HTTP redirect from '{redacted}' to '{}'",
                    redact_url_for_storage(&next_url)
                )));
            }
            validate_url_syntax(&next_url, allowed_loopback_origin, false)?;
            // Never forward auth headers or custom query parameters across redirects.
            let _ = next_url.set_username("");
            let _ = next_url.set_password(None);
            send_custom_headers = false;
            let _ = AUTHORIZATION; // explicitly excluded when send_custom_headers is false
            chain_used_https |= next_url.scheme() == "https";
            current_url = next_url;
            continue;
        }

        if !status.is_success() {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry returned HTTP {} for '{redacted}'",
                status.as_u16()
            )));
        }

        if let Some(content_length) = response.content_length()
            && content_length as usize > max_bytes
        {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry response from '{redacted}' exceeds the {} byte size limit",
                max_bytes
            )));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            LpmError::Network(format!(
                "failed reading shadcn registry response from '{redacted}': {}",
                lpm_http::redact_urls_in_text(&error.to_string())
            ))
        })? {
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry response from '{redacted}' exceeds the {} byte size limit",
                    max_bytes
                )));
            }
            body.extend_from_slice(&chunk);
        }

        return Ok((body, redacted));
    }

    unreachable!("redirect loop terminates on MAX_REDIRECTS")
}

async fn resolve_and_validate_addrs(
    url: &Url,
    allowed_loopback_origin: Option<&UrlOrigin>,
    allow_any_loopback_http: bool,
) -> Result<Vec<SocketAddr>, LpmError> {
    let redacted = redact_url_for_storage(url);
    let host = url.host_str().ok_or_else(|| {
        LpmError::SourcePackage(format!(
            "shadcn registry URL is missing a host: '{redacted}'"
        ))
    })?;
    let port = url.port_or_known_default().ok_or_else(|| {
        LpmError::SourcePackage(format!(
            "shadcn registry URL has no valid port: '{redacted}'"
        ))
    })?;
    let origin = UrlOrigin::from_url(url).ok_or_else(|| {
        LpmError::SourcePackage(format!("invalid shadcn registry URL origin: '{redacted}'"))
    })?;
    let loopback_allowed = if url.scheme() == "http" {
        if allow_any_loopback_http {
            is_explicit_loopback_hostname(&origin.host)
        } else {
            allowed_loopback_origin
                .is_some_and(|allowed| allowed == &origin && allowed.is_loopback_http())
        }
    } else {
        false
    };

    let addrs: Vec<SocketAddr> = if let Ok(ip) = parse_host_ip(host) {
        vec![SocketAddr::new(ip, port)]
    } else {
        let resolved = tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| {
                LpmError::Network(format!(
                    "failed to resolve shadcn registry host for '{redacted}': {error}"
                ))
            })?;
        resolved.collect()
    };

    if addrs.is_empty() {
        return Err(LpmError::Network(format!(
            "DNS resolution returned no addresses for '{redacted}'"
        )));
    }

    for addr in &addrs {
        let ip = addr.ip();
        if loopback_allowed {
            let is_loopback = match ip {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => {
                    v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                }
            };
            if !is_loopback {
                return Err(LpmError::SourcePackage(format!(
                    "refusing local HTTP shadcn registry URL '{redacted}' resolving to non-loopback address"
                )));
            }
        } else if !is_globally_routable_ip(ip) {
            return Err(LpmError::SourcePackage(format!(
                "refusing shadcn registry request to private or non-global address for '{redacted}'"
            )));
        }
    }

    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_loopback_link_local_and_mapped_ips() {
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
            "64:ff9b::169.254.169.254",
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
    fn redact_url_strips_query_fragment_and_userinfo() {
        let url = Url::parse("https://ui.acme.com/r/button.json?token=secret123&v=2#frag").unwrap();
        assert_eq!(
            redact_url_for_storage(&url),
            "https://ui.acme.com/r/button.json"
        );
    }

    #[tokio::test]
    async fn redirect_strips_authorization_header() {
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

        let start = Url::parse(&format!("{}/r/start.json", server.uri())).unwrap();
        let origin = UrlOrigin::from_url(&start).unwrap();
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer top-secret".to_string());

        let (item, _, _) = fetch_registry_item(&start, &headers, Some(&origin), true)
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
    }
}
