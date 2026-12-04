//! Following a lookup's redirect to the cache's download host, without the token and only to public addresses.

use super::*;

pub(super) const MAX_ARTIFACT_REDIRECTS: usize = 5;

pub(super) fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

pub(super) fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_benchmarking = octets[0] == 198 && (octets[1] & 0xfe) == 18;
    let is_reserved = octets[0] >= 240;
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_this_network
        || is_cgnat
        || is_ietf_protocol
        || is_benchmarking
        || is_reserved)
}

pub(super) fn is_public_ipv6(ip: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let segments = ip.segments();
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_ipv4_compatible = segments[..6] == [0; 6];
    let is_nat64_well_known =
        segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0; 4];
    if is_nat64_well_known {
        let v4 = std::net::Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        );
        return is_public_ipv4(v4);
    }
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_documentation
        || is_ipv4_compatible)
}

pub(super) fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_public_ipv4(v4),
        std::net::IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

pub(super) fn same_redirect_host(lookup_url: &reqwest::Url, target: &reqwest::Url) -> bool {
    match (lookup_url.host_str(), target.host_str()) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        _ => false,
    }
}

pub(super) fn is_localhost_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("localhost"))
}

pub(super) fn allow_redirect_ip(
    lookup_url: &reqwest::Url,
    target: &reqwest::Url,
    ip: std::net::IpAddr,
) -> bool {
    if is_public_ip(ip) || same_redirect_host(lookup_url, target) {
        return true;
    }
    lookup_url.host().is_some_and(is_loopback_host) && ip.is_loopback()
}

/// Fetches an artifact a lookup was redirected to, without the token: the
/// location is a short-lived URL on the cache's download host, which the
/// redirect's own headers vouch for, and a redirect from HTTPS may not lead
/// to plain HTTP or internal/private network addresses. Returns None for an
/// artifact the host no longer serves, a miss. The URL carries the download's
/// credential, so its errors leave it out.
pub(super) async fn fetch_redirected_artifact(
    lookup_url: &reqwest::Url,
    redirect: &reqwest::Response,
    idle: Duration,
) -> Result<Option<reqwest::Response>, RemoteCacheRequestError> {
    let mut current_url = lookup_url.clone();
    let mut next_location = redirect
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);

    for _ in 0..MAX_ARTIFACT_REDIRECTS {
        let target = redirect_target(lookup_url, &current_url, next_location.as_deref())
            .map_err(RemoteCacheRequestError::Message)?;
        let response =
            tokio::time::timeout(idle, send_redirected_artifact_hop(lookup_url, &target))
                .await
                .map_err(|_| no_answer("remote cache download failed", idle))??;
        // The download host's refusals aren't the cache server's: a 403 there
        // is the URL's, which may have expired, not the token's.
        match response.status() {
            StatusCode::OK => return Ok(Some(response)),
            StatusCode::NOT_FOUND => return Ok(None),
            status if is_redirect_status(status) => {
                next_location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .map(ToOwned::to_owned);
                current_url = target;
            }
            status => {
                return Err(RemoteCacheRequestError::Message(format!(
                    "remote cache download returned HTTP {}; continuing without it",
                    status.as_u16()
                )));
            }
        }
    }

    Err(RemoteCacheRequestError::Message(
        "remote cache download exceeded redirect limit; continuing without it".into(),
    ))
}

pub(super) const REDIRECT_HOP_CLIENT_POOL_CAPACITY: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RedirectHopClientKey {
    pub(super) domain: String,
    pub(super) port: u16,
    pub(super) addrs: Vec<std::net::SocketAddr>,
}

impl RedirectHopClientKey {
    pub(super) fn new(domain: &str, port: u16, resolved: &[std::net::SocketAddr]) -> Self {
        let mut addrs = resolved.to_vec();
        addrs.sort_unstable();
        addrs.dedup();
        Self {
            domain: domain.to_ascii_lowercase(),
            port,
            addrs,
        }
    }
}

pub(super) struct RedirectHopClientPool<T> {
    pub(super) entries: VecDeque<(RedirectHopClientKey, T)>,
    pub(super) capacity: usize,
}

impl<T: Clone> RedirectHopClientPool<T> {
    const fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity,
        }
    }

    pub(super) fn get(&mut self, key: &RedirectHopClientKey) -> Option<T> {
        let index = self.entries.iter().position(|(cached, _)| cached == key)?;
        let entry = self.entries.remove(index)?;
        let value = entry.1.clone();
        self.entries.push_back(entry);
        Some(value)
    }

    pub(super) fn insert_or_get(&mut self, key: RedirectHopClientKey, value: T) -> T {
        if let Some(existing) = self.get(&key) {
            return existing;
        }
        if self.capacity > 0 {
            if self.entries.len() >= self.capacity {
                self.entries.pop_front();
            }
            self.entries.push_back((key, value.clone()));
        }
        value
    }
}

pub(super) static REDIRECT_HOP_CLIENTS: Mutex<RedirectHopClientPool<Client>> = Mutex::new(
    RedirectHopClientPool::new(REDIRECT_HOP_CLIENT_POOL_CAPACITY),
);

pub(super) fn redirect_hop_client(
    domain: &str,
    port: u16,
    resolved: &[std::net::SocketAddr],
) -> Result<Client, RemoteCacheRequestError> {
    let key = RedirectHopClientKey::new(domain, port, resolved);
    if let Some(cached) = REDIRECT_HOP_CLIENTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return Ok(cached);
    }

    // Pin the validated addresses onto the pooled hop client so DNS cannot
    // rebind between validation and connect while still reusing TLS and TCP pools.
    let hop_client = lpm_http::client_builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .connect_timeout(REMOTE_CACHE_CONNECT_TIMEOUT)
        .resolve_to_addrs(&key.domain, &key.addrs)
        .build()
        .map_err(|e| {
            RemoteCacheRequestError::Message(format!(
                "failed to initialize remote cache HTTP client: {e}"
            ))
        })?;

    Ok(REDIRECT_HOP_CLIENTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert_or_get(key, hop_client))
}

pub(super) async fn send_redirected_artifact_hop(
    lookup_url: &reqwest::Url,
    target: &reqwest::Url,
) -> Result<reqwest::Response, RemoteCacheRequestError> {
    let request = match target.host() {
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => http_client()
            .map_err(RemoteCacheRequestError::Message)?
            .get(target.clone()),
        Some(url::Host::Domain(domain)) => {
            let port = target.port_or_known_default().ok_or_else(|| {
                RemoteCacheRequestError::Message(
                    "remote cache redirect has no port; treating it as a miss".into(),
                )
            })?;
            let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|error| {
                    RemoteCacheRequestError::Unreachable(format!(
                        "remote cache download host resolution failed: {error}"
                    ))
                })?
                .collect();
            if resolved.is_empty() {
                return Err(RemoteCacheRequestError::Unreachable(
                    "remote cache download host resolved to no addresses".into(),
                ));
            }
            if resolved
                .iter()
                .any(|addr| !allow_redirect_ip(lookup_url, target, addr.ip()))
            {
                return Err(RemoteCacheRequestError::Message(
                    "remote cache redirect resolves to a disallowed internal address; treating it as a miss"
                        .into(),
                ));
            }
            let hop_client = redirect_hop_client(domain, port, &resolved)?;
            hop_client.get(target.clone())
        }
        None => {
            return Err(RemoteCacheRequestError::Message(
                "remote cache redirect has no host; treating it as a miss".into(),
            ));
        }
    };

    request
        .header(ACCEPT_ENCODING, STORED_ENCODING)
        .send()
        .await
        .map_err(|error| {
            RemoteCacheRequestError::from_send("remote cache download failed", &error.without_url())
        })
}

/// Where a lookup's redirect leads: its location, resolved against the
/// current hop URL, which may not leave HTTPS, carry embedded credentials, or
/// target disallowed internal/loopback/private addresses.
pub(super) fn redirect_target(
    lookup_url: &reqwest::Url,
    current_url: &reqwest::Url,
    location: Option<&str>,
) -> Result<reqwest::Url, String> {
    let location =
        location.ok_or("remote cache redirect has no location; treating it as a miss")?;
    let target = current_url
        .join(location)
        .map_err(|e| format!("remote cache redirect has an invalid location: {e}"))?;
    if !matches!(target.scheme(), "http" | "https") {
        return Err(
            "remote cache redirect uses an unsupported scheme; treating it as a miss".into(),
        );
    }
    if !target.username().is_empty() || target.password().is_some() {
        return Err(
            "remote cache redirect contains embedded URL credentials; treating it as a miss".into(),
        );
    }
    if (lookup_url.scheme() == "https" || current_url.scheme() == "https")
        && target.scheme() != "https"
    {
        return Err("remote cache redirect leaves HTTPS; treating it as a miss".into());
    }
    match target.host() {
        Some(url::Host::Ipv4(v4)) => {
            if !allow_redirect_ip(lookup_url, &target, std::net::IpAddr::V4(v4)) {
                return Err(
                    "remote cache redirect targets a disallowed internal address; treating it as a miss"
                        .into(),
                );
            }
        }
        Some(url::Host::Ipv6(v6)) => {
            if !allow_redirect_ip(lookup_url, &target, std::net::IpAddr::V6(v6)) {
                return Err(
                    "remote cache redirect targets a disallowed internal address; treating it as a miss"
                        .into(),
                );
            }
        }
        Some(url::Host::Domain(domain)) => {
            if is_localhost_domain(domain)
                && !same_redirect_host(lookup_url, &target)
                && !lookup_url.host().is_some_and(is_loopback_host)
            {
                return Err(
                    "remote cache redirect targets a disallowed loopback host; treating it as a miss"
                        .into(),
                );
            }
        }
        None => {
            return Err("remote cache redirect has no host; treating it as a miss".into());
        }
    }
    Ok(target)
}

pub(super) fn is_loopback_host(host: url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => domain == "localhost",
        url::Host::Ipv4(address) => address == std::net::Ipv4Addr::LOCALHOST,
        url::Host::Ipv6(address) => address == std::net::Ipv6Addr::LOCALHOST,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirect_resolves_against_the_lookup_and_may_not_leave_https() {
        let lookup = reqwest::Url::parse("https://lpm.dev/v8/artifacts/abc?slug=acme").unwrap();

        assert_eq!(
            redirect_target(&lookup, &lookup, Some("/storage/abc"))
                .unwrap()
                .as_str(),
            "https://lpm.dev/storage/abc"
        );
        assert_eq!(
            redirect_target(&lookup, &lookup, Some("https://storage.example/abc?sig=1"))
                .unwrap()
                .as_str(),
            "https://storage.example/abc?sig=1"
        );
        assert!(
            redirect_target(&lookup, &lookup, Some("http://storage.example/abc"))
                .unwrap_err()
                .contains("leaves HTTPS")
        );
        assert!(
            redirect_target(&lookup, &lookup, None)
                .unwrap_err()
                .contains("no location")
        );
        let plain = reqwest::Url::parse("http://127.0.0.1:3000/v8/artifacts/abc").unwrap();
        assert!(redirect_target(&plain, &plain, Some("http://127.0.0.1:3000/storage/abc")).is_ok());
    }

    #[test]
    fn redirect_target_rejects_userinfo_and_non_http_schemes() {
        let lookup = reqwest::Url::parse("https://cache.example/v8/artifacts/abc").unwrap();
        assert!(
            redirect_target(
                &lookup,
                &lookup,
                Some("https://user:secret@cdn.example/blob.tar.zst")
            )
            .is_err()
        );
        assert!(redirect_target(&lookup, &lookup, Some("file:///etc/passwd")).is_err());
        assert!(
            redirect_target(
                &lookup,
                &lookup,
                Some("https://cdn.example/blob.tar.zst?sig=ok")
            )
            .is_ok()
        );
    }

    #[test]
    fn remote_cache_redirect_rejects_loopback_private_and_link_local_targets() {
        let lookup = reqwest::Url::parse("https://cache.example/v8/artifacts/abc").unwrap();
        for blocked in [
            "https://127.0.0.1/secret",
            "https://127.0.0.1:8080/secret",
            "https://localhost/secret",
            "https://sub.localhost/secret",
            "https://[::1]/secret",
            "https://[::ffff:127.0.0.1]/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.1/internal",
            "https://192.168.1.1/internal",
            "https://100.64.0.1/cgnat",
            "https://[fc00::1]/ula",
            "https://[fe80::1]/link-local",
        ] {
            assert!(
                redirect_target(&lookup, &lookup, Some(blocked)).is_err(),
                "expected internal redirect target to be rejected: {blocked}"
            );
        }

        // Loopback cache lookups may redirect to loopback download mocks,
        // but still must not reach link-local or RFC1918 addresses.
        let loopback_lookup =
            reqwest::Url::parse("http://127.0.0.1:3000/v8/artifacts/abc").unwrap();
        assert!(
            redirect_target(
                &loopback_lookup,
                &loopback_lookup,
                Some("http://127.0.0.1:4000/blob")
            )
            .is_ok()
        );
        for blocked in [
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://192.168.1.1/internal",
        ] {
            assert!(
                redirect_target(&loopback_lookup, &loopback_lookup, Some(blocked)).is_err(),
                "loopback cache must still reject non-loopback internal target: {blocked}"
            );
        }

        // A second hop from an HTTPS target back to plain HTTP must also fail.
        let hop1 = reqwest::Url::parse("https://cdn.example/hop1").unwrap();
        assert!(redirect_target(&loopback_lookup, &hop1, Some("http://cdn.example/hop2")).is_err());
    }

    #[tokio::test]
    async fn fetch_redirected_artifact_rejects_second_hop_to_internal_address() {
        let lookup_server = wiremock::MockServer::start().await;
        let hop_server = wiremock::MockServer::start().await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/v8/artifacts/deadbeef"))
            .respond_with(
                wiremock::ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/hop1", hop_server.uri())),
            )
            .expect(1)
            .mount(&lookup_server)
            .await;

        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/hop1"))
            .respond_with(
                wiremock::ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .expect(1)
            .mount(&hop_server)
            .await;

        let lookup_url =
            reqwest::Url::parse(&format!("{}/v8/artifacts/deadbeef", lookup_server.uri())).unwrap();
        let initial = lookup_client()
            .unwrap()
            .get(lookup_url.clone())
            .send()
            .await
            .unwrap();
        let err = match fetch_redirected_artifact(&lookup_url, &initial, REMOTE_CACHE_IDLE_TIMEOUT)
            .await
        {
            Ok(_) => panic!("second hop to metadata IP must fail"),
            Err(err) => err,
        };
        let message = err.into_message("unauthorized");
        assert!(
            message.contains("disallowed internal address"),
            "unexpected error: {message}"
        );
        lookup_server.verify().await;
        hop_server.verify().await;
    }

    #[test]
    fn redirect_hop_client_pool_reuses_same_validated_addrs_and_isolates_ip_changes() {
        let mut pool = RedirectHopClientPool::new(2);
        let addr_a: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
        let addr_b: std::net::SocketAddr = "93.184.216.35:443".parse().unwrap();
        let addr_c: std::net::SocketAddr = "198.51.100.10:443".parse().unwrap();

        let key_order_1 = RedirectHopClientKey::new("CDN.Example", 443, &[addr_b, addr_a, addr_b]);
        let key_order_2 = RedirectHopClientKey::new("cdn.example", 443, &[addr_a, addr_b]);
        assert_eq!(key_order_1, key_order_2);

        assert_eq!(pool.insert_or_get(key_order_1, "client-1"), "client-1");
        assert_eq!(pool.get(&key_order_2), Some("client-1"));

        // Different resolved IP set must miss rather than reuse the old pinned client.
        let key_rebound = RedirectHopClientKey::new("cdn.example", 443, &[addr_c]);
        assert_eq!(pool.get(&key_rebound), None);
        assert_eq!(
            pool.insert_or_get(key_rebound.clone(), "client-2"),
            "client-2"
        );

        // Touching key_order_2 makes key_rebound the least-recently-used entry.
        assert_eq!(pool.get(&key_order_2), Some("client-1"));
        let key_third = RedirectHopClientKey::new("other.example", 443, &[addr_a]);
        assert_eq!(
            pool.insert_or_get(key_third.clone(), "client-3"),
            "client-3"
        );
        assert_eq!(pool.get(&key_rebound), None);
        assert_eq!(pool.get(&key_order_2), Some("client-1"));
        assert_eq!(pool.get(&key_third), Some("client-3"));
    }

    #[test]
    fn redirect_hop_client_builds_and_reuses_pinned_reqwest_client() {
        let addr: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
        let first = redirect_hop_client("artifacts.example.test", 443, &[addr])
            .unwrap_or_else(|err| panic!("unexpected error: {}", err.into_message("auth")));
        let second = redirect_hop_client("ARTIFACTS.EXAMPLE.TEST", 443, &[addr, addr])
            .unwrap_or_else(|err| panic!("unexpected error: {}", err.into_message("auth")));
        // Both calls succeed and share the validated pinned client entry.
        let _ = (first, second);
    }
}
