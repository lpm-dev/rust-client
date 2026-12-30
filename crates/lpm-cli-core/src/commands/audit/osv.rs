use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::PathBuf;
#[cfg(not(test))]
use std::sync::OnceLock;

use futures::{StreamExt, stream};
use hmac::{Hmac, KeyInit as _, Mac as _};
use lpm_common::LpmError;
use lpm_semver::Version;
use rand::RngExt as _;
use sha2::{Digest as _, Sha256};

use super::cache as audit_cache;
use super::discovery::DiscoveredPackage;
use super::policy::severity_level;

type HmacSha256 = Hmac<Sha256>;

/// Outcome of an OSV scan.
///
/// `degraded_reason` is `Some(_)` when the advisory scan did not complete.
pub(super) struct OsvScanOutcome {
    pub(super) vulns: Vec<OsvVulnerability>,
    pub(super) degraded_reason: Option<String>,
}

/// Query OSV for all non-@lpm.dev packages, deduplicating by (name, version).
pub(super) async fn run_osv_scan(
    packages: &[DiscoveredPackage],
    json_output: bool,
) -> OsvScanOutcome {
    run_osv_queries(collect_osv_queries(packages), json_output).await
}

pub(super) fn collect_osv_queries(packages: &[DiscoveredPackage]) -> Vec<(String, String)> {
    let mut osv_queries: Vec<(String, String)> = Vec::with_capacity(packages.len());
    let mut seen = HashSet::with_capacity(packages.len());

    for pkg in packages {
        // Skip @lpm.dev packages — they get vuln data from registry metadata
        if pkg.name.starts_with("@lpm.dev/") {
            continue;
        }

        // We intentionally do NOT skip packages based on resolved URL.
        // Even packages resolved from a corporate proxy (Verdaccio, Artifactory,
        // or the LPM registry worker) are typically mirrors of public npm packages.
        // Skipping them based on URL silently removes OSV coverage. OSV returns
        // empty for unknown packages, so there's no false-positive risk for
        // querying a public name that was resolved from a proxy.

        if seen.insert((pkg.name.as_str(), pkg.version.as_str())) {
            osv_queries.push((pkg.name.clone(), pkg.version.clone()));
        }
    }

    osv_queries
}

pub(super) async fn run_osv_queries(
    osv_queries: Vec<(String, String)>,
    json_output: bool,
) -> OsvScanOutcome {
    if osv_queries.is_empty() {
        return OsvScanOutcome {
            vulns: Vec::new(),
            degraded_reason: None,
        };
    }

    let vulns = match query_osv_batch_with_warnings(&osv_queries, !json_output).await {
        Ok(v) => v,
        Err(e) => {
            let reason = e.to_string();
            // Promote to `warn` (was `debug`) so a degraded audit
            // never hides in default tracing output. The human renderer
            // prints the warning once; the JSON envelope carries the
            // structured `osv_degraded` field for machine consumption.
            if !json_output {
                tracing::warn!("OSV query failed: {reason}");
            }
            return OsvScanOutcome {
                vulns: Vec::new(),
                degraded_reason: Some(reason),
            };
        }
    };

    OsvScanOutcome {
        vulns,
        degraded_reason: None,
    }
}

// ─── OSV.dev integration ────────────────────────────────────────────────────

#[derive(Debug, serde::Deserialize)]
struct OsvBatchResponse {
    results: Vec<OsvQueryResult>,
}

#[derive(serde::Serialize)]
struct OsvBatchRequest<'a> {
    queries: Vec<OsvQuery<'a>>,
}

#[derive(serde::Serialize)]
struct OsvQuery<'a> {
    package: OsvQueryPackage<'a>,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<&'a str>,
}

#[derive(serde::Serialize)]
struct OsvQueryPackage<'a> {
    name: &'a str,
    ecosystem: &'static str,
}

#[derive(Debug, serde::Deserialize)]
struct OsvQueryResult {
    #[serde(default)]
    pub(super) vulns: Vec<OsvVuln>,
    #[serde(default)]
    next_page_token: Option<String>,
}

fn deserialize_lenient_string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .filter_map(|item| match item {
                serde_json::Value::String(s) => Some(s),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OsvVuln {
    pub(super) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) modified: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_string_vec")]
    pub(super) aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) summary: Option<String>,
    #[serde(default)]
    pub(super) severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    database_specific: OsvDatabaseSpecific,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct OsvDatabaseSpecific {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OsvSeverityEntry {
    #[serde(rename = "type")]
    severity_type: String,
    score: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OsvAffected {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvAffectedRange>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OsvAffectedPackage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ecosystem: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OsvAffectedRange {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    range_type: Option<String>,
    #[serde(default)]
    events: Vec<OsvAffectedEvent>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OsvAffectedEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    introduced: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_affected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct OsvVulnerability {
    pub(super) package: String,
    pub(super) version: String,
    pub(super) id: String,
    pub(super) aliases: Vec<String>,
    pub(super) summary: String,
    pub(super) severity: String,
    affected: Vec<OsvAffected>,
}

impl OsvVulnerability {
    /// An advisory with no affected ranges, for tests that only need its
    /// identity.
    #[cfg(test)]
    pub(super) fn for_test(package: &str, version: &str, id: &str) -> Self {
        Self {
            package: package.to_string(),
            version: version.to_string(),
            id: id.to_string(),
            aliases: Vec::new(),
            summary: String::new(),
            severity: "high".to_string(),
            affected: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn with_aliases(mut self, aliases: Vec<String>) -> Self {
        self.aliases = aliases;
        self
    }

    /// The advisory affecting every version of its package before `fixed`.
    #[cfg(test)]
    pub(super) fn fixed_in(mut self, fixed: &str) -> Self {
        self.affected = vec![
            serde_json::from_value(serde_json::json!({
                "package": { "name": self.package, "ecosystem": "npm" },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{ "introduced": "0" }, { "fixed": fixed }]
                }]
            }))
            .expect("an OSV affected entry"),
        ];
        self
    }

    pub(super) fn affects_version(&self, version: &str) -> Result<bool, String> {
        evaluate_affected_ranges(&self.affected, &self.package, version)?.ok_or_else(|| {
            format!(
                "OSV advisory {} does not publish evaluable npm affected ranges",
                self.id
            )
        })
    }
}

const OSV_URL_DEFAULT: &str = "https://api.osv.dev/v1/querybatch";
const OSV_MAX_QUERIES_PER_REQUEST: usize = 1000;
const OSV_BATCH_REQUEST_CONCURRENCY: usize = 4;
const OSV_PARALLEL_SPLIT_MIN_QUERIES: usize = 64;
const OSV_HYDRATION_CONCURRENCY: usize = 64;
const OSV_MAX_PAGINATION_ROUNDS: usize = 16;
const OSV_BATCH_RESPONSE_MAX_BYTES: usize = 32 * 1024 * 1024;
const OSV_ADVISORY_RESPONSE_MAX_BYTES: usize = 4 * 1024 * 1024;
const OSV_ADVISORY_CACHE_DOMAIN: &[u8] = b"lpm-osv-advisory-v1\0";

#[derive(serde::Serialize, serde::Deserialize)]
struct SignedOsvAdvisoryCacheEntry {
    signature: String,
    payload: Box<serde_json::value::RawValue>,
}

fn warm_osv_http_client() -> Result<reqwest::Client, LpmError> {
    #[cfg(test)]
    {
        lpm_http::client_builder()
            .build()
            .map_err(|error| LpmError::Network(format!("OSV client build failed: {error}")))
    }
    #[cfg(not(test))]
    {
        static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
        CLIENT
            .get_or_init(|| {
                lpm_http::client_builder()
                    .build()
                    .map_err(|error| error.to_string())
            })
            .clone()
            .map_err(|error| LpmError::Network(format!("OSV client build failed: {error}")))
    }
}

/// Truncate an RFC 3339 timestamp to whole microseconds since the Unix epoch.
/// OSV `/v1/querybatch` truncates `modified` to microsecond precision while
/// `/v1/vulns/<id>` can return nanosecond precision; comparing at microsecond
/// granularity avoids false cache misses without losing freshness ordering.
fn parse_modified_micros(raw: &str) -> Option<i64> {
    let ts: jiff::Timestamp = raw.trim().parse().ok()?;
    let secs = ts.as_second().checked_mul(1_000_000)?;
    let micros = i64::from(ts.subsec_nanosecond().div_euclid(1_000));
    secs.checked_add(micros)
}

fn osv_origin_key(osv_url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(osv_url).ok()?;
    Some(parsed.origin().ascii_serialization())
}

fn osv_advisory_cache_dir(origin: &str) -> Option<PathBuf> {
    #[cfg(test)]
    std::env::var_os("LPM_HOME")?;
    let root = lpm_common::LpmRoot::from_env().ok()?;
    let origin_hash = hex::encode(Sha256::digest(origin.as_bytes()));
    Some(
        root.cache_metadata()
            .join("osv")
            .join("v1")
            .join(origin_hash),
    )
}

/// Deterministically hash every advisory ID so Windows reserved device names
/// (`CON`, `NUL`, etc.) and case-folding collisions on APFS/NTFS are impossible.
fn osv_advisory_cache_filename(id: &str) -> String {
    format!("sha256-{}.json", hex::encode(Sha256::digest(id.as_bytes())))
}

fn compute_osv_cache_mac(secret: &[u8], origin: &str, id: &str, payload: &str) -> Option<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(OSV_ADVISORY_CACHE_DOMAIN);
    mac.update(origin.as_bytes());
    mac.update(b"\0");
    mac.update(id.as_bytes());
    mac.update(b"\0");
    mac.update(payload.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Some(out)
}

struct OsvAdvisoryDiskCache {
    origin: String,
    dir: PathBuf,
    read_secret: Option<Vec<u8>>,
}

impl OsvAdvisoryDiskCache {
    fn open(osv_url: &str) -> Option<Self> {
        let origin = osv_origin_key(osv_url)?;
        let dir = osv_advisory_cache_dir(&origin)?;
        let read_secret = audit_cache::read_audit_cache_secret();
        Some(Self {
            origin,
            dir,
            read_secret,
        })
    }

    fn path_for(&self, id: &str) -> PathBuf {
        self.dir.join(osv_advisory_cache_filename(id))
    }

    fn read_if_fresh(&self, id: &str, required_modified_micros: i64) -> Option<OsvVuln> {
        let secret = self.read_secret.as_deref()?;
        let path = self.path_for(id);
        let file = audit_cache::open_cache_file_nofollow(&path).ok()?;
        let len = file.metadata().ok()?.len();
        if len == 0 || len > OSV_ADVISORY_RESPONSE_MAX_BYTES as u64 {
            return None;
        }
        let mut raw = Vec::with_capacity(len as usize);
        file.take(OSV_ADVISORY_RESPONSE_MAX_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .ok()?;
        if raw.len() > OSV_ADVISORY_RESPONSE_MAX_BYTES {
            return None;
        }
        let entry: SignedOsvAdvisoryCacheEntry = serde_json::from_slice(&raw).ok()?;
        let sig_bytes = hex::decode(entry.signature.trim()).ok()?;
        let expected = compute_osv_cache_mac(secret, &self.origin, id, entry.payload.get())?;
        if sig_bytes.len() != expected.len()
            || !bool::from(subtle::ConstantTimeEq::ct_eq(
                sig_bytes.as_slice(),
                expected.as_slice(),
            ))
        {
            return None;
        }
        let vuln: OsvVuln = serde_json::from_str(entry.payload.get()).ok()?;
        if vuln.id != id || osv_advisory_needs_hydration(&vuln) {
            return None;
        }
        let cached_micros = parse_modified_micros(vuln.modified.as_deref()?)?;
        (cached_micros >= required_modified_micros).then_some(vuln)
    }

    fn encode_signed_entry(&self, secret: &[u8], id: &str, vuln: &OsvVuln) -> Option<Vec<u8>> {
        if vuln.id != id || osv_advisory_needs_hydration(vuln) {
            return None;
        }
        let payload_json = serde_json::to_string(vuln).ok()?;
        let payload = serde_json::value::RawValue::from_string(payload_json).ok()?;
        let tag = compute_osv_cache_mac(secret, &self.origin, id, payload.get())?;
        let entry = SignedOsvAdvisoryCacheEntry {
            signature: hex::encode(tag),
            payload,
        };
        let bytes = serde_json::to_vec(&entry).ok()?;
        // Enforce the exact same envelope cap on write as on read so valid
        // advisories are never written and then permanently rejected on readback.
        (bytes.len() <= OSV_ADVISORY_RESPONSE_MAX_BYTES).then_some(bytes)
    }

    fn write_entry(&self, secret: &[u8], id: &str, vuln: &OsvVuln) {
        let Some(bytes) = self.encode_signed_entry(secret, id, vuln) else {
            return;
        };
        if let Err(error) = std::fs::create_dir_all(&self.dir) {
            tracing::debug!("ignoring OSV advisory cache dir error: {error}");
            return;
        }
        let path = self.path_for(id);
        if let Err(error) = lpm_common::write_file_atomic(&path, &bytes) {
            tracing::debug!("ignoring OSV advisory cache write error: {error}");
        }
    }
}

fn osv_batch_chunk_size(total_queries: usize) -> usize {
    if total_queries < OSV_PARALLEL_SPLIT_MIN_QUERIES {
        OSV_MAX_QUERIES_PER_REQUEST
    } else {
        total_queries
            .div_ceil(OSV_BATCH_REQUEST_CONCURRENCY)
            .clamp(1, OSV_MAX_QUERIES_PER_REQUEST)
    }
}

fn should_retry_osv_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

fn is_immediate_connect_or_dns_failure(error: &reqwest::Error) -> bool {
    if lpm_http::is_permanent_tls_failure(error) || lpm_http::is_https_downgrade(error) {
        return true;
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(io_err) = err.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::AddrNotAvailable
                    | std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
            )
        {
            return true;
        }
        let msg = err.to_string().to_ascii_lowercase();
        if msg.contains("dns error")
            || msg.contains("failed to lookup address")
            || msg.contains("nodename nor servname")
            || msg.contains("temporary failure in name resolution")
            || msg.contains("name or service not known")
            || msg.contains("no such host")
        {
            return true;
        }
        current = err.source();
    }
    false
}

fn should_retry_osv_batch_error(error: &reqwest::Error) -> bool {
    error.is_connect() && !is_immediate_connect_or_dns_failure(error)
}

fn should_retry_osv_advisory_error(error: &reqwest::Error) -> bool {
    if is_immediate_connect_or_dns_failure(error) {
        return false;
    }
    error.is_timeout() || error.is_connect()
}

fn retry_jitter_duration() -> std::time::Duration {
    let ms: u64 = rand::rng().random_range(40..=140);
    std::time::Duration::from_millis(ms)
}

/// Resolve the OSV endpoint, honouring `LPM_OSV_URL` overrides only
/// when the scheme/host combination matches the same gating contract as
/// the self-update release probe (`release_lookup::resolve_release_url`):
/// HTTPS is always accepted; plain HTTP is accepted only when the host
/// is a loopback address so workflow tests can target a localhost mock
/// overrides both emit `warn` so operator logs surface unexpected
/// redirects of the advisory feed.
fn resolve_osv_url(emit_warnings: bool) -> String {
    let raw = match std::env::var("LPM_OSV_URL").ok().filter(|s| !s.is_empty()) {
        Some(v) => v,
        None => return OSV_URL_DEFAULT.to_string(),
    };
    let safe_url = crate::install_ui::safe_url_origin(&raw);
    if osv_override_is_accepted(&raw) {
        if emit_warnings {
            tracing::warn!(
                override_url = %safe_url,
                "LPM_OSV_URL override honoured — confirm this is expected",
            );
        }
        return raw;
    }
    if emit_warnings {
        tracing::warn!(
            override_url = %safe_url,
            "rejecting LPM_OSV_URL override: plain HTTP non-loopback URL or unsupported scheme; \
             falling back to default — set the override to an https:// URL to use a private mirror",
        );
    }
    OSV_URL_DEFAULT.to_string()
}

/// Accept an override URL if it's HTTPS (any host) or HTTP pointed at
/// a loopback address. Mirrors `release_lookup::accept_override` so the
/// two env-driven advisory/version endpoints share an identical
/// abuse-window posture.
pub(super) fn osv_override_is_accepted(url: &str) -> bool {
    let parsed = match reqwest::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return false,
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => parsed.host_str().is_some_and(host_is_loopback),
        _ => false,
    }
}

fn host_is_loopback(host: &str) -> bool {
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

/// Query OSV.dev for known vulnerabilities.
///
/// # Trust Model
/// OSV responses are fetched over HTTPS, which prevents passive eavesdropping
/// and basic MITM attacks. However, there is no certificate pinning or response
/// signing. A sophisticated attacker with access to a trusted CA (e.g., corporate
/// MITM proxy) could inject false "no vulnerabilities" responses.
///
/// This matches the security posture of npm audit, yarn audit, and other tools
/// that query advisory databases over HTTPS without additional verification.
///
/// Uses the batch endpoint for package queries, then hydrates sparse advisory matches.
/// Network, parsing, hydration, and incomplete-response failures are returned to the caller.
#[cfg(test)]
pub(super) async fn query_osv_batch(
    packages: &[(String, String)],
    osv_url: &str,
) -> Result<Vec<OsvVulnerability>, LpmError> {
    query_osv_batch_from_url(packages, osv_url).await
}

async fn query_osv_batch_with_warnings(
    packages: &[(String, String)],
    emit_warnings: bool,
) -> Result<Vec<OsvVulnerability>, LpmError> {
    if packages.is_empty() {
        return Ok(Vec::new());
    }

    let osv_url = resolve_osv_url(emit_warnings);
    query_osv_batch_from_url(packages, &osv_url).await
}

pub(crate) async fn query_vulnerable_versions(
    packages: &[(String, String)],
) -> Result<HashMap<String, HashSet<String>>, LpmError> {
    let mut seen = HashSet::with_capacity(packages.len());
    let mut unique = Vec::with_capacity(packages.len());
    for (name, version) in packages {
        if seen.insert((name.as_str(), version.as_str())) {
            unique.push((name.clone(), version.clone()));
        }
    }

    let vulnerabilities = query_osv_batch_with_warnings(&unique, false).await?;
    let mut versions: HashMap<String, HashSet<String>> =
        HashMap::with_capacity(vulnerabilities.len());
    for vulnerability in vulnerabilities {
        versions
            .entry(vulnerability.package)
            .or_default()
            .insert(vulnerability.version);
    }
    Ok(versions)
}

async fn query_osv_batch_from_url(
    packages: &[(String, String)],
    osv_url: &str,
) -> Result<Vec<OsvVulnerability>, LpmError> {
    if packages.is_empty() {
        return Ok(Vec::new());
    }

    let client = warm_osv_http_client()?;

    // `/v1/querybatch` is always executed live (never cached) so offline runs
    // and newly disclosed advisories never report clean from disk state.
    let initial_items: Vec<(usize, Option<String>)> =
        (0..packages.len()).map(|index| (index, None)).collect();
    let mut query_results: Vec<Vec<OsvVuln>> = vec![Vec::new(); packages.len()];
    let mut pending_pages = execute_osv_batch_round(
        &client,
        osv_url,
        packages,
        &initial_items,
        &mut query_results,
    )
    .await?;

    let mut seen_tokens: HashSet<(usize, String)> = HashSet::new();
    let mut round = 0usize;
    while !pending_pages.is_empty() {
        round += 1;
        if round > OSV_MAX_PAGINATION_ROUNDS {
            return Err(LpmError::Network(
                "OSV batch response pagination exceeded limit; treating advisory scan as degraded"
                    .to_string(),
            ));
        }
        for (pkg_idx, token) in &pending_pages {
            if !seen_tokens.insert((*pkg_idx, token.clone())) {
                return Err(LpmError::Network(
                    "OSV batch response repeated pagination token; treating advisory scan as degraded"
                        .to_string(),
                ));
            }
        }
        let round_items: Vec<(usize, Option<String>)> = pending_pages
            .into_iter()
            .map(|(pkg_idx, token)| (pkg_idx, Some(token)))
            .collect();
        pending_pages =
            execute_osv_batch_round(&client, osv_url, packages, &round_items, &mut query_results)
                .await?;
    }

    // Aggregate freshness (`modified` microsecond timestamp) across ALL
    // occurrences of every advisory ID — both sparse and complete batch
    // results — so an older sparse slot cannot pull a stale cached entry over
    // a newer complete batch record. If any occurrence omits or supplies an
    // unparsable `modified` timestamp, record `None` so cache reads are bypassed.
    let mut max_batch_modified: HashMap<String, Option<i64>> = HashMap::new();
    let mut needs_hydration: HashSet<String> = HashSet::new();
    let mut freshest_complete_batch: HashMap<String, (Option<i64>, OsvVuln)> = HashMap::new();
    let mut vulnerability_count = 0usize;
    for vulns_for_pkg in &query_results {
        vulnerability_count += vulns_for_pkg.len();
        for vuln in vulns_for_pkg {
            let batch_micros = vuln.modified.as_deref().and_then(parse_modified_micros);
            max_batch_modified
                .entry(vuln.id.clone())
                .and_modify(|existing| {
                    *existing = match (*existing, batch_micros) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        _ => None,
                    };
                })
                .or_insert(batch_micros);
            if osv_advisory_needs_hydration(vuln) {
                needs_hydration.insert(vuln.id.clone());
            } else {
                freshest_complete_batch
                    .entry(vuln.id.clone())
                    .and_modify(|(existing_micros, existing_vuln)| {
                        let is_newer = match (*existing_micros, batch_micros) {
                            (Some(old), Some(new)) => new > old,
                            (None, Some(_)) => true,
                            _ => false,
                        };
                        if is_newer {
                            *existing_micros = batch_micros;
                            *existing_vuln = vuln.clone();
                        }
                    })
                    .or_insert_with(|| (batch_micros, vuln.clone()));
            }
        }
    }

    let disk_cache = OsvAdvisoryDiskCache::open(osv_url);
    let mut hydrated: HashMap<String, OsvVuln> = HashMap::with_capacity(needs_hydration.len());
    let mut to_fetch: Vec<(String, Option<i64>)> = Vec::new();
    for id in needs_hydration {
        let batch_modified_micros = max_batch_modified.get(&id).copied().flatten();
        if let (Some(cache), Some(required_micros)) = (disk_cache.as_ref(), batch_modified_micros)
            && let Some(cached) = cache.read_if_fresh(&id, required_micros)
        {
            hydrated.insert(id, cached);
            continue;
        }
        to_fetch.push((id, batch_modified_micros));
    }

    if !to_fetch.is_empty() {
        let fetched: Vec<(String, Option<i64>, OsvVuln)> =
            stream::iter(to_fetch.into_iter().map(|(id, batch_modified_micros)| {
                let client = client.clone();
                let osv_url = osv_url.to_string();
                async move {
                    let vuln = fetch_osv_advisory(&client, &osv_url, &id).await?;
                    Ok::<_, LpmError>((id, batch_modified_micros, vuln))
                }
            }))
            .buffer_unordered(OSV_HYDRATION_CONCURRENCY)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;

        let write_secret = if disk_cache.is_some() {
            match audit_cache::get_or_create_audit_cache_secret() {
                Ok(secret) => Some(secret),
                Err(error) => {
                    tracing::debug!("ignoring OSV advisory cache key error: {error}");
                    None
                }
            }
        } else {
            None
        };

        for (id, batch_modified_micros, vuln) in fetched {
            if let (Some(cache), Some(secret)) = (disk_cache.as_ref(), write_secret.as_deref()) {
                let detail_micros = vuln.modified.as_deref().and_then(parse_modified_micros);
                let fresh_enough_to_store = match (batch_modified_micros, detail_micros) {
                    (Some(batch_m), Some(detail_m)) => detail_m >= batch_m,
                    (None, Some(_)) => true,
                    (_, None) => false,
                };
                if fresh_enough_to_store {
                    cache.write_entry(secret, &id, &vuln);
                }
            }
            hydrated.insert(id, vuln);
        }
    }

    let mut vulns = Vec::with_capacity(vulnerability_count);

    for (pkg_vulns, (package, version)) in query_results.into_iter().zip(packages) {
        let mut seen_ids = HashSet::with_capacity(pkg_vulns.len());
        for batch_vuln in pkg_vulns {
            if !seen_ids.insert(batch_vuln.id.clone()) {
                continue;
            }
            let vuln = select_freshest_vuln(
                &batch_vuln,
                hydrated.get(&batch_vuln.id),
                freshest_complete_batch
                    .get(&batch_vuln.id)
                    .map(|(_, complete)| complete),
            );
            if matches!(
                evaluate_affected_ranges(&vuln.affected, package, version),
                Ok(Some(false))
            ) {
                continue;
            }
            vulns.push(OsvVulnerability {
                package: package.clone(),
                version: version.clone(),
                id: vuln.id.clone(),
                aliases: vuln.aliases.clone(),
                summary: vuln.summary.clone().unwrap_or_default(),
                severity: extract_severity(vuln),
                affected: vuln.affected.clone(),
            });
        }
    }

    Ok(vulns)
}

/// Choose the freshest complete advisory record among the current batch entry,
/// any hydrated/cached entry, and the freshest complete batch occurrence so a
/// newer complete batch record is never overwritten by an older cached/hydrated
/// record.
fn select_freshest_vuln<'a>(
    batch_vuln: &'a OsvVuln,
    hydrated_vuln: Option<&'a OsvVuln>,
    complete_batch: Option<&'a OsvVuln>,
) -> &'a OsvVuln {
    let mut best: Option<(Option<i64>, &'a OsvVuln)> = None;
    let candidates = [
        (!osv_advisory_needs_hydration(batch_vuln)).then_some(batch_vuln),
        complete_batch,
        hydrated_vuln,
    ];
    for candidate in candidates.into_iter().flatten() {
        let micros = candidate
            .modified
            .as_deref()
            .and_then(parse_modified_micros);
        let replace = match best {
            None => true,
            Some((best_micros, _)) => match (best_micros, micros) {
                (Some(old), Some(new)) => new > old,
                (None, Some(_)) => true,
                _ => false,
            },
        };
        if replace {
            best = Some((micros, candidate));
        }
    }
    best.map_or(batch_vuln, |(_, vuln)| vuln)
}

type OsvBatchItem = (usize, Option<String>);

async fn execute_osv_batch_round(
    client: &reqwest::Client,
    osv_url: &str,
    packages: &[(String, String)],
    items: &[OsvBatchItem],
    query_results: &mut [Vec<OsvVuln>],
) -> Result<Vec<(usize, String)>, LpmError> {
    let chunk_size = osv_batch_chunk_size(items.len());
    let mut batches: Vec<(axum::body::Bytes, Vec<OsvBatchItem>)> =
        Vec::with_capacity(items.len().div_ceil(chunk_size));
    for chunk in items.chunks(chunk_size) {
        let body = axum::body::Bytes::from(build_osv_batch_body(packages, chunk)?);
        batches.push((body, chunk.to_vec()));
    }

    let batch_requests = stream::iter(batches.into_iter().map(|(body, chunk)| {
        let client = client.clone();
        let osv_url = osv_url.to_string();
        async move {
            let response = send_osv_batch_request_with_retry(&client, &osv_url, body).await?;
            Ok::<_, LpmError>((response, chunk))
        }
    }))
    .buffered(OSV_BATCH_REQUEST_CONCURRENCY);
    futures::pin_mut!(batch_requests);

    let mut next_pending = Vec::new();
    let mut response_body = Vec::new();
    while let Some(batch_result) = batch_requests.next().await {
        let (response, chunk) = batch_result?;
        lpm_http::read_body_capped_into(response, OSV_BATCH_RESPONSE_MAX_BYTES, &mut response_body)
            .await
            .map_err(|error| LpmError::Network(format!("OSV response {error}")))?;
        let result: OsvBatchResponse =
            serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&response_body))
                .map_err(|error| LpmError::Network(format!("OSV parse error: {error}")))?;

        if result.results.len() != chunk.len() {
            return Err(LpmError::Network(format!(
                "OSV batch response cardinality mismatch: sent {} queries, received {} result slots",
                chunk.len(),
                result.results.len()
            )));
        }
        for (slot, (pkg_idx, _)) in result.results.into_iter().zip(chunk.iter()) {
            query_results[*pkg_idx].extend(slot.vulns);
            if let Some(token) = slot.next_page_token {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    next_pending.push((*pkg_idx, trimmed.to_string()));
                }
            }
        }
    }

    Ok(next_pending)
}

fn build_osv_batch_body(
    packages: &[(String, String)],
    items: &[(usize, Option<String>)],
) -> Result<Vec<u8>, LpmError> {
    let mut queries = Vec::with_capacity(items.len());
    for (pkg_idx, page_token) in items {
        let (name, version) = &packages[*pkg_idx];
        queries.push(OsvQuery {
            package: OsvQueryPackage {
                name: name.as_str(),
                ecosystem: "npm",
            },
            version: version.as_str(),
            page_token: page_token.as_deref(),
        });
    }
    serde_json::to_vec(&OsvBatchRequest { queries })
        .map_err(|error| LpmError::Network(format!("OSV batch request serialize error: {error}")))
}

async fn send_osv_batch_request_with_retry(
    client: &reqwest::Client,
    osv_url: &str,
    body: axum::body::Bytes,
) -> Result<reqwest::Response, LpmError> {
    for attempt in 0..2 {
        let result = client
            .post(osv_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone())
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await;
        match result {
            Ok(response) if response.status().is_success() => return Ok(response),
            Ok(response) => {
                let status = response.status();
                if attempt == 0 && should_retry_osv_status(status) {
                    tokio::time::sleep(retry_jitter_duration()).await;
                    continue;
                }
                return Err(LpmError::Network(format!(
                    "OSV API returned HTTP {}; treat as degraded — vulnerability data not retrieved",
                    status.as_u16()
                )));
            }
            Err(error) => {
                if attempt == 0 && should_retry_osv_batch_error(&error) {
                    tokio::time::sleep(retry_jitter_duration()).await;
                    continue;
                }
                return Err(LpmError::Network(format!(
                    "OSV API error: {}",
                    lpm_http::display_error(&error)
                )));
            }
        }
    }
    unreachable!("loop always returns on attempt 1")
}

fn osv_advisory_needs_hydration(vuln: &OsvVuln) -> bool {
    vuln.summary.is_none() || vuln.affected.is_empty() || extract_usable_severity(vuln).is_none()
}

async fn fetch_osv_advisory(
    client: &reqwest::Client,
    batch_url: &str,
    id: &str,
) -> Result<OsvVuln, LpmError> {
    let mut url = reqwest::Url::parse(batch_url)
        .map_err(|e| LpmError::Network(format!("invalid OSV API URL: {e}")))?;
    url.set_path(&format!("/v1/vulns/{}", urlencoding::encode(id)));
    url.set_query(None);
    let mut response_opt = None;
    for attempt in 0..2 {
        let result = client
            .get(url.clone())
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await;
        match result {
            Ok(response) if response.status().is_success() => {
                response_opt = Some(response);
                break;
            }
            Ok(response) => {
                let status = response.status();
                if attempt == 0 && should_retry_osv_status(status) {
                    tokio::time::sleep(retry_jitter_duration()).await;
                    continue;
                }
                return Err(LpmError::Network(format!(
                    "OSV advisory hydration for {id} returned HTTP {}",
                    status.as_u16()
                )));
            }
            Err(error) => {
                if attempt == 0 && should_retry_osv_advisory_error(&error) {
                    tokio::time::sleep(retry_jitter_duration()).await;
                    continue;
                }
                return Err(LpmError::Network(format!(
                    "OSV advisory hydration failed for {id}: {}",
                    lpm_http::display_error(&error)
                )));
            }
        }
    }
    let response = response_opt.expect("successful response must break loop");
    let body = lpm_http::read_body_capped(response, OSV_ADVISORY_RESPONSE_MAX_BYTES)
        .await
        .map_err(|error| LpmError::Network(format!("OSV advisory response for {id} {error}")))?;
    let vuln: OsvVuln = serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&body))
        .map_err(|e| LpmError::Network(format!("OSV advisory parse failed for {id}: {e}")))?;
    if vuln.id != id {
        return Err(LpmError::Network(format!(
            "OSV advisory hydration identity mismatch: requested {id}, received {}",
            vuln.id
        )));
    }
    if osv_advisory_needs_hydration(&vuln) {
        return Err(LpmError::Network(format!(
            "OSV advisory {id} remained incomplete after hydration"
        )));
    }
    Ok(vuln)
}

fn evaluate_affected_ranges(
    affected_entries: &[OsvAffected],
    package_name: &str,
    version: &str,
) -> Result<Option<bool>, String> {
    let candidate = Version::parse(version)
        .map_err(|error| format!("cannot evaluate non-semver version '{version}': {error}"))?;
    let mut evaluated = false;
    let mut evaluation_error = None;

    for affected in affected_entries {
        let Some(package) = &affected.package else {
            evaluation_error = Some("OSV affected entry is missing package identity".to_string());
            continue;
        };
        let Some(ecosystem) = package.ecosystem.as_deref() else {
            evaluation_error = Some("OSV affected package is missing its ecosystem".to_string());
            continue;
        };
        if !ecosystem.eq_ignore_ascii_case("npm") {
            continue;
        }
        let Some(affected_name) = package.name.as_deref() else {
            evaluation_error = Some("OSV affected npm package is missing its name".to_string());
            continue;
        };
        if affected_name != package_name {
            continue;
        }

        if !affected.versions.is_empty() {
            evaluated = true;
            if affected.versions.iter().any(|item| item == version) {
                return Ok(Some(true));
            }
        }

        for range in &affected.ranges {
            let Some(range_type) = range.range_type.as_deref() else {
                evaluation_error = Some("OSV affected range is missing its type".to_string());
                continue;
            };
            if !range_type.eq_ignore_ascii_case("semver")
                && !range_type.eq_ignore_ascii_case("ecosystem")
            {
                evaluation_error = Some(format!(
                    "unsupported OSV affected range type '{range_type}'"
                ));
                continue;
            }
            if range.events.is_empty() {
                evaluation_error = Some("OSV semver range has no events".to_string());
                continue;
            }
            match osv_range_affects_version(range, &candidate) {
                Ok(true) => return Ok(Some(true)),
                Ok(false) => {
                    evaluated = true;
                }
                Err(reason) => {
                    evaluation_error = Some(reason);
                }
            }
        }
    }

    if let Some(reason) = evaluation_error {
        Err(reason)
    } else if evaluated {
        Ok(Some(false))
    } else {
        Ok(None)
    }
}

fn osv_range_affects_version(
    range: &OsvAffectedRange,
    candidate: &Version,
) -> Result<bool, String> {
    let mut interval_open = false;
    let mut candidate_in_interval = false;
    for event in &range.events {
        let field_count = [
            event.introduced.is_some(),
            event.fixed.is_some(),
            event.last_affected.is_some(),
            event.limit.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count();
        if field_count != 1 {
            return Err("OSV semver event must contain exactly one boundary".to_string());
        }

        if let Some(introduced) = event.introduced.as_deref() {
            if interval_open {
                return Err(
                    "OSV semver range introduced a new interval before closing the previous one"
                        .to_string(),
                );
            }
            interval_open = true;
            candidate_in_interval =
                introduced == "0" || candidate >= &parse_osv_event_version(introduced)?;
            continue;
        }

        if !interval_open {
            return Err("OSV semver range closed an interval before introducing it".to_string());
        }
        if let Some(fixed) = event.fixed.as_deref() {
            candidate_in_interval &= candidate < &parse_osv_event_version(fixed)?;
        } else if let Some(last_affected) = event.last_affected.as_deref() {
            candidate_in_interval &= candidate <= &parse_osv_event_version(last_affected)?;
        } else if let Some(limit) = event.limit.as_deref() {
            candidate_in_interval &= candidate < &parse_osv_event_version(limit)?;
        }
        if candidate_in_interval {
            return Ok(true);
        }
        interval_open = false;
    }
    Ok(interval_open && candidate_in_interval)
}

fn parse_osv_event_version(version: &str) -> Result<Version, String> {
    if let Ok(parsed) = Version::parse(version) {
        return Ok(parsed);
    }
    if let Some(padded) = pad_partial_semver_core(version)
        && let Ok(parsed) = Version::parse(&padded)
    {
        return Ok(parsed);
    }
    Err(format!("invalid semver '{version}' in OSV affected range"))
}

fn pad_partial_semver_core(version: &str) -> Option<String> {
    let (before_build, build) = match version.find('+') {
        Some(idx) => (&version[..idx], &version[idx..]),
        None => (version, ""),
    };
    let (core, prerelease) = match before_build.find('-') {
        Some(idx) => (&before_build[..idx], &before_build[idx..]),
        None => (before_build, ""),
    };
    let mut parts = core.split('.');
    let major = parts.next()?;
    let minor = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let is_numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !is_numeric(major) {
        return None;
    }
    match minor {
        None => Some(format!("{major}.0.0{prerelease}{build}")),
        Some(minor) if is_numeric(minor) => Some(format!("{major}.{minor}.0{prerelease}{build}")),
        Some(_) => None,
    }
}

/// Extract the severity label from an OSV vulnerability, preferring
/// `database_specific.severity` (matching GitHub Advisory ratings) before
/// falling back to the highest usable CVSS score.
fn extract_severity(vuln: &OsvVuln) -> String {
    extract_usable_severity(vuln)
        .unwrap_or("UNKNOWN")
        .to_string()
}

fn extract_usable_severity(vuln: &OsvVuln) -> Option<&'static str> {
    if let Some(db_severity) = vuln
        .database_specific
        .severity
        .as_deref()
        .and_then(database_severity_to_usable_label)
    {
        return Some(db_severity);
    }
    vuln.severity
        .iter()
        .filter_map(|entry| cvss_score_to_usable_label(&entry.score))
        .max_by_key(|label| severity_level(label))
}

fn database_severity_to_usable_label(severity: &str) -> Option<&'static str> {
    if severity.eq_ignore_ascii_case("critical") {
        Some("CRITICAL")
    } else if severity.eq_ignore_ascii_case("high") {
        Some("HIGH")
    } else if severity.eq_ignore_ascii_case("moderate") {
        Some("MODERATE")
    } else if severity.eq_ignore_ascii_case("medium") {
        Some("MEDIUM")
    } else if severity.eq_ignore_ascii_case("low") {
        Some("LOW")
    } else {
        None
    }
}

/// Convert a CVSS vector string to a severity label.
#[cfg(test)]
pub(super) fn cvss_score_to_label(score_str: &str) -> String {
    cvss_score_to_usable_label(score_str)
        .unwrap_or("UNKNOWN")
        .to_string()
}

fn cvss_score_to_usable_label(score_str: &str) -> Option<&'static str> {
    if let Ok(score) = score_str.parse::<f64>() {
        if !score.is_finite() || !(0.0..=10.0).contains(&score) {
            return None;
        }
        return Some(if score >= 9.0 {
            "CRITICAL"
        } else if score >= 7.0 {
            "HIGH"
        } else if score >= 4.0 {
            "MEDIUM"
        } else {
            "LOW"
        });
    }
    if score_str.starts_with("CVSS:3.")
        && ["/AV:", "/AC:", "/PR:", "/UI:", "/S:", "/C:", "/I:", "/A:"]
            .iter()
            .any(|metric| !score_str.contains(metric))
    {
        return None;
    }
    score_str
        .parse::<cvss::Cvss>()
        .ok()
        .map(|vector| match vector.severity() {
            cvss::Severity::Critical => "CRITICAL",
            cvss::Severity::High => "HIGH",
            cvss::Severity::Medium => "MEDIUM",
            cvss::Severity::Low | cvss::Severity::None => "LOW",
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osv_batch_requests_keep_network_concurrency() {
        assert_eq!(OSV_BATCH_REQUEST_CONCURRENCY, 4);
    }

    #[test]
    fn numeric_cvss_nan_is_unusable() {
        assert_eq!(cvss_score_to_usable_label("NaN"), None);
    }

    #[test]
    fn numeric_cvss_infinity_is_unusable() {
        assert_eq!(cvss_score_to_usable_label("inf"), None);
    }

    #[test]
    fn numeric_cvss_negative_score_is_unusable() {
        assert_eq!(cvss_score_to_usable_label("-0.1"), None);
    }

    #[test]
    fn numeric_cvss_score_above_ten_is_unusable() {
        assert_eq!(cvss_score_to_usable_label("10.1"), None);
    }

    #[test]
    fn semver_events_mark_versions_before_fixed_as_affected() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-test",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "vuln-pkg"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]
            }]
        }))
        .unwrap();
        assert_eq!(
            evaluate_affected_ranges(&vulnerability.affected, "vuln-pkg", "1.0.0"),
            Ok(Some(true))
        );
        assert_eq!(
            evaluate_affected_ranges(&vulnerability.affected, "vuln-pkg", "1.0.1"),
            Ok(Some(false))
        );
    }

    #[test]
    fn ecosystem_range_with_partial_version_boundaries_evaluates_correctly() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-ecosystem-partial",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "next"},
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "13.0"}, {"fixed": "14.2.30"}]
                }]
            }]
        }))
        .unwrap();
        assert_eq!(
            evaluate_affected_ranges(&vulnerability.affected, "next", "12.9.9"),
            Ok(Some(false))
        );
        assert_eq!(
            evaluate_affected_ranges(&vulnerability.affected, "next", "13.0.0"),
            Ok(Some(true))
        );
        assert_eq!(
            evaluate_affected_ranges(&vulnerability.affected, "next", "14.1.0"),
            Ok(Some(true))
        );
        assert_eq!(
            evaluate_affected_ranges(&vulnerability.affected, "next", "14.2.30"),
            Ok(Some(false))
        );

        let prerelease_vuln: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-ecosystem-pre",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "pkg"},
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "13.0-rc.1"}, {"fixed": "14"}]
                }]
            }]
        }))
        .unwrap();
        assert_eq!(
            evaluate_affected_ranges(&prerelease_vuln.affected, "pkg", "13.0.0-alpha.1"),
            Ok(Some(false))
        );
        assert_eq!(
            evaluate_affected_ranges(&prerelease_vuln.affected, "pkg", "13.0.0-rc.1"),
            Ok(Some(true))
        );
        assert_eq!(
            evaluate_affected_ranges(&prerelease_vuln.affected, "pkg", "13.9.9"),
            Ok(Some(true))
        );
        assert_eq!(
            evaluate_affected_ranges(&prerelease_vuln.affected, "pkg", "14.0.0"),
            Ok(Some(false))
        );
    }

    #[test]
    fn bad_range_boundary_does_not_prevent_later_range_from_proving_affected() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-mixed-ranges",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "pkg"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "not-a-ver"}, {"fixed": "2.0.0"}]},
                    {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}
                ]
            }]
        }))
        .unwrap();
        assert_eq!(
            evaluate_affected_ranges(&vulnerability.affected, "pkg", "1.2.0"),
            Ok(Some(true))
        );
        assert!(evaluate_affected_ranges(&vulnerability.affected, "pkg", "1.5.0").is_err());
    }

    #[test]
    fn database_specific_moderate_severity_is_preserved() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-test",
            "database_specific": {"severity": "MODERATE"}
        }))
        .unwrap();
        assert_eq!(extract_severity(&vulnerability), "MODERATE");
    }

    #[test]
    fn database_specific_severity_takes_precedence_over_cvss_score() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-priority",
            "database_specific": {"severity": "MODERATE"},
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
        }))
        .unwrap();
        assert_eq!(extract_severity(&vulnerability), "MODERATE");

        let cvss_only: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-cvss-fallback",
            "severity": [{"type": "CVSS_V3", "score": "9.8"}]
        }))
        .unwrap();
        assert_eq!(extract_severity(&cvss_only), "CRITICAL");
    }

    #[test]
    fn semver_range_without_introduced_event_is_not_treated_as_safe() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-malformed",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "vuln-pkg"},
                "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.0.1"}]}]
            }]
        }))
        .unwrap();

        assert!(evaluate_affected_ranges(&vulnerability.affected, "vuln-pkg", "1.0.1").is_err());
    }

    #[test]
    fn affected_entry_without_package_identity_is_not_evaluable() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-unattributed",
            "affected": [{
                "ranges": [{"type": "SEMVER", "events": [
                    {"introduced": "0"}, {"fixed": "1.0.1"}
                ]}]
            }]
        }))
        .unwrap();

        assert!(evaluate_affected_ranges(&vulnerability.affected, "vuln-pkg", "1.0.1").is_err());
    }

    #[test]
    fn advisory_without_affected_data_requires_hydration() {
        let vulnerability: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-partial",
            "summary": "partial advisory",
            "severity": [{"type": "CVSS_V3", "score": "8.0"}]
        }))
        .unwrap();

        assert!(osv_advisory_needs_hydration(&vulnerability));
    }

    #[test]
    fn osv_vuln_leniently_deserializes_null_or_non_string_aliases() {
        let null_aliases: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-null-aliases",
            "aliases": null
        }))
        .unwrap();
        assert!(null_aliases.aliases.is_empty());

        let mixed_aliases: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-mixed-aliases",
            "aliases": ["CVE-2026-0001", 42, null, "CVE-2026-0002"]
        }))
        .unwrap();
        assert_eq!(
            mixed_aliases.aliases,
            vec!["CVE-2026-0001", "CVE-2026-0002"]
        );
    }

    #[test]
    fn modified_timestamp_truncates_nanoseconds_to_microseconds() {
        let six_digits = parse_modified_micros("2025-05-13T12:34:56.123456Z").unwrap();
        let nine_digits = parse_modified_micros("2025-05-13T12:34:56.123456789Z").unwrap();
        let next_micro = parse_modified_micros("2025-05-13T12:34:56.123457Z").unwrap();
        let prev_micro = parse_modified_micros("2025-05-13T12:34:56.123455999Z").unwrap();
        assert_eq!(six_digits, nine_digits);
        assert!(next_micro > nine_digits);
        assert!(prev_micro < six_digits);
        assert_eq!(parse_modified_micros("not-a-timestamp"), None);
    }

    #[test]
    fn osv_batch_chunk_size_splits_large_batches_into_four_parallel_queries() {
        assert_eq!(osv_batch_chunk_size(3), OSV_MAX_QUERIES_PER_REQUEST);
        assert_eq!(osv_batch_chunk_size(64), 16);
        assert_eq!(osv_batch_chunk_size(400), 100);
        assert_eq!(osv_batch_chunk_size(5000), OSV_MAX_QUERIES_PER_REQUEST);
        assert_eq!(OSV_HYDRATION_CONCURRENCY, 64);
    }

    #[tokio::test]
    async fn osv_disk_cache_hits_on_microsecond_match_rejects_tampering_and_skips_stale_stores() {
        use axum::{
            Json, Router,
            extract::Path as AxumPath,
            routing::{get, post},
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let home = tempfile::tempdir().unwrap();
        let _env =
            crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().as_os_str().to_owned())]);

        let vuln_fetches = Arc::new(AtomicUsize::new(0));
        let batch_mode = Arc::new(AtomicUsize::new(0));
        let detail_modified = Arc::new(std::sync::Mutex::new(
            "2025-05-13T12:34:56.123456789Z".to_string(),
        ));

        let vf = Arc::clone(&vuln_fetches);
        let dm = Arc::clone(&detail_modified);
        let bm = Arc::clone(&batch_mode);

        let app = Router::new()
            .route(
                "/v1/querybatch",
                post(move || {
                    let bm = Arc::clone(&bm);
                    async move {
                        let mode = bm.load(Ordering::SeqCst);
                        let vuln = match mode {
                            0 => serde_json::json!({
                                "id": "GHSA-cache-1",
                                "modified": "2025-05-13T12:34:56.123456Z"
                            }),
                            1 => serde_json::json!({
                                "id": "GHSA-cache-1"
                            }),
                            _ => serde_json::json!({
                                "id": "GHSA-cache-1",
                                "modified": "2026-01-01T00:00:00.000000Z"
                            }),
                        };
                        Json(serde_json::json!({
                            "results": [{ "vulns": [vuln] }]
                        }))
                    }
                }),
            )
            .route(
                "/v1/vulns/{id}",
                get(move |AxumPath(id): AxumPath<String>| {
                    let vf = Arc::clone(&vf);
                    let dm = Arc::clone(&dm);
                    async move {
                        vf.fetch_add(1, Ordering::SeqCst);
                        let modified = dm.lock().unwrap().clone();
                        Json(serde_json::json!({
                            "id": id,
                            "modified": modified,
                            "summary": "Cached advisory test",
                            "database_specific": { "severity": "HIGH" },
                            "affected": [{
                                "package": { "ecosystem": "npm", "name": "demo" },
                                "ranges": [{
                                    "type": "SEMVER",
                                    "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                                }]
                            }]
                        }))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let osv_url = format!("http://{addr}/v1/querybatch");
        let pkgs = vec![("demo".to_string(), "1.0.0".to_string())];

        // 1. Cold run hydrates from `/v1/vulns/GHSA-cache-1` and stores signed entry.
        let first = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(vuln_fetches.load(Ordering::SeqCst), 1);

        // 2. Warm run with 6-digit batch `modified` matches 9-digit cached `modified` => 0 detail fetches.
        let second = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(vuln_fetches.load(Ordering::SeqCst), 1);

        // 3. Batch omitting `modified` must bypass cache read.
        batch_mode.store(1, Ordering::SeqCst);
        let third = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        assert_eq!(third.len(), 1);
        assert_eq!(vuln_fetches.load(Ordering::SeqCst), 2);

        // 4. Older fetched detail than batch `modified` is used for run without overwriting cache.
        batch_mode.store(2, Ordering::SeqCst);
        *detail_modified.lock().unwrap() = "2024-01-01T00:00:00.000000Z".to_string();
        let fourth = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        assert_eq!(fourth.len(), 1);
        assert_eq!(vuln_fetches.load(Ordering::SeqCst), 3);
        // Existing cached entry (2025-05-13) must still be intact for mode 0.
        batch_mode.store(0, Ordering::SeqCst);
        let fifth = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        assert_eq!(fifth.len(), 1);
        assert_eq!(vuln_fetches.load(Ordering::SeqCst), 3);

        // 5. Tampering with cached file fails HMAC and triggers live hydration.
        let cache = OsvAdvisoryDiskCache::open(&osv_url).unwrap();
        let cached_path = cache.path_for("GHSA-cache-1");
        let original = std::fs::read_to_string(&cached_path).unwrap();
        std::fs::write(
            &cached_path,
            original.replace("Cached advisory test", "Tampered"),
        )
        .unwrap();
        *detail_modified.lock().unwrap() = "2025-05-13T12:34:56.123456789Z".to_string();
        let sixth = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        assert_eq!(sixth.len(), 1);
        assert_eq!(vuln_fetches.load(Ordering::SeqCst), 4);

        server.abort();
    }

    #[tokio::test]
    async fn osv_querybatch_follows_next_page_token_and_degrades_on_offline_or_loop() {
        use axum::{Json, Router, routing::post};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let home = tempfile::tempdir().unwrap();
        let _env =
            crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().as_os_str().to_owned())]);

        let repeat_token = Arc::new(AtomicBool::new(false));
        let rt = Arc::clone(&repeat_token);
        let app = Router::new().route(
            "/v1/querybatch",
            post(move |Json(payload): Json<serde_json::Value>| {
                let rt = Arc::clone(&rt);
                async move {
                    let page_token = payload["queries"][0]
                        .get("page_token")
                        .and_then(|v| v.as_str());
                    if rt.load(Ordering::SeqCst) {
                        return Json(serde_json::json!({
                            "results": [{
                                "vulns": [],
                                "next_page_token": "stuck-token"
                            }]
                        }));
                    }
                    let slot = match page_token {
                        None => serde_json::json!({
                            "vulns": [{
                                "id": "GHSA-page-1",
                                "summary": "page 1",
                                "database_specific": { "severity": "HIGH" },
                                "affected": [{
                                    "package": { "ecosystem": "npm", "name": "demo" },
                                    "ranges": [{
                                        "type": "SEMVER",
                                        "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                                    }]
                                }]
                            }],
                            "next_page_token": "page-2"
                        }),
                        Some("page-2") => serde_json::json!({
                            "vulns": [{
                                "id": "GHSA-page-2",
                                "summary": "page 2",
                                "database_specific": { "severity": "LOW" },
                                "affected": [{
                                    "package": { "ecosystem": "npm", "name": "demo" },
                                    "ranges": [{
                                        "type": "SEMVER",
                                        "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                                    }]
                                }]
                            }]
                        }),
                        Some(_) => serde_json::json!({ "vulns": [] }),
                    };
                    Json(serde_json::json!({ "results": [slot] }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let osv_url = format!("http://{addr}/v1/querybatch");
        let pkgs = vec![("demo".to_string(), "1.0.0".to_string())];
        let vulns = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        let ids: HashSet<&str> = vulns.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, HashSet::from(["GHSA-page-1", "GHSA-page-2"]));

        // Repeated pagination token must fail closed as degraded.
        repeat_token.store(true, Ordering::SeqCst);
        let err = query_osv_batch(&pkgs, &osv_url).await.unwrap_err();
        assert!(
            err.to_string().contains("pagination"),
            "unexpected error: {err}"
        );

        server.abort();
        // Offline endpoint must fail closed as degraded (never clean from cache).
        let offline = query_osv_batch(&pkgs, &osv_url).await;
        assert!(offline.is_err());
    }

    #[tokio::test]
    async fn complete_newer_batch_occurrence_is_not_overwritten_by_older_cached_or_hydrated_record()
    {
        use axum::{
            Json, Router,
            extract::Path as AxumPath,
            routing::{get, post},
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let home = tempfile::tempdir().unwrap();
        let _env =
            crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().as_os_str().to_owned())]);

        let vuln_fetches = Arc::new(AtomicUsize::new(0));
        let vf = Arc::clone(&vuln_fetches);

        let app = Router::new()
            .route(
                "/v1/querybatch",
                post(|| async move {
                    // Package 0 gets a newer COMPLETE record (`2025-06-01`),
                    // while package 1 gets an older SPARSE record (`2025-01-01`).
                    Json(serde_json::json!({
                        "results": [
                            {
                                "vulns": [{
                                    "id": "GHSA-fresh-1",
                                    "modified": "2025-06-01T00:00:00.000000Z",
                                    "summary": "Fresh complete batch summary",
                                    "database_specific": { "severity": "CRITICAL" },
                                    "affected": [{
                                        "package": { "ecosystem": "npm", "name": "pkg-a" },
                                        "ranges": [{
                                            "type": "SEMVER",
                                            "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                                        }]
                                    }, {
                                        "package": { "ecosystem": "npm", "name": "pkg-b" },
                                        "ranges": [{
                                            "type": "SEMVER",
                                            "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                                        }]
                                    }]
                                }]
                            },
                            {
                                "vulns": [{
                                    "id": "GHSA-fresh-1",
                                    "modified": "2025-01-01T00:00:00.000000Z"
                                }]
                            }
                        ]
                    }))
                }),
            )
            .route(
                "/v1/vulns/{id}",
                get(move |AxumPath(id): AxumPath<String>| {
                    let vf = Arc::clone(&vf);
                    async move {
                        vf.fetch_add(1, Ordering::SeqCst);
                        // Even if the detail endpoint returns an older record,
                        // it must NOT overwrite the newer complete batch record.
                        Json(serde_json::json!({
                            "id": id,
                            "modified": "2025-01-01T00:00:00.000000Z",
                            "summary": "Stale hydrated summary",
                            "database_specific": { "severity": "LOW" },
                            "affected": [{
                                "package": { "ecosystem": "npm", "name": "pkg-a" },
                                "ranges": [{
                                    "type": "SEMVER",
                                    "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                                }]
                            }, {
                                "package": { "ecosystem": "npm", "name": "pkg-b" },
                                "ranges": [{
                                    "type": "SEMVER",
                                    "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                                }]
                            }]
                        }))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let osv_url = format!("http://{addr}/v1/querybatch");
        // Seed disk cache with the older `2025-01-01` record first.
        let secret = audit_cache::get_or_create_audit_cache_secret().unwrap();
        let cache = OsvAdvisoryDiskCache::open(&osv_url).unwrap();
        let stale_cached: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-fresh-1",
            "modified": "2025-01-01T00:00:00.000000Z",
            "summary": "Stale cached summary",
            "database_specific": { "severity": "LOW" },
            "affected": [{
                "package": { "ecosystem": "npm", "name": "pkg-a" },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                }]
            }]
        }))
        .unwrap();
        cache.write_entry(&secret, "GHSA-fresh-1", &stale_cached);

        let pkgs = vec![
            ("pkg-a".to_string(), "1.0.0".to_string()),
            ("pkg-b".to_string(), "1.0.0".to_string()),
        ];
        let results = query_osv_batch(&pkgs, &osv_url).await.unwrap();
        // Required freshness aggregated across BOTH occurrences (`2025-06-01`),
        // so the older `2025-01-01` cache entry was bypassed and live hydration ran.
        assert_eq!(vuln_fetches.load(Ordering::SeqCst), 1);
        assert_eq!(results.len(), 2);
        for vuln in &results {
            assert_eq!(
                vuln.summary, "Fresh complete batch summary",
                "older cached or hydrated detail must never overwrite a newer complete batch record"
            );
            assert_eq!(vuln.severity, "CRITICAL");
        }

        server.abort();
    }

    #[test]
    fn osv_cache_filenames_avoid_windows_reserved_names_and_case_collisions() {
        let con = osv_advisory_cache_filename("CON");
        let nul = osv_advisory_cache_filename("NUL");
        let lower = osv_advisory_cache_filename("GHSA-abcd");
        let upper = osv_advisory_cache_filename("GHSA-ABCD");

        for name in [&con, &nul, &lower, &upper] {
            assert!(
                name.starts_with("sha256-") && name.ends_with(".json"),
                "{name}"
            );
            assert!(!name.eq_ignore_ascii_case("con"));
            assert!(!name.eq_ignore_ascii_case("nul"));
        }
        assert_ne!(con, nul);
        assert_ne!(lower, upper);
        assert_ne!(lower.to_ascii_lowercase(), upper.to_ascii_lowercase());
    }

    #[test]
    fn osv_cache_enforces_identical_envelope_byte_cap_on_write_and_read() {
        let home = tempfile::tempdir().unwrap();
        let _env =
            crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().as_os_str().to_owned())]);
        let secret = audit_cache::get_or_create_audit_cache_secret().unwrap();
        let cache = OsvAdvisoryDiskCache::open("https://api.osv.dev/v1/querybatch").unwrap();

        let oversized_summary = "x".repeat(OSV_ADVISORY_RESPONSE_MAX_BYTES);
        let oversized: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-huge-1",
            "modified": "2025-05-01T00:00:00.000000Z",
            "summary": oversized_summary,
            "database_specific": { "severity": "HIGH" },
            "affected": [{
                "package": { "ecosystem": "npm", "name": "demo" },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                }]
            }]
        }))
        .unwrap();

        assert!(
            cache
                .encode_signed_entry(&secret, "GHSA-huge-1", &oversized)
                .is_none(),
            "write path must reject signed envelopes exceeding OSV_ADVISORY_RESPONSE_MAX_BYTES"
        );
        cache.write_entry(&secret, "GHSA-huge-1", &oversized);
        assert!(
            !cache.path_for("GHSA-huge-1").exists(),
            "oversized advisory envelope must not be persisted to disk"
        );

        // Normal entry stores raw JSON without double-escaping and roundtrips cleanly.
        let normal: OsvVuln = serde_json::from_value(serde_json::json!({
            "id": "GHSA-normal-1",
            "modified": "2025-05-01T00:00:00.000000Z",
            "summary": "Normal advisory",
            "database_specific": { "severity": "HIGH" },
            "affected": [{
                "package": { "ecosystem": "npm", "name": "demo" },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }]
                }]
            }]
        }))
        .unwrap();
        cache.write_entry(&secret, "GHSA-normal-1", &normal);
        let raw_text = std::fs::read_to_string(cache.path_for("GHSA-normal-1")).unwrap();
        assert!(
            raw_text.contains(r#""payload":{"id":"GHSA-normal-1""#),
            "signed envelope should store JSON payload directly without string double-escaping: {raw_text}"
        );
        let reopened = OsvAdvisoryDiskCache::open("https://api.osv.dev/v1/querybatch").unwrap();
        let required = parse_modified_micros("2025-05-01T00:00:00Z").unwrap();
        let read_back = reopened.read_if_fresh("GHSA-normal-1", required).unwrap();
        assert_eq!(read_back.summary.as_deref(), Some("Normal advisory"));
    }

    #[tokio::test]
    async fn osv_immediate_connection_refused_is_not_retried() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let client = warm_osv_http_client().unwrap();
        let err = client
            .post(format!("http://{addr}/v1/querybatch"))
            .send()
            .await
            .unwrap_err();
        assert!(
            !should_retry_osv_batch_error(&err),
            "immediate ConnectionRefused must not trigger batch retry"
        );
        assert!(
            !should_retry_osv_advisory_error(&err),
            "immediate ConnectionRefused must not trigger advisory retry"
        );
    }
}
