use std::collections::{HashMap, HashSet};

use futures::{StreamExt, stream};
use lpm_common::LpmError;
use lpm_semver::Version;

use super::discovery::DiscoveredPackage;
use super::policy::severity_level;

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

#[derive(Debug, Clone, serde::Deserialize)]
struct OsvVuln {
    pub(super) id: String,
    #[serde(default, deserialize_with = "deserialize_lenient_string_vec")]
    pub(super) aliases: Vec<String>,
    #[serde(default)]
    pub(super) summary: Option<String>,
    #[serde(default)]
    pub(super) severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    database_specific: OsvDatabaseSpecific,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
struct OsvDatabaseSpecific {
    severity: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct OsvSeverityEntry {
    #[serde(rename = "type")]
    _severity_type: String,
    score: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct OsvAffected {
    pub(super) package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvAffectedRange>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct OsvAffectedPackage {
    name: Option<String>,
    ecosystem: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct OsvAffectedRange {
    #[serde(rename = "type")]
    range_type: Option<String>,
    #[serde(default)]
    events: Vec<OsvAffectedEvent>,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct OsvAffectedEvent {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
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
const OSV_BATCH_RESPONSE_MAX_BYTES: usize = 32 * 1024 * 1024;
const OSV_ADVISORY_RESPONSE_MAX_BYTES: usize = 4 * 1024 * 1024;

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

    let client = lpm_http::client_builder()
        .build()
        .map_err(|error| LpmError::Network(format!("OSV client build failed: {error}")))?;

    let request_count = packages.len().div_ceil(OSV_MAX_QUERIES_PER_REQUEST);
    let mut requests = Vec::with_capacity(request_count);
    for batch in packages.chunks(OSV_MAX_QUERIES_PER_REQUEST) {
        requests.push(build_osv_batch_request(&client, osv_url, batch));
    }

    let batch_requests = stream::iter(
        requests
            .into_iter()
            .map(|(request, query_count)| send_osv_batch_request_headers(request, query_count)),
    )
    .buffered(OSV_BATCH_REQUEST_CONCURRENCY);
    futures::pin_mut!(batch_requests);

    let mut query_results = Vec::with_capacity(packages.len());
    let mut response_body = Vec::new();
    while let Some(batch_result) = batch_requests.next().await {
        let (response, query_count) = batch_result?;
        lpm_http::read_body_capped_into(response, OSV_BATCH_RESPONSE_MAX_BYTES, &mut response_body)
            .await
            .map_err(|error| LpmError::Network(format!("OSV response {error}")))?;
        let result: OsvBatchResponse =
            serde_json::from_slice(lpm_common::strip_utf8_bom_bytes(&response_body))
                .map_err(|error| LpmError::Network(format!("OSV parse error: {error}")))?;

        if result.results.len() != query_count {
            return Err(LpmError::Network(format!(
                "OSV batch response cardinality mismatch: sent {} queries, received {} result slots",
                query_count,
                result.results.len()
            )));
        }
        query_results.extend(result.results);
    }

    let mut hydration_ids = HashSet::new();
    let mut vulnerability_count = 0usize;
    for query_result in &query_results {
        vulnerability_count += query_result.vulns.len();
        for vuln in &query_result.vulns {
            if osv_advisory_needs_hydration(vuln) {
                hydration_ids.insert(vuln.id.clone());
            }
        }
    }

    let hydrated: Vec<(String, OsvVuln)> = stream::iter(hydration_ids.into_iter().map(|id| {
        let client = client.clone();
        let osv_url = osv_url.to_string();
        async move {
            let vuln = fetch_osv_advisory(&client, &osv_url, &id).await?;
            Ok::<_, LpmError>((id, vuln))
        }
    }))
    .buffer_unordered(8)
    .collect::<Vec<_>>()
    .await
    .into_iter()
    .collect::<Result<Vec<_>, _>>()?;
    let hydrated: HashMap<String, OsvVuln> = hydrated.into_iter().collect();

    let mut vulns = Vec::with_capacity(vulnerability_count);

    for (query_result, (package, version)) in query_results.into_iter().zip(packages) {
        for batch_vuln in query_result.vulns {
            let vuln = hydrated.get(&batch_vuln.id).unwrap_or(&batch_vuln);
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

fn build_osv_batch_request(
    client: &reqwest::Client,
    osv_url: &str,
    packages: &[(String, String)],
) -> (reqwest::RequestBuilder, usize) {
    let mut queries = Vec::with_capacity(packages.len());
    for (name, version) in packages {
        queries.push(OsvQuery {
            package: OsvQueryPackage {
                name: name.as_str(),
                ecosystem: "npm",
            },
            version: version.as_str(),
        });
    }
    let body = OsvBatchRequest { queries };
    let request = client
        .post(osv_url)
        .json(&body)
        .timeout(std::time::Duration::from_secs(10));
    (request, packages.len())
}

async fn send_osv_batch_request_headers(
    request: reqwest::RequestBuilder,
    query_count: usize,
) -> Result<(reqwest::Response, usize), LpmError> {
    let response = request.send().await.map_err(|error| {
        LpmError::Network(format!(
            "OSV API error: {}",
            lpm_http::display_error(&error)
        ))
    })?;

    if !response.status().is_success() {
        return Err(LpmError::Network(format!(
            "OSV API returned HTTP {}; treat as degraded — vulnerability data not retrieved",
            response.status().as_u16()
        )));
    }

    Ok((response, query_count))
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
    let response = client
        .get(url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| {
            LpmError::Network(format!(
                "OSV advisory hydration failed for {id}: {}",
                lpm_http::display_error(&e)
            ))
        })?;
    if !response.status().is_success() {
        return Err(LpmError::Network(format!(
            "OSV advisory hydration for {id} returned HTTP {}",
            response.status().as_u16()
        )));
    }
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
            if !range_type.eq_ignore_ascii_case("semver") {
                evaluation_error = Some(format!(
                    "unsupported OSV affected range type '{range_type}'"
                ));
                continue;
            }
            if range.events.is_empty() {
                evaluation_error = Some("OSV semver range has no events".to_string());
                continue;
            }
            evaluated = true;
            if osv_range_affects_version(range, &candidate)? {
                return Ok(Some(true));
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
    Version::parse(version)
        .map_err(|error| format!("invalid semver '{version}' in OSV affected range: {error}"))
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
}
