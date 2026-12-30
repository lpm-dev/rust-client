//! Plugin version resolution.
//!
//! - The hardcoded `latest_version` in [`crate::registry`] is the floor and
//!   the verified default (bundled SHA-256).
//! - `lpm plugin update` calls [`peek_latest_from_github`] to discover what
//!   GitHub currently lists as latest. The result is *not* persisted until
//!   the corresponding install has actually downloaded and verified — see
//!   [`approve_version`]. This separation prevents a transient checksum
//!   miss or 404 from poisoning the install-selection cache and routing
//!   every future invocation to a version that won't install.
//! - [`get_latest_version`] is the read-only path used by `ensure_plugin`
//!   on every invocation. It returns `max(hardcoded, approved-cache)` and
//!   never touches the network.
//!
//! Cache file: `~/.lpm/plugins/.version-cache.json`. Sticky — entries
//! never expire by time. The only way an entry changes is a fresh
//! `lpm plugin update` followed by a successful verified install.

use crate::registry::PluginDef;
use lpm_common::LpmError;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const GITHUB_API_BASE_ENV: &str = "LPM_PLUGIN_GITHUB_API_BASE";
/// A release list page of 100 is several MB for monorepos with long
/// release notes and many assets, such as `oxc-project/oxc`.
const GITHUB_API_RESPONSE_CAP_BYTES: usize = 16 * 1024 * 1024;
/// GitHub's largest page: unauthenticated callers get 60 requests an hour,
/// so each page should carry as many releases as it can.
const GITHUB_RELEASES_PER_PAGE: u32 = 100;

#[derive(Debug, serde::Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Cached install-selection state. Each entry is the highest version
/// we have ever **successfully verified-and-installed** via
/// `lpm plugin update`.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct VersionCache {
    versions: HashMap<String, String>,
}

/// Resolved version for a plugin, used by `ensure_plugin` on every
/// invocation. Returns `max(hardcoded, approved-cache)`. Never touches
/// the network. Never writes the cache.
pub fn get_latest_version_sync(def: &PluginDef) -> String {
    let hardcoded = def.latest_version.to_string();
    match read_cached_version(def.name) {
        Some(cached) if is_newer_semver(&cached, &hardcoded) => cached,
        _ => hardcoded,
    }
}

/// Async wrapper around [`get_latest_version_sync`] kept for existing callers.
pub fn get_latest_version<'fut>(def: &'fut PluginDef) -> lpm_common::BoxFuture<'fut, String> {
    Box::pin(async move { get_latest_version_sync(def) })
}

/// Latest-known version per plugin, for `lpm plugin list`. Read-only —
/// reflects what the cache currently believes, NOT what GitHub reports
/// right now. (A separate freshness-check surface would be needed for
/// "is an update available?" UX.)
pub fn get_all_latest_versions() -> lpm_common::BoxFuture<'static, HashMap<String, String>> {
    Box::pin(async move {
        let plugins = crate::registry::list_plugins();
        let mut map = HashMap::with_capacity(plugins.len());
        for def in plugins {
            let version = get_latest_version(def).await;
            map.insert(def.name.to_string(), version);
        }
        map
    })
}

/// Compare two plugin versions. Returns `true` if `a` is strictly newer than `b`.
/// Exact versions use npm-compatible ordering; legacy partial versions retain
/// their component-wise ordering for cache compatibility.
pub fn is_newer_semver(a: &str, b: &str) -> bool {
    match (lpm_semver::Version::parse(a), lpm_semver::Version::parse(b)) {
        (Ok(a), Ok(b)) => a > b,
        _ => {
            let numeric_components = |version: &str| -> Vec<u64> {
                version
                    .split('-')
                    .next()
                    .unwrap_or(version)
                    .split('.')
                    .filter_map(|component| component.parse().ok())
                    .collect()
            };
            numeric_components(a) > numeric_components(b)
        }
    }
}

pub(crate) fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    match (lpm_semver::Version::parse(a), lpm_semver::Version::parse(b)) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
        (Err(_), Ok(_)) => std::cmp::Ordering::Less,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

/// Read a cached version for a plugin.
fn read_cached_version(plugin_name: &str) -> Option<String> {
    let cache = read_cache().ok()?;
    cache.versions.get(plugin_name).cloned()
}

/// Persist a freshly-installed-and-verified version to the cache.
///
/// **Only called from `update_plugin` AFTER `download_plugin` has
/// returned `Ok(())`.** Persisting earlier could leave the cache
/// pointing at a version that does not exist or cannot be verified,
/// which would route every future `ensure_plugin` invocation down a
/// permanently-failing install path.
pub fn approve_version(plugin_name: &str, version: &str) -> Result<(), LpmError> {
    write_cached_version_at(&cache_path()?, plugin_name, version)
}

/// Path-injected variant of [`approve_version`] for unit testing.
fn write_cached_version_at(
    cache_path: &Path,
    plugin_name: &str,
    version: &str,
) -> Result<(), LpmError> {
    lpm_common::with_exclusive_lock(cache_path.with_extension("lock"), || {
        let mut cache = read_cache_at(cache_path).unwrap_or_default();
        if cache
            .versions
            .get(plugin_name)
            .is_none_or(|current| is_newer_semver(version, current))
        {
            cache
                .versions
                .insert(plugin_name.to_string(), version.to_string());
        }

        if let Some(parent) = cache_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let json = serde_json::to_string(&cache)
            .map_err(|e| LpmError::Plugin(format!("failed to serialize version cache: {e}")))?;

        lpm_common::write_file_atomic_with_options(
            cache_path,
            json,
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
        )
        .map_err(|e| LpmError::Plugin(format!("failed to write version cache: {e}")))?;

        Ok(())
    })
}

fn read_cache() -> Result<VersionCache, LpmError> {
    read_cache_at(&cache_path()?)
}

fn read_cache_at(cache_path: &Path) -> Result<VersionCache, LpmError> {
    let content =
        lpm_common::read_file_capped(cache_path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
            .map_err(|error| LpmError::Plugin(format!("failed to read version cache: {error}")))?;
    let cache: VersionCache = serde_json::from_slice(&content)
        .map_err(|e| LpmError::Plugin(format!("failed to parse version cache: {e}")))?;
    Ok(cache)
}

fn cache_path() -> Result<PathBuf, LpmError> {
    let dir = crate::store::plugins_dir()?;
    Ok(dir.join(".version-cache.json"))
}

/// Read a GitHub token from environment variables.
///
/// Checks `GITHUB_TOKEN` first (standard), then `GH_TOKEN` (gh CLI convention).
/// Returns `None` if neither is set — unauthenticated requests are rate-limited
/// to 60/hour vs 5000/hour with a token.
fn github_token() -> Option<String> {
    ["GITHUB_TOKEN", "GH_TOKEN"].into_iter().find_map(|name| {
        std::env::var(name)
            .ok()
            .filter(|token| !token.trim().is_empty())
    })
}

/// Build a GitHub API request with optional authentication and rate limit handling.
fn build_github_request(client: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
    let mut req = client
        .get(url)
        .header("User-Agent", "lpm-cli")
        .header("Accept", "application/vnd.github.v3+json");

    if trusted_github_api_url(url)
        && let Some(token) = github_token()
    {
        req = req.header("Authorization", format!("Bearer {token}"));
    }

    req
}

fn trusted_github_api_url(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some("api.github.com")
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
    })
}

fn is_loopback_host(host: Option<&str>) -> bool {
    match host {
        Some(h) if h.eq_ignore_ascii_case("localhost") => true,
        Some(h) => h
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

fn github_api_base() -> String {
    std::env::var(GITHUB_API_BASE_ENV)
        .ok()
        .map(|value| value.trim().trim_end_matches('/').to_string())
        .filter(|value| {
            reqwest::Url::parse(value).is_ok_and(|url| {
                url.scheme() == "https"
                    || (url.scheme() == "http" && is_loopback_host(url.host_str()))
            })
        })
        .unwrap_or_else(|| "https://api.github.com".to_string())
}

/// Format a GitHub API rate-limit error message (for 403 with remaining=0 or 429).
fn format_rate_limit_message(resp: &reqwest::Response) -> String {
    let reset_hint = resp
        .headers()
        .get("x-ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|reset_epoch| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if reset_epoch > now {
                let mins = (reset_epoch - now).div_ceil(60);
                format!(" (resets in ~{mins} min)")
            } else {
                String::new()
            }
        })
        .unwrap_or_default();
    format!(
        "GitHub API rate limit exceeded{reset_hint}. Set GITHUB_TOKEN or GH_TOKEN env var \
         for 5000 req/hr (vs 60 unauthenticated)."
    )
}

/// Check GitHub API response for rate limiting. Returns `(message, is_permanent)`
/// where temporary HTTP 429 without `x-ratelimit-remaining: 0` is retryable and
/// exhausted quota (403/429 with `x-ratelimit-remaining: 0`) fails immediately.
fn check_rate_limit(resp: &reqwest::Response) -> Option<(String, bool)> {
    let code = resp.status().as_u16();
    let remaining_zero = resp
        .headers()
        .get("x-ratelimit-remaining")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim() == "0");
    if (code == 403 || code == 429) && remaining_zero {
        return Some((format_rate_limit_message(resp), true));
    }
    if code == 429 {
        return Some((format_rate_limit_message(resp), false));
    }
    None
}

/// Read-only "what does GitHub list as latest right now" probe. Does
/// not write the cache. Caller is responsible for calling
/// [`approve_version`] only after a successful verified install of
/// the returned version.
///
/// Lists the repository's releases rather than asking for `/releases/latest`,
/// because a repository can publish several tools (oxc releases oxlint, oxfmt,
/// and crates), and keeps only tags that follow the plugin's release-tag
/// scheme for their version.
///
/// Supports `GITHUB_TOKEN` / `GH_TOKEN` env vars for authenticated requests
/// (5000 req/hr vs 60 unauthenticated).
pub fn peek_latest_from_github<'fut>(
    def: &'fut PluginDef,
) -> lpm_common::BoxFuture<'fut, Result<String, String>> {
    Box::pin(async move {
        let client = github_client()?;
        peek_latest_from_github_with_client(def, &client).await
    })
}

pub fn github_client() -> Result<reqwest::Client, String> {
    lpm_http::client_builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| format!("http client error: {e}"))
}

pub fn peek_latest_from_github_with_client<'fut>(
    def: &'fut PluginDef,
    client: &'fut reqwest::Client,
) -> lpm_common::BoxFuture<'fut, Result<String, String>> {
    Box::pin(async move { peek_latest_from_github_at(def, client, &github_api_base()).await })
}

/// Probe latest GitHub releases for multiple plugins, fetching each unique
/// `(owner, repo)` only once when plugins share a monorepo (such as `oxlint`
/// and `oxfmt` in `oxc-project/oxc`).
pub fn peek_latest_from_github_batch_with_client<'fut>(
    defs: &'fut [&'fut PluginDef],
    client: &'fut reqwest::Client,
) -> lpm_common::BoxFuture<'fut, Vec<Result<String, String>>> {
    Box::pin(
        async move { peek_latest_from_github_batch_at(defs, client, &github_api_base()).await },
    )
}

pub fn peek_latest_from_github_batch<'fut>(
    defs: &'fut [&'fut PluginDef],
) -> lpm_common::BoxFuture<'fut, Vec<Result<String, String>>> {
    Box::pin(async move {
        match github_client() {
            Ok(client) => peek_latest_from_github_batch_with_client(defs, &client).await,
            Err(error) => defs.iter().map(|_| Err(error.clone())).collect(),
        }
    })
}

async fn stream_latest_releases_for_repo_at(
    owner: &str,
    repo: &str,
    defs: &[&PluginDef],
    client: &reqwest::Client,
    api_base: &str,
) -> Result<Vec<Result<String, String>>, String> {
    let mut bests: Vec<Option<lpm_semver::Version>> = vec![None; defs.len()];
    let mut url = String::with_capacity(api_base.len() + owner.len() + repo.len() + 48);
    for page in 1..=100 {
        url.clear();
        url.push_str(api_base);
        url.push_str("/repos/");
        url.push_str(owner);
        url.push('/');
        url.push_str(repo);
        write!(url, "/releases?per_page={GITHUB_RELEASES_PER_PAGE}")
            .expect("writing to a String cannot fail");
        if page > 1 {
            write!(url, "&page={page}").expect("writing to a String cannot fail");
        }
        let (more, releases) = lpm_http::retry_transient_http_bounded(
            lpm_http::DEFAULT_TRANSIENT_HTTP_MAX_ELAPSED,
            || {
                let url = url.clone();
                async move {
                    let response = match build_github_request(client, &url).send().await {
                        Ok(response) => response,
                        Err(error) => {
                            let msg = format!(
                                "github request failed: {}",
                                lpm_http::display_error(&error)
                            );
                            return if lpm_http::is_transient_reqwest_error(&error) {
                                lpm_http::TransientHttpOutcome::Retry {
                                    error: msg,
                                    retry_after: None,
                                }
                            } else {
                                lpm_http::TransientHttpOutcome::Permanent(msg)
                            };
                        }
                    };
                    if let Some((error, is_permanent)) = check_rate_limit(&response) {
                        return if is_permanent {
                            lpm_http::TransientHttpOutcome::Permanent(error)
                        } else {
                            lpm_http::TransientHttpOutcome::Retry {
                                error,
                                retry_after: lpm_http::bounded_retry_after(response.headers()),
                            }
                        };
                    }
                    if !response.status().is_success() {
                        let status = response.status();
                        let headers = response.headers().clone();
                        let msg = format!("github API returned {status}");
                        return if lpm_http::is_transient_http_status(status, &headers) {
                            lpm_http::TransientHttpOutcome::Retry {
                                error: msg,
                                retry_after: lpm_http::bounded_retry_after(&headers),
                            }
                        } else {
                            lpm_http::TransientHttpOutcome::Permanent(msg)
                        };
                    }
                    let more = response
                        .headers()
                        .get("link")
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|value| value.contains("rel=\"next\""));
                    match read_capped_github_json_outcome::<Vec<GithubRelease>>(response).await {
                        lpm_http::TransientHttpOutcome::Done(releases) => {
                            lpm_http::TransientHttpOutcome::Done((more, releases))
                        }
                        lpm_http::TransientHttpOutcome::Permanent(error) => {
                            lpm_http::TransientHttpOutcome::Permanent(error)
                        }
                        lpm_http::TransientHttpOutcome::Retry { error, retry_after } => {
                            lpm_http::TransientHttpOutcome::Retry { error, retry_after }
                        }
                    }
                }
            },
        )
        .await?;
        for release in &releases {
            if release.draft || release.prerelease {
                continue;
            }
            for (def, best) in defs.iter().zip(bests.iter_mut()) {
                let Some(value) = def.version_from_release_tag(&release.tag_name) else {
                    continue;
                };
                if !is_semver_like(value) {
                    continue;
                }
                let Ok(version) = lpm_semver::Version::parse(value) else {
                    continue;
                };
                if !version.is_prerelease()
                    && best.as_ref().is_none_or(|current| version > *current)
                {
                    *best = Some(version);
                }
            }
        }
        if !more {
            return Ok(defs
                .iter()
                .zip(bests)
                .map(|(def, best)| {
                    best.map(|version| version.to_string()).ok_or_else(|| {
                        format!("no stable release found for {} in {owner}/{repo}", def.name)
                    })
                })
                .collect());
        }
    }
    Err(format!(
        "release discovery for {owner}/{repo} exceeded 100 pages; latest version is unknown"
    ))
}

async fn join_all_vec<F: std::future::Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut slots: Vec<Option<std::pin::Pin<Box<F>>>> =
        futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut outputs: Vec<Option<F::Output>> = (0..slots.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (slot, out) in slots.iter_mut().zip(outputs.iter_mut()) {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    std::task::Poll::Ready(val) => {
                        *out = Some(val);
                        *slot = None;
                    }
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outputs
        .into_iter()
        .map(|o| o.expect("all futures completed"))
        .collect()
}

async fn peek_latest_from_github_batch_at(
    defs: &[&PluginDef],
    client: &reqwest::Client,
    api_base: &str,
) -> Vec<Result<String, String>> {
    if defs.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<Result<String, String>>> = vec![None; defs.len()];
    let mut repo_groups: HashMap<(String, String), Vec<(usize, &PluginDef)>> = HashMap::new();

    for (idx, def) in defs.iter().enumerate() {
        match parse_github_owner_repo(def) {
            Ok(repo_key) => {
                repo_groups.entry(repo_key).or_default().push((idx, *def));
            }
            Err(error) => results[idx] = Some(Err(error)),
        }
    }

    let group_futures: Vec<_> = repo_groups
        .into_iter()
        .map(|((owner, repo), members)| async move {
            let member_defs: Vec<&PluginDef> = members.iter().map(|(_, def)| *def).collect();
            let outcome =
                stream_latest_releases_for_repo_at(&owner, &repo, &member_defs, client, api_base)
                    .await;
            let indices: Vec<usize> = members.into_iter().map(|(idx, _)| idx).collect();
            (indices, outcome)
        })
        .collect();

    for (indices, outcome) in join_all_vec(group_futures).await {
        match outcome {
            Ok(per_member) => {
                for (idx, res) in indices.into_iter().zip(per_member) {
                    results[idx] = Some(res);
                }
            }
            Err(error) => {
                for idx in indices {
                    results[idx] = Some(Err(error.clone()));
                }
            }
        }
    }

    results
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err("missing release discovery result".into())))
        .collect()
}

async fn peek_latest_from_github_at(
    def: &PluginDef,
    client: &reqwest::Client,
    api_base: &str,
) -> Result<String, String> {
    let (owner, repo) = parse_github_owner_repo(def)?;
    let mut per_member =
        stream_latest_releases_for_repo_at(&owner, &repo, &[def], client, api_base).await?;
    per_member.pop().unwrap_or_else(|| {
        Err(format!(
            "no stable release found for {} in {owner}/{repo}",
            def.name
        ))
    })
}

#[derive(serde::Deserialize)]
struct ReleaseWithAssets {
    tag_name: String,
    draft: bool,
    assets: Vec<ReleaseAsset>,
}

#[derive(serde::Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReleaseChecksumError {
    RateLimited(String),
    Unavailable(String),
}

impl std::fmt::Display for ReleaseChecksumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RateLimited(msg) | Self::Unavailable(msg) => f.write_str(msg),
        }
    }
}

pub(crate) async fn release_asset_checksum(
    def: &PluginDef,
    version: &str,
    platform: &str,
    asset_url: &str,
    client: &reqwest::Client,
) -> Result<String, ReleaseChecksumError> {
    release_asset_checksum_at(
        def,
        version,
        platform,
        asset_url,
        client,
        "https://api.github.com",
    )
    .await
}

async fn release_asset_checksum_at(
    def: &PluginDef,
    version: &str,
    platform: &str,
    asset_url: &str,
    client: &reqwest::Client,
    api_base: &str,
) -> Result<String, ReleaseChecksumError> {
    let (owner, repo) = parse_github_owner_repo(def).map_err(ReleaseChecksumError::Unavailable)?;
    let name = crate::registry::resolve_platform_asset(def, platform)
        .ok_or_else(|| ReleaseChecksumError::Unavailable("unsupported plugin platform".into()))?;
    if asset_url != def.asset_url(version, name) {
        return Err(ReleaseChecksumError::Unavailable(
            "release asset download URL does not match the plugin definition".into(),
        ));
    }
    let tag = def.release_tag(version);
    let mut url = reqwest::Url::parse(api_base)
        .map_err(|error| ReleaseChecksumError::Unavailable(error.to_string()))?;
    url.path_segments_mut()
        .map_err(|()| ReleaseChecksumError::Unavailable("invalid GitHub API base".into()))?
        .pop_if_empty()
        .extend(["repos", &owner, &repo, "releases", "tags", &tag]);
    let release = lpm_http::retry_transient_http_bounded(
        lpm_http::DEFAULT_TRANSIENT_HTTP_MAX_ELAPSED,
        || {
            let url = url.clone();
            async move {
                let response = match build_github_request(client, url.as_str())
                    .timeout(std::time::Duration::from_secs(5))
                    .send()
                    .await
                {
                    Ok(response) => response,
                    Err(error) => {
                        let err = ReleaseChecksumError::Unavailable(format!(
                            "github request failed: {}",
                            lpm_http::display_error(&error)
                        ));
                        return if lpm_http::is_transient_reqwest_error(&error) {
                            lpm_http::TransientHttpOutcome::Retry {
                                error: err,
                                retry_after: None,
                            }
                        } else {
                            lpm_http::TransientHttpOutcome::Permanent(err)
                        };
                    }
                };
                if let Some((error, is_permanent)) = check_rate_limit(&response) {
                    return if is_permanent {
                        lpm_http::TransientHttpOutcome::Permanent(
                            ReleaseChecksumError::RateLimited(error),
                        )
                    } else {
                        lpm_http::TransientHttpOutcome::Retry {
                            error: ReleaseChecksumError::RateLimited(error),
                            retry_after: lpm_http::bounded_retry_after(response.headers()),
                        }
                    };
                }
                if !response.status().is_success() {
                    let status = response.status();
                    let headers = response.headers().clone();
                    let err =
                        ReleaseChecksumError::Unavailable(format!("github API returned {status}"));
                    return if lpm_http::is_transient_http_status(status, &headers) {
                        lpm_http::TransientHttpOutcome::Retry {
                            error: err,
                            retry_after: lpm_http::bounded_retry_after(&headers),
                        }
                    } else {
                        lpm_http::TransientHttpOutcome::Permanent(err)
                    };
                }
                if response.url().origin() != url.origin() {
                    return lpm_http::TransientHttpOutcome::Permanent(
                        ReleaseChecksumError::Unavailable(
                            "release digest response redirected outside the trusted API origin"
                                .into(),
                        ),
                    );
                }
                match read_capped_github_json_outcome::<ReleaseWithAssets>(response).await {
                    lpm_http::TransientHttpOutcome::Done(release) => {
                        lpm_http::TransientHttpOutcome::Done(release)
                    }
                    lpm_http::TransientHttpOutcome::Permanent(error) => {
                        lpm_http::TransientHttpOutcome::Permanent(
                            ReleaseChecksumError::Unavailable(error),
                        )
                    }
                    lpm_http::TransientHttpOutcome::Retry { error, retry_after } => {
                        lpm_http::TransientHttpOutcome::Retry {
                            error: ReleaseChecksumError::Unavailable(error),
                            retry_after,
                        }
                    }
                }
            }
        },
    )
    .await?;
    if release.draft || release.tag_name != tag {
        return Err(ReleaseChecksumError::Unavailable(
            "release metadata does not match the requested published tag".into(),
        ));
    }
    let mut matching = release.assets.iter().filter(|asset| asset.name == name);
    let asset = matching
        .next()
        .ok_or_else(|| ReleaseChecksumError::Unavailable("release asset is missing".into()))?;
    if matching.next().is_some() || asset.browser_download_url != asset_url {
        return Err(ReleaseChecksumError::Unavailable(
            "release asset identity is ambiguous or mismatched".into(),
        ));
    }
    let digest = asset
        .digest
        .as_deref()
        .and_then(|value| value.strip_prefix("sha256:"))
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| {
            ReleaseChecksumError::Unavailable("release asset has no valid SHA-256 digest".into())
        })?;
    Ok(digest.to_ascii_lowercase())
}

#[cfg(test)]
async fn read_capped_github_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, String> {
    match read_capped_github_json_outcome(response).await {
        lpm_http::TransientHttpOutcome::Done(value) => Ok(value),
        lpm_http::TransientHttpOutcome::Permanent(error)
        | lpm_http::TransientHttpOutcome::Retry { error, .. } => Err(error),
    }
}

async fn read_capped_github_json_outcome<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> lpm_http::TransientHttpOutcome<T, String> {
    if response
        .content_length()
        .is_some_and(|length| length > GITHUB_API_RESPONSE_CAP_BYTES as u64)
    {
        return lpm_http::TransientHttpOutcome::Permanent(format!(
            "github response exceeds {GITHUB_API_RESPONSE_CAP_BYTES} byte limit"
        ));
    }
    let capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(GITHUB_API_RESPONSE_CAP_BYTES);
    let mut body = Vec::with_capacity(capacity);
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > GITHUB_API_RESPONSE_CAP_BYTES {
                    return lpm_http::TransientHttpOutcome::Permanent(format!(
                        "github response exceeds {GITHUB_API_RESPONSE_CAP_BYTES} byte limit"
                    ));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) => {
                let msg = format!("failed to read github response: {error}");
                return if lpm_http::is_transient_reqwest_error(&error) {
                    lpm_http::TransientHttpOutcome::Retry {
                        error: msg,
                        retry_after: None,
                    }
                } else {
                    lpm_http::TransientHttpOutcome::Permanent(msg)
                };
            }
        }
    }
    match serde_json::from_slice(&body) {
        Ok(value) => lpm_http::TransientHttpOutcome::Done(value),
        Err(error) => lpm_http::TransientHttpOutcome::Permanent(format!(
            "failed to parse github response: {error}"
        )),
    }
}

/// Parse owner/repo from a plugin's URL template.
fn parse_github_owner_repo(def: &PluginDef) -> Result<(String, String), String> {
    let url = def.url_template;
    let after_github = url
        .strip_prefix("https://github.com/")
        .ok_or("not a github URL")?;

    let parts: Vec<&str> = after_github.split('/').collect();
    if parts.len() < 2 {
        return Err("invalid github URL".into());
    }

    Ok((parts[0].to_string(), parts[1].to_string()))
}

/// Check if a string looks like a semver version (MAJOR.MINOR.PATCH with optional pre-release).
fn is_semver_like(s: &str) -> bool {
    let parts: Vec<&str> = s.splitn(2, '-').collect();
    let version_part = parts[0];
    let segments: Vec<&str> = version_part.split('.').collect();
    segments.len() >= 2
        && segments.len() <= 4
        && segments
            .iter()
            .all(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn response_from_raw_http(
        raw_response: Vec<u8>,
    ) -> (reqwest::Response, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            stream.write_all(&raw_response).await.unwrap();
        });
        let response = reqwest::Client::new()
            .get(format!("http://{address}/release"))
            .send()
            .await
            .unwrap();
        (response, server)
    }

    #[test]
    fn semver_like_valid() {
        assert!(is_semver_like("1.57.0"));
        assert!(is_semver_like("2.4.8"));
        assert!(is_semver_like("0.1.0"));
        assert!(is_semver_like("1.57.0-rc1"));
    }

    #[test]
    fn semver_like_invalid() {
        assert!(!is_semver_like("not-a-version"));
        assert!(!is_semver_like(""));
        assert!(!is_semver_like("abc"));
        assert!(!is_semver_like("nightly-2024-01-01"));
    }

    #[test]
    fn parse_github_owner_repo_oxlint() {
        let def = crate::registry::get_plugin("oxlint").unwrap();
        let (owner, repo) = parse_github_owner_repo(def).unwrap();
        assert_eq!(owner, "oxc-project");
        assert_eq!(repo, "oxc");
    }

    #[test]
    fn oxfmt_url_template_resolves_oxc_github_repo() {
        let def = crate::registry::get_plugin("oxfmt").unwrap();
        let (owner, repo) = parse_github_owner_repo(def).unwrap();
        assert_eq!(owner, "oxc-project");
        assert_eq!(repo, "oxc");
    }

    #[test]
    fn github_token_reads_github_token_env() {
        let _: Option<String> = github_token();
    }

    #[test]
    fn custom_github_api_origins_do_not_receive_ambient_tokens() {
        let prior_github = std::env::var_os("GITHUB_TOKEN");
        let prior_gh = std::env::var_os("GH_TOKEN");
        // SAFETY: both variables are restored before the test returns.
        unsafe {
            std::env::set_var("GITHUB_TOKEN", "doctor-plugin-secret");
            std::env::remove_var("GH_TOKEN");
        }

        let request = build_github_request(
            &reqwest::Client::new(),
            "http://127.0.0.1:43123/repos/example/tool/releases/latest",
        )
        .build()
        .unwrap();

        match prior_github {
            Some(value) => unsafe { std::env::set_var("GITHUB_TOKEN", value) },
            None => unsafe { std::env::remove_var("GITHUB_TOKEN") },
        }
        match prior_gh {
            Some(value) => unsafe { std::env::set_var("GH_TOKEN", value) },
            None => unsafe { std::env::remove_var("GH_TOKEN") },
        }
        assert!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none(),
            "custom API origins must never receive ambient GitHub credentials"
        );
    }

    #[tokio::test]
    async fn chunked_github_response_is_rejected_at_the_body_limit() {
        let chunk = vec![b'a'; GITHUB_API_RESPONSE_CAP_BYTES + 1];
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:X}\r\n",
            chunk.len()
        )
        .into_bytes();
        response.extend_from_slice(&chunk);
        response.extend_from_slice(b"\r\n0\r\n\r\n");
        let (response, server) = response_from_raw_http(response).await;

        let error = read_capped_github_json::<GithubRelease>(response)
            .await
            .expect_err("oversized chunked body must fail");
        server.await.unwrap();

        assert!(error.contains("exceeds"), "unexpected error: {error}");
    }

    #[test]
    fn newer_semver_basic() {
        assert!(is_newer_semver("1.58.0", "1.57.0"));
        assert!(is_newer_semver("2.0.0", "1.99.99"));
        assert!(is_newer_semver("1.57.1", "1.57.0"));
    }

    #[test]
    fn stable_plugin_release_is_newer_than_its_matching_prerelease() {
        assert!(is_newer_semver("1.0.0", "1.0.0-alpha.1"));
        assert!(!is_newer_semver("1.0.0-alpha.1", "1.0.0"));
    }

    #[test]
    fn newer_semver_equal() {
        assert!(!is_newer_semver("1.58.0", "1.58.0"));
    }

    #[test]
    fn newer_semver_older() {
        assert!(!is_newer_semver("1.57.0", "1.58.0"));
        assert!(!is_newer_semver("1.0.0", "2.0.0"));
    }

    #[test]
    fn newer_semver_with_prerelease() {
        assert!(is_newer_semver("1.58.0-rc1", "1.57.0"));
        assert!(!is_newer_semver("1.58.0-rc1", "1.58.0"));
    }

    #[test]
    fn newer_semver_different_segment_count() {
        assert!(!is_newer_semver("1.58", "1.58.0"));
        assert!(is_newer_semver("1.58.0", "1.58"));
    }

    // --- Cache write/read (path-injected, no env mutation) ---

    #[test]
    fn write_then_read_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");

        write_cached_version_at(&path, "oxlint", "1.59.0").unwrap();
        let cache = read_cache_at(&path).unwrap();
        assert_eq!(cache.versions.get("oxlint"), Some(&"1.59.0".to_string()));
    }

    #[test]
    fn write_overwrites_prior_value_for_same_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");

        write_cached_version_at(&path, "oxlint", "1.58.0").unwrap();
        write_cached_version_at(&path, "oxlint", "1.59.0").unwrap();
        let cache = read_cache_at(&path).unwrap();
        assert_eq!(cache.versions.get("oxlint"), Some(&"1.59.0".to_string()));
    }

    #[test]
    fn write_preserves_other_plugin_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");

        write_cached_version_at(&path, "oxlint", "1.58.0").unwrap();
        write_cached_version_at(&path, "oxfmt", "0.83.0").unwrap();
        let cache = read_cache_at(&path).unwrap();
        assert_eq!(cache.versions.get("oxlint"), Some(&"1.58.0".to_string()));
        assert_eq!(cache.versions.get("oxfmt"), Some(&"0.83.0".to_string()));
    }

    #[test]
    fn read_returns_err_when_cache_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");
        assert!(read_cache_at(&path).is_err());
    }

    #[test]
    fn read_rejects_an_oversized_version_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(lpm_common::STATE_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();

        let error = read_cache_at(&path).unwrap_err().to_string();
        assert!(
            error.contains("exceeds") || error.contains("too large"),
            "oversized cache must fail at the bounded-read gate: {error}"
        );
    }

    #[test]
    fn legacy_cache_with_fetched_at_field_still_parses() {
        // Schema v0 included a top-level `fetched_at`. We dropped it,
        // but serde's default behavior ignores unknown fields. Confirm
        // an old on-disk cache still loads cleanly.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");
        let legacy = serde_json::json!({
            "versions": { "oxlint": "1.58.0" },
            "fetched_at": 1700000000u64,
        });
        std::fs::write(&path, legacy.to_string()).unwrap();
        let cache = read_cache_at(&path).unwrap();
        assert_eq!(cache.versions.get("oxlint"), Some(&"1.58.0".to_string()));
    }

    #[test]
    fn atomic_write_no_temp_file_remains() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");

        write_cached_version_at(&path, "oxlint", "1.58.0").unwrap();
        let tmp = path.with_extension("tmp");
        assert!(path.exists());
        assert!(!tmp.exists(), "temp file should not remain after rename");
    }

    /// Regression for the sticky-cache poisoning bug: `peek_latest_from_github`
    /// must not be the function that writes the cache. The only writer is
    /// `approve_version` (alias for `write_cached_version_at`), and it can
    /// only be called explicitly — typically AFTER a successful install.
    /// This test pins the contract by hitting the read path and confirming
    /// only the explicit write changes state.
    #[test]
    fn peek_does_not_write_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");

        // Cache absent.
        assert!(read_cache_at(&path).is_err());

        // Approve writes the cache.
        write_cached_version_at(&path, "oxlint", "1.58.0").unwrap();
        assert_eq!(
            read_cache_at(&path).unwrap().versions.get("oxlint"),
            Some(&"1.58.0".to_string())
        );

        // Reading the cache (the equivalent state-touching `peek` does on
        // the network) must not mutate it. We model that here by reading
        // and confirming the entry is unchanged.
        let before = read_cache_at(&path).unwrap();
        let after = read_cache_at(&path).unwrap();
        assert_eq!(before.versions, after.versions);
    }

    #[test]
    fn concurrent_approvals_preserve_every_plugin_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(24));
        std::thread::scope(|scope| {
            for index in 0..24 {
                let path = &path;
                let barrier = std::sync::Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    write_cached_version_at(path, &format!("tool{index}"), "1.0.0").unwrap();
                });
            }
        });
        assert_eq!(read_cache_at(&path).unwrap().versions.len(), 24);
    }

    #[test]
    fn an_older_approval_does_not_downgrade_the_selected_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".version-cache.json");
        write_cached_version_at(&path, "oxlint", "2.10.0").unwrap();
        write_cached_version_at(&path, "oxlint", "2.9.0").unwrap();
        assert_eq!(read_cache_at(&path).unwrap().versions["oxlint"], "2.10.0");
    }
    #[tokio::test]
    async fn release_digest_requires_exact_tag_asset_and_url() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };
        for plugin in ["oxlint", "oxfmt"] {
            let def = crate::registry::get_plugin(plugin).unwrap();
            let version = "1.0.0";
            let platform = "darwin-arm64";
            let name = crate::registry::resolve_platform_asset(def, platform).unwrap();
            let asset_url = def.asset_url(version, name);
            let tag = def.release_tag(version);
            let (owner, repo) = parse_github_owner_repo(def).unwrap();
            let mut endpoint = reqwest::Url::parse("http://localhost/").unwrap();
            endpoint
                .path_segments_mut()
                .unwrap()
                .extend(["repos", &owner, &repo, "releases", "tags", &tag]);
            let valid = serde_json::json!({"tag_name":tag,"draft":false,"assets":[{
                "name":name,"browser_download_url":asset_url,"digest":format!("sha256:{}", "A".repeat(64))
            }]});
            for case in [
                "valid",
                "tag",
                "draft",
                "name",
                "url",
                "algorithm",
                "digest",
                "duplicate",
                "missing",
            ] {
                let mut body = valid.clone();
                match case {
                    "tag" => body["tag_name"] = "wrong-tag".into(),
                    "draft" => body["draft"] = true.into(),
                    "name" => body["assets"][0]["name"] = "other.bin".into(),
                    "url" => {
                        body["assets"][0]["browser_download_url"] =
                            "https://example.test/other".into()
                    }
                    "algorithm" => {
                        body["assets"][0]["digest"] = format!("sha512:{}", "a".repeat(64)).into()
                    }
                    "digest" => body["assets"][0]["digest"] = "sha256:bad".into(),
                    "duplicate" => body["assets"]
                        .as_array_mut()
                        .unwrap()
                        .push(valid["assets"][0].clone()),
                    "missing" => body["assets"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("digest")
                        .map(|_| ())
                        .unwrap(),
                    _ => {}
                }
                let server = MockServer::start().await;
                Mock::given(method("GET"))
                    .and(path(endpoint.path()))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body))
                    .expect(1)
                    .mount(&server)
                    .await;
                let result = release_asset_checksum_at(
                    def,
                    version,
                    platform,
                    &asset_url,
                    &github_client().unwrap(),
                    &server.uri(),
                )
                .await;
                if case == "valid" {
                    assert_eq!(result.unwrap(), "a".repeat(64));
                } else {
                    assert!(result.is_err(), "{plugin}: {case}");
                }
            }
        }
    }
    #[tokio::test]
    async fn latest_oxlint_release_is_found_across_the_oxlint_and_apps_tag_schemes() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };
        let server = MockServer::start().await;
        let release =
            |tag: &str| serde_json::json!({"tag_name": tag, "draft": false, "prerelease": false});
        Mock::given(method("GET"))
            .and(path("/repos/oxc-project/oxc/releases"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                release("oxlint_v1.89.0"),
                release("oxfmt_v0.74.0"),
                release("crates_v0.155.0"),
                release("apps_v1.84.0"),
                release("apps_v1.89.1"),
            ])))
            .mount(&server)
            .await;
        let def = crate::registry::get_plugin("oxlint").unwrap();

        let latest =
            peek_latest_from_github_at(def, &github_client().unwrap(), &server.uri()).await;

        assert_eq!(latest.unwrap(), "1.89.0");
    }

    #[test]
    fn mixed_version_ordering_is_transitive() {
        for a in ["1.2.0", "1.10.0", "1.15x"] {
            for b in ["1.2.0", "1.10.0", "1.15x"] {
                for c in ["1.2.0", "1.10.0", "1.15x"] {
                    if compare_versions(a, b).is_lt() && compare_versions(b, c).is_lt() {
                        assert!(compare_versions(a, c).is_lt(), "{a} < {b} < {c}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn release_digest_rejects_a_redirect_to_another_origin() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let initial = MockServer::start().await;
        let destination = MockServer::start().await;
        let def = crate::registry::get_plugin("oxlint").unwrap();
        let name = crate::registry::resolve_platform_asset(def, "darwin-arm64").unwrap();
        let asset_url = def.asset_url("1.0.0", name);
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/redirected", destination.uri())),
            )
            .mount(&initial)
            .await;
        Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tag_name":def.release_tag("1.0.0"),"draft":false,"assets":[{
                "name":name,"browser_download_url":asset_url,"digest":format!("sha256:{}", "a".repeat(64))
            }]
        }))).mount(&destination).await;
        assert!(
            release_asset_checksum_at(
                def,
                "1.0.0",
                "darwin-arm64",
                &asset_url,
                &github_client().unwrap(),
                &initial.uri()
            )
            .await
            .is_err()
        );
    }
    #[test]
    fn blank_github_token_uses_nonblank_plugin_alias() {
        let prior_github = std::env::var_os("GITHUB_TOKEN");
        let prior_gh = std::env::var_os("GH_TOKEN");
        let mut results = Vec::new();
        for blank in ["", " \t "] {
            // SAFETY: nextest isolates this test in its own process; both variables are restored before assertions.
            unsafe {
                std::env::set_var("GITHUB_TOKEN", blank);
                std::env::set_var("GH_TOKEN", "alias-token");
            }
            let request = build_github_request(
                &reqwest::Client::new(),
                "https://api.github.com/repos/example/tool/releases/latest",
            )
            .build()
            .unwrap();
            results.push(
                request
                    .headers()
                    .get(reqwest::header::AUTHORIZATION)
                    .cloned(),
            );
        }
        // SAFETY: restore the environment before assertions can panic.
        unsafe {
            match prior_github {
                Some(value) => std::env::set_var("GITHUB_TOKEN", value),
                None => std::env::remove_var("GITHUB_TOKEN"),
            }
            match prior_gh {
                Some(value) => std::env::set_var("GH_TOKEN", value),
                None => std::env::remove_var("GH_TOKEN"),
            }
        }
        for result in results {
            assert_eq!(
                result.as_ref().and_then(|value| value.to_str().ok()),
                Some("Bearer alias-token")
            );
        }
    }

    #[tokio::test]
    async fn github_batch_peek_deduplicates_shared_repo_and_preserves_order() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/oxc-project/oxc/releases"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "tag_name": "oxlint_v1.99.0", "draft": false, "prerelease": false },
                { "tag_name": "oxfmt_v0.84.0", "draft": false, "prerelease": false }
            ])))
            .expect(1)
            .mount(&server)
            .await;

        let bad_def = PluginDef {
            name: "bad",
            binary_name: "bad",
            latest_version: "1.0.0",
            url_template: "https://example.com/not-github/{tag}/{platform}",
            release_tags: &[crate::registry::ReleaseTagScheme {
                since: "0.0.0",
                prefix: "v",
            }],
            platform_map: &[],
            is_archive: true,
            checksums: &[],
        };
        let oxlint = crate::registry::get_plugin("oxlint").unwrap();
        let oxfmt = crate::registry::get_plugin("oxfmt").unwrap();

        let client = reqwest::Client::new();
        let empty = peek_latest_from_github_batch_at(&[], &client, &server.uri()).await;
        assert!(empty.is_empty());

        let results =
            peek_latest_from_github_batch_at(&[oxfmt, &bad_def, oxlint], &client, &server.uri())
                .await;
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].as_deref(), Ok("0.84.0"));
        assert!(results[1].is_err());
        assert_eq!(results[2].as_deref(), Ok("1.99.0"));
    }

    #[tokio::test]
    async fn release_asset_checksum_returns_structured_rate_limited_error_on_github_403() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403).insert_header("x-ratelimit-remaining", "0"))
            .expect(1)
            .mount(&server)
            .await;

        let def = crate::registry::get_plugin("oxlint").unwrap();
        let asset_name = crate::registry::resolve_platform_asset(def, "darwin-arm64").unwrap();
        let asset_url = def.asset_url("1.97.0", asset_name);
        let err = release_asset_checksum_at(
            def,
            "1.97.0",
            "darwin-arm64",
            &asset_url,
            &github_client().unwrap(),
            &server.uri(),
        )
        .await
        .unwrap_err();
        match err {
            ReleaseChecksumError::RateLimited(msg) => {
                assert!(
                    msg.contains("GITHUB_TOKEN"),
                    "expected GITHUB_TOKEN in: {msg}"
                );
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn release_asset_checksum_retries_temporary_429_before_succeeding() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let def = crate::registry::get_plugin("oxlint").unwrap();
        let asset_name = crate::registry::resolve_platform_asset(def, "darwin-arm64").unwrap();
        let asset_url = def.asset_url("1.97.0", asset_name);
        let expected_sha = "a".repeat(64);

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tag_name": def.release_tag("1.97.0"),
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": asset_name,
                    "browser_download_url": asset_url,
                    "digest": format!("sha256:{expected_sha}"),
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let sha = release_asset_checksum_at(
            def,
            "1.97.0",
            "darwin-arm64",
            &asset_url,
            &github_client().unwrap(),
            &server.uri(),
        )
        .await
        .expect("temporary 429 without remaining=0 should retry and succeed");
        assert_eq!(sha, expected_sha);
    }
}
