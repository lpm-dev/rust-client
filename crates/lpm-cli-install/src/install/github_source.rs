use super::*;
use lpm_common::integrity::{HashAlgorithm, Integrity, IntegrityHasher};
use reqwest::{StatusCode, Url};
use serde::Deserialize;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const GITHUB_API_BASE: &str = "https://api.github.com/";
const GITHUB_CODELOAD_BASE: &str = "https://codeload.github.com/";
const GITHUB_GIT_BASE: &str = "https://github.com/";
const MAX_GITHUB_API_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_GITHUB_ARCHIVE_BYTES: u64 = lpm_registry::MAX_COMPRESSED_TARBALL_SIZE;
const MAX_GITHUB_REDIRECTS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GitHubRepository {
    owner: String,
    repository: String,
    pub(super) canonical_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedGitHubSource {
    pub(super) locked_source: String,
    pub(super) commit: String,
    pub(super) archive_url: String,
}

#[derive(Debug, Clone)]
struct GitHubEndpoints {
    api: Url,
    codeload: Url,
    git: Option<Url>,
}

#[derive(Debug, Deserialize)]
struct GitHubCommitResponse {
    sha: String,
}

pub(super) fn canonicalize_github_repository(url: &str) -> Result<GitHubRepository, LpmError> {
    let raw_url = url.strip_prefix("git+").ok_or_else(|| {
        LpmError::DependencySource(
            "GitHub dependency URL must use the git+https scheme".to_string(),
        )
    })?;
    let parsed = Url::parse(raw_url).map_err(|_| {
        LpmError::DependencySource("GitHub dependency URL is malformed or unsupported".to_string())
    })?;

    if parsed.scheme() != "https" || parsed.host_str() != Some("github.com") {
        return Err(LpmError::DependencySource(
            "only public git+https://github.com dependencies are supported".to_string(),
        ));
    }
    if parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(LpmError::DependencySource(
            "GitHub dependency URLs cannot contain credentials, ports, query parameters, or fragments"
                .to_string(),
        ));
    }
    if raw_url.contains('%') {
        return Err(LpmError::DependencySource(
            "percent-encoded GitHub repository paths are not supported".to_string(),
        ));
    }

    let segments = parsed
        .path_segments()
        .map(|segments| segments.collect::<Vec<_>>())
        .unwrap_or_default();
    if segments.len() != 2 {
        return Err(LpmError::DependencySource(
            "GitHub dependency URL must identify exactly one owner/repository pair".to_string(),
        ));
    }
    let owner = segments[0];
    let repository = segments[1].strip_suffix(".git").unwrap_or(segments[1]);
    if !is_github_component(owner) || !is_github_component(repository) {
        return Err(LpmError::DependencySource(
            "GitHub dependency owner or repository contains unsupported characters".to_string(),
        ));
    }

    Ok(GitHubRepository {
        owner: owner.to_string(),
        repository: repository.to_string(),
        canonical_source: format!("git+https://github.com/{owner}/{repository}.git"),
    })
}

pub(super) fn normalize_github_request(
    url: &str,
    reference: Option<&str>,
) -> Result<(GitHubRepository, Option<String>), LpmError> {
    let repository = canonicalize_github_repository(url)?;
    let parsed_ref = parse_yarn_git_reference(&repository, reference)?;
    let original_ref = validate_git_reference(parsed_ref.as_deref())?;
    let normalized_ref = original_ref.map(|reference| {
        if is_full_commit(&reference) {
            reference.to_ascii_lowercase()
        } else {
            reference
        }
    });
    Ok((repository, normalized_ref))
}

fn parse_yarn_git_reference(
    repository: &GitHubRepository,
    reference: Option<&str>,
) -> Result<Option<String>, LpmError> {
    let Some(raw) = reference else {
        return Ok(None);
    };
    for part in raw.split('&') {
        if let Some(workspace) = part.strip_prefix("workspace=") {
            return Err(LpmError::DependencySource(format!(
                "GitHub dependency `{}/{}` uses unsupported Yarn `#workspace={workspace}` fragment; LPM does not support installing a workspace subdirectory from a Git URL",
                repository.owner, repository.repository
            )));
        }
    }
    lpm_resolver::specifier::normalize_yarn_git_fragment(raw).map_err(|reason| {
        LpmError::DependencySource(format!(
            "GitHub dependency `{}/{}` has invalid Yarn Git fragment `#{raw}`: {reason}",
            repository.owner, repository.repository
        ))
    })
}

#[cfg(test)]
#[allow(dead_code)]
pub(super) async fn resolve_github_source(
    url: &str,
    reference: Option<&str>,
) -> Result<ResolvedGitHubSource, LpmError> {
    let (repository, original_ref) = normalize_github_request(url, reference)?;
    resolve_normalized_github_source(&repository, original_ref.as_deref()).await
}

pub(super) async fn resolve_normalized_github_source(
    repository: &GitHubRepository,
    normalized_ref: Option<&str>,
) -> Result<ResolvedGitHubSource, LpmError> {
    let endpoints = GitHubEndpoints::from_env()?;
    let commit = match normalized_ref {
        Some(reference) if is_full_commit(reference) => reference.to_ascii_lowercase(),
        reference => {
            resolve_github_commit(repository, reference.unwrap_or("HEAD"), &endpoints).await?
        }
    };
    let archive_url = endpoints.archive_url(repository, &commit)?;
    let locked_source = format!("{}#{commit}", repository.canonical_source);

    Ok(ResolvedGitHubSource {
        locked_source,
        commit,
        archive_url,
    })
}

pub fn github_archive_url(locked_source: &str) -> Result<String, LpmError> {
    let (url, commit) = locked_source.rsplit_once('#').ok_or_else(|| {
        LpmError::Lockfile("locked GitHub dependency is missing its resolved commit".to_string())
    })?;
    if !is_full_commit(commit) || commit.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(LpmError::Lockfile(
            "locked GitHub dependency has an invalid commit".to_string(),
        ));
    }
    let repository = canonicalize_github_repository(url)?;
    GitHubEndpoints::from_env()?.archive_url(&repository, commit)
}

pub fn download_github_archive_to_file<'fut>(
    archive_url: &'fut str,
    expected_integrity: Option<&'fut str>,
) -> lpm_common::BoxFuture<'fut, Result<lpm_registry::DownloadedTarball, LpmError>> {
    Box::pin(async move {
        let endpoints = GitHubEndpoints::from_env()?;
        let url = Url::parse(archive_url).map_err(|_| {
            LpmError::Lockfile("locked GitHub archive URL is malformed".to_string())
        })?;
        if !endpoints.codeload_url_is_allowed(&url) {
            return Err(LpmError::Lockfile(
                "locked GitHub archive URL is outside the configured direct GitHub origin"
                    .to_string(),
            ));
        }
        let expected = expected_integrity.map(lpm_common::Sri::parse).transpose()?;

        let client = github_http_client()?;
        let mut body_retry = lpm_registry::TarballBodyRetry::default();
        let spooled = loop {
            match spool_github_archive(&client, &url, &endpoints, expected.as_ref()).await {
                Ok(spooled) => break spooled,
                Err(error) => body_retry.before_retry(error).await?,
            }
        };
        let SpooledGitHubArchive {
            file,
            sha512_integrity,
            expected_computed,
            compressed_size,
            spool_reservation,
        } = spooled;
        let sha512_sri = sha512_integrity.to_string();
        let sri = match expected {
            Some(expected) => {
                let computed = match expected.strongest_algorithm() {
                    HashAlgorithm::Sha512 => &sha512_integrity,
                    HashAlgorithm::Sha384 | HashAlgorithm::Sha256 | HashAlgorithm::Sha1 => {
                        expected_computed
                            .as_ref()
                            .expect("non-SHA-512 expected integrity is hashed while spooling")
                    }
                };
                expected.verify_integrity(computed)?;
                computed.to_string()
            }
            None => sha512_sri.clone(),
        };

        lpm_registry::DownloadedTarball::new(
            file,
            sri,
            sha512_sri,
            compressed_size,
            spool_reservation,
        )
    })
}

struct SpooledGitHubArchive {
    file: tempfile::NamedTempFile,
    sha512_integrity: Integrity,
    expected_computed: Option<Integrity>,
    compressed_size: u64,
    spool_reservation: lpm_registry::CompressedTarballSpoolReservation,
}

fn is_http_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn codeload_archive_subject(endpoints: &GitHubEndpoints, url: &Url) -> String {
    if endpoints.codeload_url_is_allowed(url) {
        let rel = &url.path()[endpoints.codeload.path().len()..];
        let segs: Vec<&str> = rel.split('/').collect();
        if let [owner, repo, ..] = segs.as_slice()
            && is_github_component(owner)
            && is_github_component(repo)
        {
            return format!("{owner}/{repo}");
        }
    }
    lpm_common::safe_url_origin(url.as_str())
}

/// One request for a GitHub archive. Connection failures, server errors, and
/// interrupted bodies are transient; everything else is final. Follows bounded
/// same-origin codeload redirects (e.g. renamed repositories) only when the
/// commit SHA is unchanged.
async fn spool_github_archive(
    client: &reqwest::Client,
    url: &Url,
    endpoints: &GitHubEndpoints,
    expected_integrity: Option<&lpm_common::Sri>,
) -> Result<SpooledGitHubArchive, lpm_registry::TarballBodyError> {
    use lpm_registry::TarballBodyError;

    let expected_commit = codeload_archive_commit(endpoints, url).map(str::to_owned);
    let subject = codeload_archive_subject(endpoints, url);
    let mut current_url = url.clone();
    let mut response = {
        let mut hops = 0usize;
        loop {
            let resp = client
                .get(current_url.clone())
                .header(reqwest::header::USER_AGENT, "lpm-rs")
                .send()
                .await
                .map_err(|error| {
                    TarballBodyError::Transport(LpmError::Network(format!(
                        "GitHub archive request for {subject} failed: {}",
                        lpm_http::display_error(&error)
                    )))
                })?;
            let status = resp.status();
            if is_http_redirect(status) {
                let next_url = resolve_redirect_target(
                    &resp,
                    &current_url,
                    status,
                    "GitHub archive",
                    &subject,
                )
                .map_err(TarballBodyError::Fatal)?;
                if hops >= MAX_GITHUB_REDIRECTS
                    || !allowed_codeload_redirect(endpoints, &next_url, expected_commit.as_deref())
                {
                    return Err(TarballBodyError::Fatal(LpmError::Http {
                        status: status.as_u16(),
                        message: format!(
                            "GitHub archive for {subject} refused an unexpected redirect to {}",
                            lpm_common::safe_url_origin(next_url.as_str())
                        ),
                    }));
                }
                current_url = next_url;
                hops += 1;
                continue;
            }
            if let Err(error) = github_http_error(&resp, "GitHub archive", &subject, false, false) {
                return Err(if status.is_server_error() {
                    TarballBodyError::Transport(error)
                } else {
                    TarballBodyError::Fatal(error)
                });
            }
            break resp;
        }
    };
    if response
        .content_length()
        .is_some_and(|length| length > MAX_GITHUB_ARCHIVE_BYTES)
    {
        return Err(response_size_error("GitHub archive", MAX_GITHUB_ARCHIVE_BYTES).into());
    }
    let spool_reservation = lpm_registry::reserve_compressed_tarball_spool(
        response.content_length(),
        MAX_GITHUB_ARCHIVE_BYTES,
    )
    .await?;

    let mut file = tempfile::NamedTempFile::new().map_err(LpmError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(LpmError::Io)?;
    }
    use sha2::Digest;

    let mut sha512 = sha2::Sha512::new();
    let mut expected_hasher = expected_integrity
        .filter(|expected| expected.strongest_algorithm() != HashAlgorithm::Sha512)
        .map(lpm_common::Sri::hasher);
    let mut compressed_size = 0_u64;
    while let Some(chunk) = super::fetch::next_body_chunk(&mut response)
        .await
        .map_err(|error| {
            TarballBodyError::Transport(LpmError::Network(format!(
                "failed to read GitHub archive response: {error}"
            )))
        })?
    {
        compressed_size = compressed_size
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| response_size_error("GitHub archive", MAX_GITHUB_ARCHIVE_BYTES))?;
        if compressed_size > MAX_GITHUB_ARCHIVE_BYTES {
            return Err(response_size_error("GitHub archive", MAX_GITHUB_ARCHIVE_BYTES).into());
        }
        spool_reservation.ensure_size(compressed_size)?;
        sha512.update(&chunk);
        if let Some(hasher) = expected_hasher.as_mut() {
            hasher.update(&chunk);
        }
        std::io::Write::write_all(&mut file, &chunk).map_err(LpmError::Io)?;
    }
    std::io::Write::flush(&mut file).map_err(LpmError::Io)?;
    let sha512_integrity = Integrity {
        algorithm: HashAlgorithm::Sha512,
        hash: sha512.finalize().to_vec(),
    };
    let expected_computed = expected_hasher.map(IntegrityHasher::finish);
    Ok(SpooledGitHubArchive {
        file,
        sha512_integrity,
        expected_computed,
        compressed_size,
        spool_reservation,
    })
}

fn github_api_auth_header() -> Option<(reqwest::header::HeaderValue, &'static str)> {
    let (var_name, token) = std::env::var("GH_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| ("GH_TOKEN", v))
        .or_else(|| {
            std::env::var("GITHUB_TOKEN")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(|v| ("GITHUB_TOKEN", v))
        })?;
    let mut value =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token.trim())).ok()?;
    value.set_sensitive(true);
    Some((value, var_name))
}

async fn resolve_github_commit(
    repository: &GitHubRepository,
    reference: &str,
    endpoints: &GitHubEndpoints,
) -> Result<String, LpmError> {
    let subject = format!("{}/{}", repository.owner, repository.repository);
    let initial_url = endpoints.commit_url(repository, reference)?;
    let mut current_url = initial_url.clone();
    let client = github_http_client()?;
    let auth_header = github_api_auth_header();
    let mut use_auth = auth_header.is_some();
    let mut retried_unauthenticated_after_var: Option<&'static str> = None;

    let mut hops = 0usize;
    let mut response = loop {
        let mut request = client
            .get(current_url.clone())
            .header(reqwest::header::USER_AGENT, "lpm-rs")
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if use_auth
            && let Some((auth, _)) = auth_header.as_ref()
            && same_origin(&endpoints.api, &current_url)
        {
            request = request.header(reqwest::header::AUTHORIZATION, auth.clone());
        }
        let resp = request.send().await.map_err(|error| {
            LpmError::Network(format!(
                "GitHub commit resolution for {subject} failed: {}",
                lpm_http::display_error(&error)
            ))
        })?;
        let status = resp.status();
        if is_http_redirect(status) {
            let next_url = resolve_redirect_target(
                &resp,
                &current_url,
                status,
                "GitHub commit resolution",
                &subject,
            )?;
            if hops >= MAX_GITHUB_REDIRECTS
                || !allowed_github_api_redirect(&endpoints.api, &next_url, reference)
            {
                return Err(LpmError::Http {
                    status: status.as_u16(),
                    message: format!(
                        "GitHub commit resolution for {subject} refused an unexpected redirect to {}",
                        lpm_common::safe_url_origin(next_url.as_str())
                    ),
                });
            }
            current_url = next_url;
            hops += 1;
            continue;
        }
        if use_auth
            && (status == StatusCode::UNAUTHORIZED
                || (status == StatusCode::FORBIDDEN && !is_github_rate_limited(&resp)))
        {
            use_auth = false;
            retried_unauthenticated_after_var = auth_header.as_ref().map(|(_, name)| *name);
            current_url = initial_url.clone();
            hops = 0;
            continue;
        }
        if is_github_rate_limited(&resp) {
            if let Some(git_base) = endpoints.git.as_ref()
                && let Ok(Some(commit)) = resolve_github_commit_via_git_smart_http(
                    &client, repository, reference, git_base,
                )
                .await
            {
                return Ok(commit);
            }
            return Err(github_rate_limit_error(
                &resp,
                &subject,
                true,
                use_auth,
                retried_unauthenticated_after_var,
            ));
        }
        if let Err(err) =
            github_http_error(&resp, "GitHub commit resolution", &subject, true, use_auth)
        {
            if let Some(var_name) = retried_unauthenticated_after_var
                && matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                )
            {
                return Err(LpmError::Http {
                    status: status.as_u16(),
                    message: format!(
                        "GitHub commit resolution for {subject} failed with HTTP status {} \
                         (an ambient `{var_name}` token was rejected and unauthenticated retry also failed)",
                        status.as_u16()
                    ),
                });
            }
            return Err(err);
        }
        break resp;
    };

    let body = read_response_body_limited(
        &mut response,
        MAX_GITHUB_API_RESPONSE_BYTES as u64,
        "GitHub commit metadata",
    )
    .await?;
    let response: GitHubCommitResponse = serde_json::from_slice(&body).map_err(|_| {
        LpmError::DependencySource(format!(
            "GitHub commit response for {subject} was not valid metadata"
        ))
    })?;
    if !is_full_commit(&response.sha) {
        return Err(LpmError::DependencySource(format!(
            "GitHub commit response for {subject} did not contain a full commit SHA"
        )));
    }
    Ok(response.sha.to_ascii_lowercase())
}

fn is_github_rate_limited(response: &reqwest::Response) -> bool {
    let status = response.status();
    if status == StatusCode::TOO_MANY_REQUESTS {
        return true;
    }
    if status == StatusCode::FORBIDDEN {
        let remaining_zero = response
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "0");
        if remaining_zero
            || response
                .headers()
                .contains_key(reqwest::header::RETRY_AFTER)
        {
            return true;
        }
    }
    false
}

fn github_rate_limit_error(
    response: &reqwest::Response,
    subject: &str,
    is_api: bool,
    used_token: bool,
    rejected_auth_var: Option<&str>,
) -> LpmError {
    let wait_hint = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .or_else(|| {
            let reset = response
                .headers()
                .get("x-ratelimit-reset")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs();
            reset.checked_sub(now)
        })
        .map(|secs| {
            if secs >= 60 {
                format!(" (resets in ~{} min)", secs.div_ceil(60))
            } else {
                format!(" (resets in ~{secs}s)")
            }
        })
        .unwrap_or_default();
    let advice = if !is_api {
        "Retry after the rate-limit window resets.".to_string()
    } else if used_token {
        "Wait for the rate-limit window to reset, or pin a full 40-character commit SHA in package.json.".to_string()
    } else if let Some(var_name) = rejected_auth_var {
        format!(
            "An ambient `{var_name}` token was rejected and the unauthenticated retry hit GitHub's rate limit. \
             Update or unset `{var_name}` (with a valid token for 5,000 req/hr), or pin a full 40-character commit SHA in package.json."
        )
    } else {
        "Set `GH_TOKEN` or `GITHUB_TOKEN` for a higher quota (5,000 req/hr), or pin a full 40-character commit SHA in package.json.".to_string()
    };
    let kind = if is_api {
        "GitHub API rate limit exceeded while resolving"
    } else {
        "GitHub archive download rate limited for"
    };
    LpmError::Http {
        status: response.status().as_u16(),
        message: format!("{kind} `{subject}`{wait_hint}. {advice}"),
    }
}

const MAX_GIT_SMART_HTTP_REFS_BYTES: u64 = 16 * 1024 * 1024;

async fn resolve_github_commit_via_git_smart_http(
    client: &reqwest::Client,
    repository: &GitHubRepository,
    reference: &str,
    git_base: &Url,
) -> Result<Option<String>, LpmError> {
    let mut current_url = git_base
        .join(&format!(
            "{}/{}.git/info/refs?service=git-upload-pack",
            repository.owner, repository.repository
        ))
        .map_err(|_| LpmError::Internal("failed to build GitHub git refs URL".to_string()))?;

    let mut hops = 0usize;
    let mut response = loop {
        let resp = client
            .get(current_url.clone())
            .header(reqwest::header::USER_AGENT, "lpm-rs")
            .send()
            .await
            .map_err(|error| {
                LpmError::Network(format!(
                    "GitHub git refs lookup failed: {}",
                    lpm_http::display_error(&error)
                ))
            })?;
        let status = resp.status();
        if is_http_redirect(status) {
            let Some(location) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Ok(None);
            };
            let Ok(next_url) = current_url.join(location) else {
                return Ok(None);
            };
            if hops >= MAX_GITHUB_REDIRECTS || !allowed_git_smart_http_redirect(git_base, &next_url)
            {
                return Ok(None);
            }
            current_url = next_url;
            hops += 1;
            continue;
        }
        if !status.is_success() {
            return Ok(None);
        }
        break resp;
    };

    let body = read_response_body_limited(
        &mut response,
        MAX_GIT_SMART_HTTP_REFS_BYTES,
        "GitHub git refs",
    )
    .await?;
    Ok(parse_git_smart_http_refs(&body, reference))
}

fn allowed_git_smart_http_redirect(git_base: &Url, next_url: &Url) -> bool {
    if !same_origin(git_base, next_url)
        || !next_url.username().is_empty()
        || next_url.password().is_some()
        || next_url.fragment().is_some()
        || next_url.query() != Some("service=git-upload-pack")
        || !next_url.path().starts_with(git_base.path())
    {
        return false;
    }
    let rel = &next_url.path()[git_base.path().len()..];
    let segs: Vec<&str> = rel.split('/').collect();
    matches!(segs.as_slice(), [owner, repo_git, "info", "refs"]
        if is_github_component(owner)
            && is_github_component(repo_git.strip_suffix(".git").unwrap_or(repo_git)))
}

fn match_git_ref_priority(ref_name: &str, reference: &str) -> Option<usize> {
    if reference == "HEAD" {
        return (ref_name == "HEAD").then_some(0);
    }
    if reference.starts_with("refs/") {
        if ref_name.strip_suffix("^{}") == Some(reference) {
            return Some(0);
        }
        if ref_name == reference {
            return Some(1);
        }
        return None;
    }
    let rest = ref_name.strip_prefix("refs/")?;
    if rest.strip_suffix("^{}") == Some(reference) {
        return Some(0);
    }
    if rest == reference {
        return Some(1);
    }
    if let Some(tag) = rest.strip_prefix("tags/") {
        if tag.strip_suffix("^{}") == Some(reference) {
            return Some(2);
        }
        if tag == reference {
            return Some(3);
        }
    }
    if rest.strip_prefix("heads/") == Some(reference) {
        return Some(4);
    }
    None
}

fn parse_git_smart_http_refs(body: &[u8], reference: &str) -> Option<String> {
    let mut best: [Option<&str>; 5] = [None; 5];
    let mut offset = 0usize;
    while offset < body.len() {
        let len_end = offset.checked_add(4)?;
        let header = body.get(offset..len_end)?;
        let header_str = std::str::from_utf8(header).ok()?;
        let pkt_len = usize::from_str_radix(header_str, 16).ok()?;
        if pkt_len == 0 {
            offset = len_end;
            continue;
        }
        if pkt_len < 4 {
            return None;
        }
        let pkt_end = offset.checked_add(pkt_len)?;
        let payload = body.get(len_end..pkt_end)?;
        offset = pkt_end;

        if payload.starts_with(b"# service=") {
            continue;
        }
        let line_bytes = payload.split(|&b| b == 0).next().unwrap_or(payload);
        let Ok(line) = std::str::from_utf8(line_bytes) else {
            continue;
        };
        let line = line.trim_end_matches(['\r', '\n']);
        let Some((sha, ref_name)) = line.split_once(' ') else {
            continue;
        };
        if is_full_commit(sha)
            && !ref_name.is_empty()
            && let Some(priority) = match_git_ref_priority(ref_name, reference)
        {
            best[priority] = Some(sha);
        }
    }

    best.into_iter()
        .flatten()
        .next()
        .map(str::to_ascii_lowercase)
}

fn resolve_redirect_target(
    response: &reqwest::Response,
    current_url: &Url,
    status: StatusCode,
    operation: &str,
    subject: &str,
) -> Result<Url, LpmError> {
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| LpmError::Http {
            status: status.as_u16(),
            message: format!("{operation} for {subject} refused an unexpected redirect"),
        })?;
    current_url.join(location).map_err(|_| LpmError::Http {
        status: status.as_u16(),
        message: format!("{operation} for {subject} refused an unexpected redirect"),
    })
}

fn allowed_github_api_redirect(api_base: &Url, next_url: &Url, expected_reference: &str) -> bool {
    if !same_origin(api_base, next_url)
        || !next_url.username().is_empty()
        || next_url.password().is_some()
        || next_url.query().is_some()
        || next_url.fragment().is_some()
        || !next_url.path().starts_with(api_base.path())
    {
        return false;
    }
    let rel = &next_url.path()[api_base.path().len()..];
    let segs: Vec<&str> = rel.split('/').collect();
    let rest = match segs.as_slice() {
        ["repos", owner, repo, "commits", rest @ ..]
            if is_github_component(owner) && is_github_component(repo) =>
        {
            rest
        }
        ["repositories", id, "commits", rest @ ..]
            if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            rest
        }
        _ => return false,
    };
    if rest.is_empty() || rest.iter().any(|segment| segment.is_empty()) {
        return false;
    }
    let redirected_ref = rest.join("/");
    urlencoding::decode(&redirected_ref).is_ok_and(|decoded| decoded == expected_reference)
}

fn codeload_archive_commit<'a>(endpoints: &GitHubEndpoints, url: &'a Url) -> Option<&'a str> {
    if !endpoints.codeload_url_is_allowed(url) {
        return None;
    }
    let rel = &url.path()[endpoints.codeload.path().len()..];
    let segs: Vec<&str> = rel.split('/').collect();
    match segs.as_slice() {
        [owner, repo, "tar.gz", commit]
            if is_github_component(owner)
                && is_github_component(repo)
                && is_full_commit(commit) =>
        {
            Some(commit)
        }
        _ => None,
    }
}

fn allowed_codeload_redirect(
    endpoints: &GitHubEndpoints,
    next_url: &Url,
    expected_commit: Option<&str>,
) -> bool {
    if !endpoints.codeload_url_is_allowed(next_url)
        || !next_url.username().is_empty()
        || next_url.password().is_some()
        || next_url.query().is_some()
        || next_url.fragment().is_some()
    {
        return false;
    }
    let Some(expected) = expected_commit else {
        return false;
    };
    codeload_archive_commit(endpoints, next_url)
        .is_some_and(|commit| commit.eq_ignore_ascii_case(expected))
}

async fn read_response_body_limited(
    response: &mut reqwest::Response,
    limit: u64,
    operation: &str,
) -> Result<Vec<u8>, LpmError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit)
    {
        return Err(response_size_error(operation, limit));
    }
    let initial_capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0);
    let mut body = Vec::with_capacity(initial_capacity);
    while let Some(chunk) = super::fetch::next_body_chunk(response)
        .await
        .map_err(|error| {
            LpmError::Network(format!("failed to read {operation} response: {error}"))
        })?
    {
        let next_size = body
            .len()
            .checked_add(chunk.len())
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| response_size_error(operation, limit))?;
        if next_size > limit {
            return Err(response_size_error(operation, limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn response_size_error(operation: &str, limit: u64) -> LpmError {
    LpmError::DependencySource(format!(
        "{operation} exceeds the {limit}-byte response size limit"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GitHubProxyEnvFingerprint([Option<String>; 8]);

impl GitHubProxyEnvFingerprint {
    fn capture() -> Self {
        Self([
            std::env::var("HTTP_PROXY").ok(),
            std::env::var("http_proxy").ok(),
            std::env::var("HTTPS_PROXY").ok(),
            std::env::var("https_proxy").ok(),
            std::env::var("ALL_PROXY").ok(),
            std::env::var("all_proxy").ok(),
            std::env::var("NO_PROXY").ok(),
            std::env::var("no_proxy").ok(),
        ])
    }
}

fn github_http_client() -> Result<reqwest::Client, LpmError> {
    static CACHED_CLIENT: OnceLock<Mutex<Option<(GitHubProxyEnvFingerprint, reqwest::Client)>>> =
        OnceLock::new();
    let fingerprint = GitHubProxyEnvFingerprint::capture();
    let cache = CACHED_CLIENT.get_or_init(|| Mutex::new(None));
    {
        let guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((cached_fingerprint, client)) = guard.as_ref()
            && *cached_fingerprint == fingerprint
        {
            return Ok(client.clone());
        }
    }
    let client = lpm_http::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|error| LpmError::Network(format!("failed to build GitHub client: {error}")))?;
    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some((fingerprint, client.clone()));
    Ok(client)
}

fn github_http_error(
    response: &reqwest::Response,
    operation: &str,
    subject: &str,
    is_api: bool,
    used_token: bool,
) -> Result<(), LpmError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    if status.is_redirection() {
        return Err(LpmError::Http {
            status: status.as_u16(),
            message: format!("{operation} for {subject} refused an unexpected redirect"),
        });
    }
    if is_github_rate_limited(response) {
        return Err(github_rate_limit_error(
            response, subject, is_api, used_token, None,
        ));
    }
    Err(LpmError::Http {
        status: status.as_u16(),
        message: format!(
            "{operation} for {subject} failed with HTTP status {}",
            status.as_u16()
        ),
    })
}

#[cfg(test)]
fn ensure_success_status(status: StatusCode, operation: &str) -> Result<(), LpmError> {
    if status.is_success() {
        return Ok(());
    }
    if status.is_redirection() {
        return Err(LpmError::Http {
            status: status.as_u16(),
            message: format!("{operation} refused an unexpected redirect"),
        });
    }
    Err(LpmError::Http {
        status: status.as_u16(),
        message: format!("{operation} failed with HTTP status {}", status.as_u16()),
    })
}

fn validate_git_reference(reference: Option<&str>) -> Result<Option<String>, LpmError> {
    let Some(reference) = reference else {
        return Ok(None);
    };
    if reference.is_empty()
        || reference.len() > 256
        || reference.chars().any(char::is_control)
        || reference.chars().any(char::is_whitespace)
    {
        return Err(LpmError::DependencySource(
            "GitHub dependency ref is empty, too long, or contains whitespace/control characters"
                .to_string(),
        ));
    }
    Ok(Some(reference.to_string()))
}

fn is_full_commit(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_github_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

impl GitHubEndpoints {
    fn from_env() -> Result<Self, LpmError> {
        let api_overridden = std::env::var_os("LPM_GITHUB_API_BASE_URL").is_some();
        let git_overridden = std::env::var_os("LPM_GITHUB_GIT_BASE_URL").is_some();
        let git = if git_overridden || !api_overridden {
            Some(endpoint_from_env(
                "LPM_GITHUB_GIT_BASE_URL",
                GITHUB_GIT_BASE,
            )?)
        } else {
            None
        };
        Ok(Self {
            api: endpoint_from_env("LPM_GITHUB_API_BASE_URL", GITHUB_API_BASE)?,
            codeload: endpoint_from_env("LPM_GITHUB_CODELOAD_BASE_URL", GITHUB_CODELOAD_BASE)?,
            git,
        })
    }

    fn commit_url(&self, repository: &GitHubRepository, reference: &str) -> Result<Url, LpmError> {
        let path = format!(
            "repos/{}/{}/commits/{}",
            repository.owner,
            repository.repository,
            urlencoding::encode(reference)
        );
        self.api
            .join(&path)
            .map_err(|_| LpmError::Internal("failed to construct GitHub commit URL".to_string()))
    }

    fn archive_url(&self, repository: &GitHubRepository, commit: &str) -> Result<String, LpmError> {
        let path = format!(
            "{}/{}/tar.gz/{commit}",
            repository.owner, repository.repository
        );
        self.codeload
            .join(&path)
            .map(|url| url.to_string())
            .map_err(|_| LpmError::Internal("failed to construct GitHub archive URL".to_string()))
    }

    fn codeload_url_is_allowed(&self, url: &Url) -> bool {
        same_origin(&self.codeload, url) && url.path().starts_with(self.codeload.path())
    }
}

fn endpoint_from_env(name: &str, default: &str) -> Result<Url, LpmError> {
    let raw = std::env::var(name).unwrap_or_else(|_| default.to_string());
    let mut url =
        Url::parse(&raw).map_err(|_| LpmError::Config(format!("{name} must be a valid URL")))?;
    let is_default = raw == default;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(LpmError::Config(format!(
            "{name} cannot contain credentials, query parameters, or fragments"
        )));
    }
    if !is_default && !is_loopback_endpoint(&url) {
        return Err(LpmError::Config(format!(
            "{name} overrides are restricted to loopback test endpoints"
        )));
    }
    if !url.path().ends_with('/') {
        let mut path = url.path().to_string();
        path.push('/');
        url.set_path(&path);
    }
    Ok(url)
}

fn is_loopback_endpoint(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        })
}

#[cfg(test)]
mod security_and_resolution_tests {
    use super::*;

    const COMMIT: &str = "779219540f66cecaa159da32b3b8936697ba10a7";

    #[test]
    fn canonicalize_github_repository_normalizes_public_https_url() {
        let repository =
            canonicalize_github_repository("git+https://github.com/rhashimoto/wa-sqlite.git")
                .expect("public GitHub URL should canonicalize");

        assert_eq!(
            repository.canonical_source,
            "git+https://github.com/rhashimoto/wa-sqlite.git"
        );
    }

    #[test]
    fn canonicalize_github_repository_rejects_credentials_without_echoing_them() {
        let secret = "credential-that-must-not-leak";
        let error = canonicalize_github_repository(&format!(
            "git+https://user:{secret}@github.com/owner/repository.git"
        ))
        .expect_err("credential-bearing Git URL must be rejected");

        assert!(!error.to_string().contains(secret));
        assert_eq!(error.error_code(), "dependency_source", "{error}");
    }

    #[test]
    fn canonicalize_github_repository_rejects_non_github_origin() {
        let error =
            canonicalize_github_repository("git+https://example.com/rhashimoto/wa-sqlite.git")
                .expect_err("non-GitHub origin must be rejected");

        assert!(error.to_string().contains("github.com"));
    }

    #[test]
    fn a_github_refusal_keeps_its_http_status() {
        for status in [StatusCode::NOT_FOUND, StatusCode::FOUND] {
            let error = ensure_success_status(status, "GitHub archive").unwrap_err();

            assert_eq!(error.http_status(), Some(status.as_u16()), "{error}");
            assert_eq!(error.error_code(), "http", "{error}");
            assert!(!error.is_not_found(), "{error}");
        }
    }

    #[test]
    fn validate_git_reference_rejects_control_characters() {
        let error = validate_git_reference(Some("main\nAuthorization: secret"))
            .expect_err("control characters must be rejected");

        assert!(error.to_string().contains("control"));
    }

    #[test]
    fn normalize_github_request_parses_yarn_fragments_and_rejects_workspace_fragment() {
        let (_, commit_ref) = normalize_github_request(
            "git+https://github.com/org/repo.git",
            Some("commit=0123456789abcdef0123456789abcdef01234567&prepare=true"),
        )
        .unwrap();
        assert_eq!(
            commit_ref.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );

        let (_, head_ref) =
            normalize_github_request("git+https://github.com/org/repo.git", Some("head=main"))
                .unwrap();
        assert_eq!(head_ref.as_deref(), Some("refs/heads/main"));

        let (_, tag_ref) =
            normalize_github_request("git+https://github.com/org/repo.git", Some("tag=v1.2.3"))
                .unwrap();
        assert_eq!(tag_ref.as_deref(), Some("refs/tags/v1.2.3"));

        let (_, commit_over_head) = normalize_github_request(
            "git+https://github.com/org/repo.git",
            Some("head=main&commit=0123456789abcdef0123456789abcdef01234567"),
        )
        .unwrap();
        assert_eq!(
            commit_over_head.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );

        for empty_frag in ["commit=", "head=", "tag="] {
            let empty_err =
                normalize_github_request("git+https://github.com/org/repo.git", Some(empty_frag))
                    .unwrap_err()
                    .to_string();
            assert!(empty_err.contains("org/repo"), "{empty_err}");
            assert!(empty_err.contains("empty"), "{empty_err}");
        }

        let err = normalize_github_request(
            "git+https://github.com/org/repo.git",
            Some("head=main&workspace=packages/a"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("org/repo"), "{err}");
        assert!(err.contains("workspace=packages/a"), "{err}");
    }

    #[test]
    fn github_archive_url_requires_commit_pinned_source() {
        let error = github_archive_url("git+https://github.com/rhashimoto/wa-sqlite.git#main")
            .expect_err("symbolic ref must not be accepted as a locked source");

        assert!(error.to_string().contains("invalid commit"));
    }

    #[test]
    fn github_archive_url_reconstructs_direct_codeload_url() {
        let _env = crate::test_env::ScopedEnv::update([("LPM_GITHUB_CODELOAD_BASE_URL", None)]);
        let url = github_archive_url(&format!(
            "git+https://github.com/rhashimoto/wa-sqlite.git#{COMMIT}"
        ))
        .expect("pinned GitHub source should produce an archive URL");

        assert_eq!(
            url,
            format!("https://codeload.github.com/rhashimoto/wa-sqlite/tar.gz/{COMMIT}")
        );
    }

    #[tokio::test]
    async fn github_file_download_supports_tofu_and_declared_integrity() {
        use lpm_common::integrity::{HashAlgorithm, Integrity};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let archive = b"github archive fixture";
        let sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, archive).to_string();
        Mock::given(method("GET"))
            .and(path(format!("/owner/repository/tar.gz/{COMMIT}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.to_vec()))
            .expect(2)
            .mount(&server)
            .await;
        let endpoint = format!("{}/", server.uri());
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_GITHUB_CODELOAD_BASE_URL",
            endpoint.clone().into(),
        )]);
        let url = format!("{endpoint}owner/repository/tar.gz/{COMMIT}");

        let tofu = download_github_archive_to_file(&url, None)
            .await
            .expect("TOFU download must succeed");
        assert!(tofu.sri.starts_with("sha512-"));
        assert_eq!(tofu.sri, tofu.sha512_sri);

        let declared = download_github_archive_to_file(&url, Some(&sha256))
            .await
            .expect("matching declared integrity must succeed");
        assert_eq!(declared.sri, sha256);
        assert!(declared.sha512_sri.starts_with("sha512-"));
    }

    #[tokio::test]
    async fn github_file_download_requests_the_archive_again_when_its_body_is_interrupted() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let archive = b"github archive fixture";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for sent in [&archive[..archive.len() / 2], &archive[..]] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                loop {
                    line.clear();
                    if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                let socket = socket.get_mut();
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            archive.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                socket.write_all(sent).await.unwrap();
                let _ = socket.shutdown().await;
            }
        });
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_GITHUB_CODELOAD_BASE_URL",
            endpoint.clone().into(),
        )]);

        let downloaded = download_github_archive_to_file(
            &format!("{endpoint}owner/repository/tar.gz/{COMMIT}"),
            None,
        )
        .await;
        server.abort();
        let downloaded = downloaded.expect("an interrupted archive body must be downloaded again");

        assert_eq!(std::fs::read(downloaded.file.path()).unwrap(), archive);
    }

    #[tokio::test]
    async fn github_file_download_verifies_declared_sha512_and_sha256_mismatches() {
        use lpm_common::integrity::{HashAlgorithm, Integrity};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let archive = b"github archive integrity fixture";
        let sha512 = Integrity::from_bytes(HashAlgorithm::Sha512, archive).to_string();
        let wrong_sha512 = Integrity::from_bytes(HashAlgorithm::Sha512, b"tampered").to_string();
        let wrong_sha256 = Integrity::from_bytes(HashAlgorithm::Sha256, b"tampered").to_string();
        Mock::given(method("GET"))
            .and(path(format!("/owner/repository/tar.gz/{COMMIT}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive.to_vec()))
            .expect(3)
            .mount(&server)
            .await;
        let endpoint = format!("{}/", server.uri());
        let _env = crate::test_env::ScopedEnv::set([(
            "LPM_GITHUB_CODELOAD_BASE_URL",
            endpoint.clone().into(),
        )]);
        let url = format!("{endpoint}owner/repository/tar.gz/{COMMIT}");

        let matched = download_github_archive_to_file(&url, Some(&sha512))
            .await
            .expect("matching sha512 integrity must succeed");
        assert_eq!(matched.sri, sha512);
        assert_eq!(matched.sha512_sri, sha512);

        let err_sha512 = download_github_archive_to_file(&url, Some(&wrong_sha512))
            .await
            .expect_err("mismatched sha512 integrity must fail");
        assert!(matches!(err_sha512, LpmError::IntegrityMismatch { .. }));

        let err_sha256 = download_github_archive_to_file(&url, Some(&wrong_sha256))
            .await
            .expect_err("mismatched sha256 integrity must fail");
        assert!(matches!(err_sha256, LpmError::IntegrityMismatch { .. }));
    }
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_repository_canonicalization_rejects_credentials_and_non_github_hosts() {
        assert!(
            canonicalize_github_repository("git+https://user:secret@github.com/a/b.git").is_err()
        );
        assert!(canonicalize_github_repository("git+https://github.example/a/b.git").is_err());
        assert!(canonicalize_github_repository("git+ssh://git@github.com/a/b.git").is_err());
    }

    #[test]
    fn github_repository_canonicalization_normalizes_dot_git_suffix() {
        let repository =
            canonicalize_github_repository("git+https://github.com/rhashimoto/wa-sqlite").unwrap();
        assert_eq!(
            repository.canonical_source,
            "git+https://github.com/rhashimoto/wa-sqlite.git"
        );
    }

    #[test]
    fn parse_git_smart_http_refs_resolves_head_branches_and_peeled_tags() {
        fn pkt(line: &str) -> Vec<u8> {
            let len = line.len() + 4;
            format!("{len:04x}{line}").into_bytes()
        }
        let head_sha = "1111111111111111111111111111111111111111";
        let tag_obj_sha = "2222222222222222222222222222222222222222";
        let tag_commit_sha = "3333333333333333333333333333333333333333";
        let branch_sha = "4444444444444444444444444444444444444444";
        let mut body = Vec::new();
        body.extend(pkt("# service=git-upload-pack\n"));
        body.extend(b"0000");
        body.extend(pkt(&format!("{head_sha} HEAD\0multi_ack thin-pack\n")));
        body.extend(pkt(&format!("{branch_sha} refs/heads/dev\n")));
        body.extend(pkt(&format!("{tag_obj_sha} refs/tags/v1.0.0\n")));
        body.extend(pkt(&format!("{tag_commit_sha} refs/tags/v1.0.0^{{}}\n")));
        body.extend(b"0000");

        assert_eq!(
            parse_git_smart_http_refs(&body, "HEAD").as_deref(),
            Some(head_sha)
        );
        assert_eq!(
            parse_git_smart_http_refs(&body, "dev").as_deref(),
            Some(branch_sha)
        );
        assert_eq!(
            parse_git_smart_http_refs(&body, "v1.0.0").as_deref(),
            Some(tag_commit_sha)
        );
        assert_eq!(parse_git_smart_http_refs(&body, "missing"), None);
    }

    #[test]
    fn allowed_github_redirects_accept_renamed_repos_and_reject_unsafe_targets() {
        let api = Url::parse("https://api.github.com/").unwrap();
        let codeload = Url::parse("https://codeload.github.com/").unwrap();
        let endpoints = GitHubEndpoints {
            api: api.clone(),
            codeload,
            git: None,
        };
        let commit = "779219540f66cecaa159da32b3b8936697ba10a7";
        let other_commit = "8888888888888888888888888888888888888888";

        assert!(allowed_github_api_redirect(
            &api,
            &Url::parse("https://api.github.com/repositories/123456/commits/HEAD").unwrap(),
            "HEAD",
        ));
        assert!(allowed_github_api_redirect(
            &api,
            &Url::parse("https://api.github.com/repos/new-owner/new-repo/commits/main").unwrap(),
            "main",
        ));
        assert!(!allowed_github_api_redirect(
            &api,
            &Url::parse("https://evil.example/repos/a/b/commits/HEAD").unwrap(),
            "HEAD",
        ));
        assert!(!allowed_github_api_redirect(
            &api,
            &Url::parse("https://api.github.com/repositories/abc/commits/HEAD").unwrap(),
            "HEAD",
        ));

        assert!(allowed_codeload_redirect(
            &endpoints,
            &Url::parse(&format!(
                "https://codeload.github.com/new-owner/new-repo/tar.gz/{commit}"
            ))
            .unwrap(),
            Some(commit)
        ));
        assert!(!allowed_codeload_redirect(
            &endpoints,
            &Url::parse(&format!(
                "https://codeload.github.com/new-owner/new-repo/tar.gz/{other_commit}"
            ))
            .unwrap(),
            Some(commit)
        ));
        assert!(!allowed_codeload_redirect(
            &endpoints,
            &Url::parse(&format!(
                "https://evil.example/new-owner/new-repo/tar.gz/{commit}"
            ))
            .unwrap(),
            Some(commit)
        ));
    }

    #[tokio::test]
    async fn resolve_github_commit_follows_301_and_falls_back_on_rate_limit() {
        use wiremock::matchers::{header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let api_server = MockServer::start().await;
        let git_server = MockServer::start().await;
        let commit = "779219540f66cecaa159da32b3b8936697ba10a7";

        // 1. Renamed repo: 301 -> /repositories/42/commits/HEAD with GITHUB_TOKEN sent.
        Mock::given(method("GET"))
            .and(path("/repos/old-owner/old-repo/commits/HEAD"))
            .and(header("authorization", "Bearer ghp_test_token"))
            .respond_with(
                ResponseTemplate::new(301)
                    .insert_header("location", "/repositories/42/commits/HEAD"),
            )
            .expect(1)
            .mount(&api_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repositories/42/commits/HEAD"))
            .and(header("authorization", "Bearer ghp_test_token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "sha": commit })),
            )
            .expect(1)
            .mount(&api_server)
            .await;

        // 2. Rate-limited repo: 403 x-ratelimit-remaining: 0 -> falls back to Git Smart HTTP.
        Mock::given(method("GET"))
            .and(path("/repos/rate/limited/commits/HEAD"))
            .respond_with(
                ResponseTemplate::new(403)
                    .insert_header("x-ratelimit-remaining", "0")
                    .insert_header("retry-after", "120"),
            )
            .expect(1)
            .mount(&api_server)
            .await;
        let head_line = format!("{commit} HEAD\0multi_ack\n");
        let pkt_body = format!("{:04x}{head_line}0000", head_line.len() + 4);
        Mock::given(method("GET"))
            .and(path("/rate/limited.git/info/refs"))
            .and(query_param("service", "git-upload-pack"))
            .respond_with(ResponseTemplate::new(200).set_body_string(pkt_body))
            .expect(1)
            .mount(&git_server)
            .await;

        let api_url = format!("{}/", api_server.uri());
        let git_url = format!("{}/", git_server.uri());
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_GITHUB_API_BASE_URL", Some(api_url.into())),
            ("LPM_GITHUB_GIT_BASE_URL", Some(git_url.into())),
            ("GH_TOKEN", None),
            ("GITHUB_TOKEN", Some("ghp_test_token".into())),
        ]);

        let renamed = resolve_github_source("git+https://github.com/old-owner/old-repo.git", None)
            .await
            .expect("renamed GitHub repo 301 must resolve");
        assert_eq!(renamed.commit, commit);

        let fallback = resolve_github_source("git+https://github.com/rate/limited.git", None)
            .await
            .expect("rate-limited GitHub repo must fall back to Git Smart HTTP");
        assert_eq!(fallback.commit, commit);
    }

    #[tokio::test]
    async fn resolve_github_source_retries_unauthenticated_on_stale_token_401() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let api_server = MockServer::start().await;
        let commit = "abcdef0123456789abcdef0123456789abcdef01";

        Mock::given(method("GET"))
            .and(path("/repos/pub/repo/commits/HEAD"))
            .and(header("authorization", "Bearer ghp_expired"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&api_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/repos/pub/repo/commits/HEAD"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "sha": commit })),
            )
            .expect(1)
            .mount(&api_server)
            .await;

        let api_url = format!("{}/", api_server.uri());
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_GITHUB_API_BASE_URL", Some(api_url.into())),
            ("GH_TOKEN", Some("ghp_expired".into())),
            ("GITHUB_TOKEN", None),
        ]);

        let resolved = resolve_github_source("git+https://github.com/pub/repo.git", None)
            .await
            .expect("public GitHub repo should succeed via unauthenticated retry after stale 401");
        assert_eq!(resolved.commit, commit);
    }

    #[tokio::test]
    async fn resolve_github_source_names_rejected_token_when_unauthenticated_retry_hits_rate_limit()
    {
        use wiremock::matchers::{header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let api_server = MockServer::start().await;
        let git_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/repos/pub/limited/commits/HEAD"))
            .and(header("authorization", "Bearer ghp_expired"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&api_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/repos/pub/limited/commits/HEAD"))
            .respond_with(
                ResponseTemplate::new(403)
                    .insert_header("x-ratelimit-remaining", "0")
                    .insert_header("retry-after", "60"),
            )
            .expect(1)
            .mount(&api_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/pub/limited.git/info/refs"))
            .and(query_param("service", "git-upload-pack"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&git_server)
            .await;

        let api_url = format!("{}/", api_server.uri());
        let git_url = format!("{}/", git_server.uri());
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_GITHUB_API_BASE_URL", Some(api_url.into())),
            ("LPM_GITHUB_GIT_BASE_URL", Some(git_url.into())),
            ("GH_TOKEN", Some("ghp_expired".into())),
            ("GITHUB_TOKEN", None),
        ]);

        let err = resolve_github_source("git+https://github.com/pub/limited.git", None)
            .await
            .expect_err("rate-limited retry after rejected token must fail");
        let msg = err.to_string();
        assert!(msg.contains("rate limit"), "{msg}");
        assert!(msg.contains("GH_TOKEN"), "{msg}");
        assert!(msg.contains("rejected"), "{msg}");
    }

    #[test]
    fn allowed_github_api_redirect_handles_encoded_special_refs_and_rejects_mismatched_ref() {
        let base = Url::parse("https://api.github.com/").unwrap();
        let same_slashed =
            Url::parse("https://api.github.com/repos/new-org/new-repo/commits/feature/foo")
                .unwrap();
        let same_encoded =
            Url::parse("https://api.github.com/repos/new-org/new-repo/commits/feature%2Ffoo")
                .unwrap();
        let double_encoded =
            Url::parse("https://api.github.com/repos/new-org/new-repo/commits/feature%252Ffoo")
                .unwrap();
        let wrong_ref =
            Url::parse("https://api.github.com/repos/new-org/new-repo/commits/main").unwrap();
        assert!(allowed_github_api_redirect(
            &base,
            &same_slashed,
            "feature/foo"
        ));
        assert!(allowed_github_api_redirect(
            &base,
            &same_encoded,
            "feature/foo"
        ));
        assert!(!allowed_github_api_redirect(
            &base,
            &double_encoded,
            "feature/foo"
        ));
        assert!(!allowed_github_api_redirect(
            &base,
            &wrong_ref,
            "feature/foo"
        ));

        let scoped_tag_encoded = Url::parse(
            "https://api.github.com/repositories/42/commits/%40changesets%2Fcli%402.0.0",
        )
        .unwrap();
        let scoped_tag_raw = Url::parse(
            "https://api.github.com/repos/new-org/new-repo/commits/@changesets/cli@2.0.0",
        )
        .unwrap();
        assert!(allowed_github_api_redirect(
            &base,
            &scoped_tag_encoded,
            "@changesets/cli@2.0.0"
        ));
        assert!(allowed_github_api_redirect(
            &base,
            &scoped_tag_raw,
            "@changesets/cli@2.0.0"
        ));

        let plus_tag_encoded =
            Url::parse("https://api.github.com/repositories/42/commits/v1.0.0%2Bbuild").unwrap();
        let plus_tag_lower =
            Url::parse("https://api.github.com/repositories/42/commits/v1.0.0%2bbuild").unwrap();
        let plus_tag_raw =
            Url::parse("https://api.github.com/repos/new-org/new-repo/commits/v1.0.0+build")
                .unwrap();
        assert!(allowed_github_api_redirect(
            &base,
            &plus_tag_encoded,
            "v1.0.0+build"
        ));
        assert!(allowed_github_api_redirect(
            &base,
            &plus_tag_lower,
            "v1.0.0+build"
        ));
        assert!(allowed_github_api_redirect(
            &base,
            &plus_tag_raw,
            "v1.0.0+build"
        ));

        let colon_ref_encoded =
            Url::parse("https://api.github.com/repositories/42/commits/release%3A2026").unwrap();
        assert!(allowed_github_api_redirect(
            &base,
            &colon_ref_encoded,
            "release:2026"
        ));
    }

    #[test]
    fn parse_git_smart_http_refs_respects_priority_and_rejects_malformed_packets() {
        fn pkt(line: &str) -> Vec<u8> {
            let len = line.len() + 4;
            format!("{len:04x}{line}").into_bytes()
        }
        let branch_sha = "1111111111111111111111111111111111111111";
        let tag_sha = "2222222222222222222222222222222222222222";
        let peeled_sha = "3333333333333333333333333333333333333333";
        let mut body = Vec::new();
        body.extend(pkt("# service=git-upload-pack\n"));
        body.extend(b"0000");
        body.extend(pkt(&format!("{branch_sha} refs/heads/release\n")));
        body.extend(pkt(&format!("{tag_sha} refs/tags/release\n")));
        body.extend(pkt(&format!("{peeled_sha} refs/tags/release^{{}}\n")));
        body.extend(b"0000");

        assert_eq!(
            parse_git_smart_http_refs(&body, "release").as_deref(),
            Some(peeled_sha)
        );
        assert_eq!(
            parse_git_smart_http_refs(&body, "refs/tags/release").as_deref(),
            Some(peeled_sha)
        );
        assert_eq!(
            parse_git_smart_http_refs(&body, "tags/release").as_deref(),
            Some(peeled_sha)
        );
        assert_eq!(
            parse_git_smart_http_refs(&body, "refs/heads/release").as_deref(),
            Some(branch_sha)
        );

        let mut malformed = body.clone();
        malformed.extend(b"0002");
        assert_eq!(parse_git_smart_http_refs(&malformed, "release"), None);
    }
}
