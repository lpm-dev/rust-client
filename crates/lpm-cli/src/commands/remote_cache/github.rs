//! The `github` provider: the GitHub Actions cache, the storage behind
//! `actions/cache`, reached through the service `actions/cache` calls.
//!
//! GitHub doesn't support calling that service directly, so whatever it
//! answers that this doesn't expect is a miss or a skipped upload, never a
//! failed run.

use super::*;
use base64::engine::general_purpose::STANDARD;
use futures::TryStreamExt as _;

const MIB: u64 = 1024 * 1024;
/// The largest artifact uploaded or restored unless `remoteCache.maxArtifactMib`
/// names another size.
pub(super) const GITHUB_DEFAULT_MAX_ARTIFACT_BYTES: u64 = 100 * MIB;
/// The cache service's calls, under the runner's `ACTIONS_RESULTS_URL`.
const CACHE_SERVICE: &str = "twirp/github.actions.results.api.v1.CacheService";
/// Keeps LPM's entries apart from the repository's other caches.
const ENTRY_KEY_PREFIX: &str = "lpm-task-";
/// Every entry's version, which a lookup must name exactly. A new artifact
/// format changes it, so entries of another format never match.
static ENTRY_VERSION: LazyLock<String> =
    LazyLock::new(|| hex::encode(Sha256::digest(b"lpm-task-artifact|1")));
/// An artifact larger than one block goes up in blocks, several at once.
/// From GitHub's runners, 100 MiB took 1.1 s in 8 MiB blocks against 1.8 s
/// in one request on Linux, and 2.6 s against 32–75 s on macOS.
const BLOCK_BYTES: u64 = 8 * MIB;
const BLOCKS_AT_ONCE: usize = 8;
/// An artifact's content hash and signature ride in its blob's metadata,
/// which comes back with every download.
const SHA_METADATA: &str = "x-ms-meta-lpmsha256";
const TAG_METADATA: &str = "x-ms-meta-lpmtag";
const OCTET_STREAM: &str = "application/octet-stream";
/// A token this close to its expiry counts as expired, so no request starts
/// with one that lapses on the way.
const EXPIRY_MARGIN: Duration = Duration::from_secs(30);
const TOKEN_VARIABLE: &str = "ACTIONS_RUNTIME_TOKEN";
const RESULTS_URL_VARIABLE: &str = "ACTIONS_RESULTS_URL";
const MISSING_CREDENTIALS: &str = "remote cache provider is github but ACTIONS_RUNTIME_TOKEN and ACTIONS_RESULTS_URL aren't set; GitHub gives them only to JavaScript actions, so add lpm-dev/setup-lpm with `remote-cache: github`, or crazy-max/ghaction-github-runtime, before this step";

/// What the job may do with its repository's cache: what its runtime token's
/// scopes and the runner's cache mode allow, and when the token expires.
pub(super) struct GithubCache {
    readable: bool,
    writable: bool,
    expires_at: Option<SystemTime>,
}

impl GithubCache {
    fn expired(&self, now: SystemTime) -> bool {
        self.expires_at
            .is_some_and(|expires_at| now + EXPIRY_MARGIN >= expires_at)
    }
}

/// The client for the GitHub Actions cache of the repository the workflow
/// runs in, with the credentials the runner gives JavaScript actions, which
/// a step such as `lpm-dev/setup-lpm` passes on to later steps.
pub(super) fn resolve_github_client(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<RemoteCacheClient, String> {
    if config.is_some_and(|cfg| cfg.url.is_some()) {
        return Err(
            "remoteCache.url doesn't apply to the github provider; remove it, or set remoteCache.provider to \"lpm\" to use another cache server"
                .into(),
        );
    }
    if config.is_some_and(|cfg| cfg.team.is_some()) {
        return Err(
            "remoteCache.team doesn't apply to the github provider: the cache belongs to the repository the workflow runs in; remove it"
                .into(),
        );
    }
    if let Some(server) = non_empty_env("GITHUB_SERVER_URL")
        && is_enterprise_server(&server)
    {
        return Err(
            "the github remote cache provider doesn't support GitHub Enterprise Server, whose cache service speaks an older protocol; skipping the remote cache"
                .into(),
        );
    }
    let (Some(token), Some(results_url)) = (
        non_empty_env(TOKEN_VARIABLE),
        non_empty_env(RESULTS_URL_VARIABLE),
    ) else {
        return Err(MISSING_CREDENTIALS.into());
    };
    if token
        .bytes()
        .any(|byte| byte < 0x21 || byte == 0x7f || !byte.is_ascii())
    {
        return Err(format!(
            "{TOKEN_VARIABLE} holds a character an HTTP header can't carry"
        ));
    }
    let base_url = service_origin(&results_url)?;
    let github = github_access(&token, non_empty_env("ACTIONS_CACHE_MODE").as_deref());
    if github.expired(SystemTime::now()) {
        return Err(format!(
            "{TOKEN_VARIABLE} has expired; skipping the remote cache for this run"
        ));
    }
    // A merge queue's runs write under a ref no later run can read.
    let merge_queue = non_empty_env("GITHUB_EVENT_NAME").as_deref() == Some("merge_group");
    let repository = non_empty_env("GITHUB_REPOSITORY");
    let limits = RequestLimits::for_cache(&base_url, repository.as_deref(), UPLOAD_SLOTS);
    Ok(RemoteCacheClient {
        provider: RemoteCacheProvider::Github,
        base_url,
        auth: RemoteCacheAuth::Static(token),
        credential: TOKEN_VARIABLE,
        team: None,
        team_by_id: false,
        signature_key: resolve_signature_key(config)?,
        read_only: read_only(config) || !github.writable || merge_queue,
        env_policy: config.map(|cfg| cfg.env.clone()).unwrap_or_default(),
        max_artifact_bytes: config.and_then(|cfg| cfg.max_artifact_mib).map_or(
            Ok(GITHUB_DEFAULT_MAX_ARTIFACT_BYTES),
            github_max_artifact_bytes,
        )?,
        idle_timeout: REMOTE_CACHE_IDLE_TIMEOUT,
        limits,
        github: Some(Arc::new(github)),
    })
}

/// `remoteCache.maxArtifactMib`, which can't exceed what any cache server
/// restores.
fn github_max_artifact_bytes(mib: u64) -> Result<u64, String> {
    let bytes = mib.saturating_mul(MIB);
    if mib == 0 || bytes > MAX_REMOTE_ARTIFACT_BYTES {
        return Err(format!(
            "remoteCache.maxArtifactMib must be between 1 and {}",
            MAX_REMOTE_ARTIFACT_BYTES / MIB
        ));
    }
    Ok(bytes)
}

/// Rejects `remoteCache.maxArtifactMib` for a provider whose cache server
/// sets its own limit.
pub(super) fn reject_max_artifact_size(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<(), String> {
    if config.is_some_and(|cfg| cfg.max_artifact_mib.is_some()) {
        return Err(
            "remoteCache.maxArtifactMib applies only to the github provider; remove it".into(),
        );
    }
    Ok(())
}

/// GitHub Enterprise Server, as `actions/cache` tells it apart: any server
/// but github.com, GitHub's data-residency hosts (`*.ghe.com`), and local
/// development hosts.
fn is_enterprise_server(server_url: &str) -> bool {
    let Some(host) = reqwest::Url::parse(server_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
    else {
        return false;
    };
    !(host == "github.com" || host.ends_with(".ghe.com") || host.ends_with(".localhost"))
}

/// The origin of a URL the token, or an artifact, goes to: HTTPS, or HTTP to
/// this machine, which only a test serves.
fn service_origin(value: &str) -> Result<String, String> {
    let url = checked_service_url(value, RESULTS_URL_VARIABLE)?;
    Ok(url.origin().ascii_serialization())
}

fn checked_service_url(value: &str, name: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(value).map_err(|_| format!("{name} is not a URL"))?;
    let local = url.host().is_some_and(is_loopback_host);
    if !(url.scheme() == "https" || (url.scheme() == "http" && local)) {
        return Err(format!("{name} must use HTTPS"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{name} must not carry credentials"));
    }
    Ok(url)
}

/// What the runtime token's `ac` claim and the runner's cache mode allow.
/// Each scope's permission is a bit field, 1 to read and 2 to write, and a
/// token the runner gives no cache access carries no scopes. The service
/// enforces them; reading them first spares requests it would refuse. A
/// token that isn't a readable JWT is taken to allow both, as the service
/// still decides.
fn github_access(token: &str, cache_mode: Option<&str>) -> GithubCache {
    let claims = token
        .split('.')
        .nth(1)
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok())
        .and_then(|payload| serde_json::from_slice::<serde_json::Value>(&payload).ok());
    let (mut readable, mut writable, expires_at) = match claims {
        None => (true, true, None),
        Some(claims) => {
            let scopes = match claims.get("ac") {
                Some(serde_json::Value::String(text)) => serde_json::from_str(text).ok(),
                other => other.cloned(),
            };
            let permissions = scopes
                .as_ref()
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|scope| scope.get("Permission").and_then(serde_json::Value::as_u64))
                .fold(0, |all, permission| all | permission);
            let expires_at = claims
                .get("exp")
                .and_then(serde_json::Value::as_u64)
                .map(|seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
            (permissions & 1 != 0, permissions & 2 != 0, expires_at)
        }
    };
    match cache_mode {
        Some("read") => writable = false,
        Some("write-only") => readable = false,
        Some("none") => (readable, writable) = (false, false),
        _ => {}
    }
    GithubCache {
        readable,
        writable,
        expires_at,
    }
}

/// The entry an artifact is stored under. A task's cache key is a hash, well
/// within the service's 512 characters and free of the commas
/// `actions/cache` refuses.
fn entry_key(key: &str) -> String {
    format!("{ENTRY_KEY_PREFIX}{key}")
}

/// A block's ID: Azure needs every block of a blob to have an ID of the same
/// length.
fn block_id(index: u64) -> String {
    STANDARD.encode(format!("lpm{index:010}"))
}

fn block_list(ids: &[String]) -> String {
    let mut list = String::with_capacity(64 + ids.len() * 40);
    list.push_str(r#"<?xml version="1.0" encoding="utf-8"?><BlockList>"#);
    for id in ids {
        list.push_str("<Latest>");
        list.push_str(id);
        list.push_str("</Latest>");
    }
    list.push_str("</BlockList>");
    list
}

/// A Twirp call's answer.
enum Twirp {
    /// A 200's JSON body.
    Answer(serde_json::Value),
    /// A Twirp error: its status and message.
    Refused {
        status: StatusCode,
        message: String,
    },
    Limited(LimitReached),
}

/// A call's answer that says `ok`, which a miss or a refused write doesn't.
fn answer_ok(body: &serde_json::Value) -> bool {
    body.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
}

fn answer_text<'a>(body: &'a serde_json::Value, field: &str) -> Option<&'a str> {
    body.get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
}

fn with_github_limit(mut limit: LimitReached) -> LimitReached {
    limit.message = format!("GitHub Actions cache: {}", limit.message);
    limit
}

impl RemoteCacheClient {
    fn github_cache(&self) -> Option<&GithubCache> {
        self.github.as_deref()
    }

    /// Whether the job's token can read the cache at all.
    pub(super) fn github_lookups_allowed(&self) -> bool {
        self.github_cache().is_none_or(|github| github.readable)
    }

    /// True, and the remote cache stopped for the rest of the run, once the
    /// runtime token has expired: every later request would be refused.
    fn github_token_expired(&self) -> bool {
        let expired = self
            .github_cache()
            .is_some_and(|github| github.expired(SystemTime::now()));
        if expired && self.limits.refuse_lookups() {
            install_ui::warn_untrusted(&format!(
                "{TOKEN_VARIABLE} has expired; skipping the remote cache for the rest of this run"
            ));
        }
        expired
    }

    async fn twirp(
        &self,
        request: LimitedRequest,
        method: &str,
        body: &serde_json::Value,
    ) -> Result<Twirp, String> {
        let client = lookup_client()?;
        let url = format!("{}/{CACHE_SERVICE}/{method}", self.base_url);
        let payload = serde_json::to_vec(body)
            .map_err(|error| format!("failed to encode a GitHub Actions cache request: {error}"))?;
        let idle = self.idle_timeout;
        let rejected = self.token_refused("");
        let response = self
            .send_authenticated(Some(request), &rejected, |bearer: String| {
                let request = client
                    .post(&url)
                    .bearer_auth(bearer)
                    .header(CONTENT_TYPE, "application/json")
                    .body(payload.clone());
                async move {
                    let response = tokio::time::timeout(idle, request.send())
                        .await
                        .map_err(|_| no_answer("GitHub Actions cache request failed", idle))?
                        .map_err(|error| {
                            RemoteCacheRequestError::from_send(
                                "GitHub Actions cache request failed",
                                &error,
                            )
                        })?;
                    answer_or_rejection(response, false, idle).await
                }
            })
            .await?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Ok(Twirp::Limited(with_github_limit(
                read_limit_reached(response, idle).await,
            )));
        }
        let bytes = read_remote_status_bytes(response, idle).await?;
        let body = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default();
        if status == StatusCode::OK {
            return Ok(Twirp::Answer(body));
        }
        let message = answer_text(&body, "msg")
            .map_or_else(|| format!("HTTP {}", status.as_u16()), ToOwned::to_owned);
        Ok(Twirp::Refused { status, message })
    }

    /// Looks the artifact up and downloads it from storage, returning it only
    /// once its content hash, and its signature when a key is configured,
    /// match what its upload recorded.
    pub(super) async fn fetch_github_artifact(
        &self,
        key: &str,
    ) -> Result<Option<tempfile::NamedTempFile>, String> {
        if !self.github_lookups_allowed() || self.github_token_expired() {
            return Ok(None);
        }
        let entry = entry_key(key);
        let request = serde_json::json!({ "key": entry, "version": *ENTRY_VERSION });
        let mut retried = false;
        let answer = loop {
            match self
                .twirp(LimitedRequest::Lookup, "GetCacheEntryDownloadURL", &request)
                .await?
            {
                Twirp::Answer(body) => break body,
                Twirp::Limited(limit) => {
                    // The service counts requests a minute; a wait this short
                    // ends the minute, after which a hit is worth asking for.
                    if !retried && limit.wait <= MAX_RETRY_WAIT {
                        retried = true;
                        tokio::time::sleep(limit.wait + retry_jitter(key, limit.wait)).await;
                        if self.limits.lookups_refused() {
                            return Ok(None);
                        }
                        if self.limits.lookups_paused() {
                            self.skipping_while_busy(LimitedRequest::Lookup);
                            return Ok(None);
                        }
                        continue;
                    }
                    self.limit_reached(LimitedRequest::Lookup, limit);
                    return Ok(None);
                }
                Twirp::Refused {
                    status: StatusCode::FORBIDDEN,
                    message,
                } => {
                    if self.limits.stop_lookups() {
                        install_ui::warn_untrusted(&format!(
                            "GitHub Actions cache refused this job's lookups ({message}); skipping remote cache lookups for this run"
                        ));
                    }
                    return Ok(None);
                }
                Twirp::Refused { message, .. } => {
                    return Err(format!(
                        "GitHub Actions cache lookup failed ({message}); continuing without it"
                    ));
                }
            }
        };
        if !answer_ok(&answer) || answer_text(&answer, "matched_key") != Some(entry.as_str()) {
            return Ok(None);
        }
        let url = answer_text(&answer, "signed_download_url").ok_or(
            "GitHub Actions cache answered a hit without a download URL; treating it as a miss",
        )?;
        let url = checked_service_url(url, "the GitHub Actions cache's download URL")?;
        let idle = self.idle_timeout;
        let request = lookup_client()?
            .get(url)
            .header(ACCEPT_ENCODING, STORED_ENCODING);
        let response = match tokio::time::timeout(idle, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) if !(error.is_connect() || error.is_timeout()) => {
                return Err(format!(
                    "GitHub Actions cache download failed: {}; treating it as a miss",
                    lpm_http::display_error(&error.without_url())
                ));
            }
            Ok(Err(error)) => {
                self.limits.stop_lookups();
                return Err(format!(
                    "GitHub Actions cache storage couldn't be reached ({}); skipping remote cache lookups for the rest of this run",
                    lpm_http::display_error(&error.without_url())
                ));
            }
            Err(_) => {
                self.limits.stop_lookups();
                return Err(format!(
                    "GitHub Actions cache storage didn't answer for {}; skipping remote cache lookups for the rest of this run",
                    format_wait(idle)
                ));
            }
        };
        match response.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Ok(None),
            status => {
                return Err(format!(
                    "GitHub Actions cache storage answered a download with HTTP {}; treating it as a miss",
                    status.as_u16()
                ));
            }
        }
        let sha = artifact_header(&response, SHA_METADATA);
        let tag = artifact_header(&response, TAG_METADATA);
        self.verified_download(response, sha, tag).await
    }

    /// Creates the entry, sends the artifact to storage, and finalizes it.
    /// An entry already there, or another job's upload of it under way,
    /// serves the next lookup as well as this one would.
    pub(super) async fn upload_github_artifact(
        &self,
        key: &str,
        path: &Path,
        artifact_len: u64,
        digests: &ArtifactDigests,
    ) -> Result<(), String> {
        if self.github_token_expired() {
            return Ok(());
        }
        let entry = entry_key(key);
        let created = self
            .twirp(
                LimitedRequest::Upload,
                "CreateCacheEntry",
                &serde_json::json!({ "key": entry, "version": *ENTRY_VERSION }),
            )
            .await?;
        let upload_url = match created {
            Twirp::Answer(body) if answer_ok(&body) => answer_text(&body, "signed_upload_url")
                .ok_or("GitHub Actions cache created an entry without an upload URL; skipping the upload")?
                .to_owned(),
            Twirp::Answer(body) => {
                self.refuse_github_uploads(
                    answer_text(&body, "message").unwrap_or("the cache service refused the entry"),
                );
                return Ok(());
            }
            Twirp::Refused {
                status: StatusCode::CONFLICT,
                ..
            } => return Ok(()),
            Twirp::Refused {
                status: StatusCode::FORBIDDEN,
                message,
            } => {
                self.refuse_github_uploads(&message);
                return Ok(());
            }
            Twirp::Refused { message, .. } => {
                return Err(format!(
                    "GitHub Actions cache upload failed ({message}); continuing without it"
                ));
            }
            Twirp::Limited(limit) => {
                self.limit_reached(LimitedRequest::Upload, limit);
                return Ok(());
            }
        };
        let upload_url = checked_service_url(&upload_url, "the GitHub Actions cache's upload URL")?;
        self.put_github_blob(&upload_url, path, artifact_len, digests)
            .await?;
        let finalized = self
            .twirp(
                LimitedRequest::Upload,
                "FinalizeCacheEntryUpload",
                &serde_json::json!({
                    "key": entry,
                    "version": *ENTRY_VERSION,
                    "size_bytes": artifact_len.to_string(),
                }),
            )
            .await?;
        match finalized {
            Twirp::Answer(body) if answer_ok(&body) => Ok(()),
            Twirp::Limited(limit) => {
                self.limit_reached(LimitedRequest::Upload, limit);
                Ok(())
            }
            Twirp::Answer(body) => Err(format!(
                "GitHub Actions cache didn't keep the upload ({}); continuing without it",
                answer_text(&body, "message").unwrap_or("not finalized")
            )),
            Twirp::Refused { message, .. } => Err(format!(
                "GitHub Actions cache didn't keep the upload ({message}); continuing without it"
            )),
        }
    }

    fn refuse_github_uploads(&self, message: &str) {
        if self.limits.refuse_uploads() {
            install_ui::warn_untrusted(&format!(
                "GitHub Actions cache refused this job's uploads ({message}); skipping remote cache uploads for this run"
            ));
        }
    }

    /// Sends the artifact to storage: in one request up to a block's size,
    /// else in blocks, several at once, committed together. The artifact's
    /// content hash and signature go with it as blob metadata.
    async fn put_github_blob(
        &self,
        url: &reqwest::Url,
        path: &Path,
        artifact_len: u64,
        digests: &ArtifactDigests,
    ) -> Result<(), String> {
        let client = http_client()?;
        let with_metadata = |mut request: reqwest::RequestBuilder| {
            request = request.header(SHA_METADATA, digests.sha256_hex.as_str());
            if let Some(tag) = digests.hmac_tag.as_deref() {
                request = request.header(TAG_METADATA, tag);
            }
            request
        };
        if artifact_len <= BLOCK_BYTES {
            let request = with_metadata(
                client
                    .put(url.clone())
                    .header("x-ms-blob-type", "BlockBlob")
                    .header(CONTENT_TYPE, OCTET_STREAM),
            );
            return self.send_blob_part(request, path, 0, artifact_len).await;
        }

        let blocks = artifact_len.div_ceil(BLOCK_BYTES);
        let parts = (0..blocks).map(|index: u64| {
            let mut target = url.clone();
            target
                .query_pairs_mut()
                .append_pair("comp", "block")
                .append_pair("blockid", &block_id(index));
            let offset = index * BLOCK_BYTES;
            let request = client.put(target).header(CONTENT_TYPE, OCTET_STREAM);
            self.send_blob_part(
                request,
                path,
                offset,
                BLOCK_BYTES.min(artifact_len - offset),
            )
        });
        futures::StreamExt::buffer_unordered(futures::stream::iter(parts), BLOCKS_AT_ONCE)
            .try_collect::<Vec<()>>()
            .await?;
        let ids: Vec<String> = (0..blocks).map(block_id).collect();

        let mut target = url.clone();
        target.query_pairs_mut().append_pair("comp", "blocklist");
        let request = with_metadata(
            client
                .put(target)
                .header(CONTENT_TYPE, "application/xml")
                .header("x-ms-blob-content-type", OCTET_STREAM),
        )
        .body(block_list(&ids));
        let idle = self.idle_timeout;
        let response = match tokio::time::timeout(idle, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                return Err(format!(
                    "GitHub Actions cache upload failed: {}",
                    lpm_http::display_error(&error.without_url())
                ));
            }
            Err(_) => {
                return Err(self.github_storage_unreachable(&format!(
                    "didn't answer for {}",
                    format_wait(idle)
                )));
            }
        };
        storage_answer(&response)
    }

    /// Sends `part_len` bytes of the artifact at `path` from `offset`, which
    /// gives up once nothing moves for the idle timeout, as every upload does.
    async fn send_blob_part(
        &self,
        request: reqwest::RequestBuilder,
        path: &Path,
        offset: u64,
        part_len: u64,
    ) -> Result<(), String> {
        use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|e| format!("failed to reopen remote cache artifact for upload: {e}"))?;
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|e| format!("failed to read remote cache artifact for upload: {e}"))?;
        let progress = UploadProgress::new(part_len, &self.limits.uploads.queued_bytes);
        let moved = Arc::clone(&progress);
        let body = futures::StreamExt::inspect(
            tokio_util::io::ReaderStream::with_capacity(file.take(part_len), UPLOAD_READ_BYTES),
            move |chunk| {
                if let Ok(chunk) = chunk {
                    moved.moved(chunk.len());
                }
            },
        );
        let request = request
            .header(CONTENT_LENGTH, part_len.to_string())
            .body(Body::wrap_stream(body));
        let response = match until_stalled(&progress, self.idle_timeout, request.send()).await {
            Some(Ok(response)) => response,
            Some(Err(error)) if !(error.is_connect() || error.is_timeout()) => {
                return Err(format!(
                    "GitHub Actions cache upload failed: {}",
                    lpm_http::display_error(&error.without_url())
                ));
            }
            Some(Err(error)) => {
                return Err(self.github_storage_unreachable(&format!(
                    "couldn't be reached ({})",
                    lpm_http::display_error(&error.without_url())
                )));
            }
            None => {
                return Err(self.github_storage_unreachable(&format!(
                    "stopped taking the upload: nothing moved for {}",
                    format_wait(self.idle_timeout)
                )));
            }
        };
        storage_answer(&response)
    }

    /// Storage that can't be reached, or stops taking bytes, would cost every
    /// later upload the same wait, so uploads stop for the rest of the run.
    fn github_storage_unreachable(&self, what: &str) -> String {
        self.limits.refuse_uploads();
        format!(
            "GitHub Actions cache storage {what}; skipping remote cache uploads for the rest of this run"
        )
    }

    /// The job's access to the cache, from its token alone: the service has no
    /// status call to ask. An expired token never gets this far.
    pub(super) fn github_status(&self, github: &GithubCache) -> FetchedRemoteStatus {
        let status = match (github.readable, github.writable) {
            (true, _) => "enabled",
            (false, true) => "write-only",
            (false, false) => "disabled",
        };
        FetchedRemoteStatus {
            status: Some(status.to_owned()),
            read_only: self.read_only,
            usage_bytes: None,
            limit_bytes: None,
        }
    }
}

/// Azure's answer to a blob upload: 201, or its error code.
fn storage_answer(response: &reqwest::Response) -> Result<(), String> {
    if response.status().is_success() {
        return Ok(());
    }
    let code = artifact_header(response, "x-ms-error-code")
        .map(|code| format!(", {code}"))
        .unwrap_or_default();
    Err(format!(
        "GitHub Actions cache storage refused the upload (HTTP {}{code}); continuing without it",
        response.status().as_u16()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(claims: serde_json::Value) -> String {
        format!(
            "{}.{}.signature",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    fn scopes(scopes: &[(&str, u64)]) -> serde_json::Value {
        let scopes: Vec<_> = scopes
            .iter()
            .map(|(scope, permission)| serde_json::json!({ "Scope": scope, "Permission": permission }))
            .collect();
        serde_json::json!({ "ac": serde_json::Value::Array(scopes).to_string(), "exp": 4_102_444_800u64 })
    }

    fn access(claims: serde_json::Value, mode: Option<&str>) -> (bool, bool) {
        let github = github_access(&token(claims), mode);
        (github.readable, github.writable)
    }

    #[test]
    fn a_token_s_cache_scopes_say_what_the_job_may_read_and_write() {
        assert_eq!(
            access(scopes(&[("refs/heads/main", 3)]), None),
            (true, true)
        );
        assert_eq!(
            access(
                scopes(&[("refs/heads/topic", 3), ("refs/heads/main", 1)]),
                None
            ),
            (true, true)
        );
        assert_eq!(
            access(scopes(&[("refs/heads/main", 1)]), None),
            (true, false)
        );
        assert_eq!(
            access(scopes(&[("refs/heads/main", 2)]), None),
            (false, true)
        );
        assert_eq!(
            access(serde_json::json!({ "exp": 4_102_444_800u64 }), None),
            (false, false),
            "the runner gives a job without cache access no scopes"
        );
    }

    #[test]
    fn the_runner_s_cache_mode_narrows_what_the_token_allows() {
        let both = || scopes(&[("refs/heads/main", 3)]);
        assert_eq!(access(both(), Some("write")), (true, true));
        assert_eq!(access(both(), Some("read")), (true, false));
        assert_eq!(access(both(), Some("write-only")), (false, true));
        assert_eq!(access(both(), Some("none")), (false, false));
        assert_eq!(
            access(scopes(&[("refs/heads/main", 1)]), Some("write")),
            (true, false)
        );
    }

    #[test]
    fn a_token_that_isn_t_a_readable_jwt_leaves_the_decision_to_the_service() {
        let github = github_access("opaque-token", None);
        assert!(github.readable && github.writable);
        assert_eq!(github.expires_at, None);
    }

    #[test]
    fn a_token_expires_a_margin_before_its_exp_claim() {
        let github = github_access(
            &token(serde_json::json!({ "ac": "[]", "exp": 1_000_000u64 })),
            None,
        );
        let expiry = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert!(!github.expired(expiry - EXPIRY_MARGIN - Duration::from_secs(1)));
        assert!(github.expired(expiry - EXPIRY_MARGIN));
    }

    #[test]
    fn only_github_com_its_data_residency_hosts_and_local_hosts_aren_t_enterprise_server() {
        for server in [
            "https://github.com",
            "https://acme.ghe.com",
            "http://github.localhost",
        ] {
            assert!(!is_enterprise_server(server), "{server}");
        }
        for server in ["https://github.acme.example", "https://ghe.com.example.net"] {
            assert!(is_enterprise_server(server), "{server}");
        }
    }

    #[test]
    fn the_token_goes_only_to_an_https_service_or_this_machine() {
        assert_eq!(
            service_origin("https://results-receiver.actions.githubusercontent.com/").unwrap(),
            "https://results-receiver.actions.githubusercontent.com"
        );
        assert_eq!(
            service_origin("http://127.0.0.1:4000/path").unwrap(),
            "http://127.0.0.1:4000"
        );
        for refused in [
            "http://results.example",
            "ftp://results.example",
            "https://user:pass@results.example",
            "not a url",
        ] {
            assert!(service_origin(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn every_block_of_an_artifact_has_an_id_of_the_same_length() {
        let lengths: BTreeSet<usize> = [0, 9, 10, 99_999, 9_999_999_999]
            .into_iter()
            .map(|index| block_id(index).len())
            .collect();
        assert_eq!(lengths.len(), 1);
        assert_ne!(block_id(1), block_id(2));
    }

    #[test]
    fn the_block_list_commits_the_blocks_in_order() {
        let ids = vec![block_id(0), block_id(1)];
        assert_eq!(
            block_list(&ids),
            format!(
                r#"<?xml version="1.0" encoding="utf-8"?><BlockList><Latest>{}</Latest><Latest>{}</Latest></BlockList>"#,
                ids[0], ids[1]
            )
        );
    }

    #[test]
    fn an_entry_key_fits_the_service_and_carries_no_comma() {
        let key = entry_key(&"f".repeat(64));
        assert!(key.len() <= 512);
        assert!(!key.contains(','));
    }

    #[test]
    fn the_artifact_size_cap_stays_within_what_any_cache_restores() {
        assert_eq!(github_max_artifact_bytes(250).unwrap(), 250 * MIB);
        assert_eq!(
            github_max_artifact_bytes(MAX_REMOTE_ARTIFACT_BYTES / MIB).unwrap(),
            MAX_REMOTE_ARTIFACT_BYTES
        );
        assert!(github_max_artifact_bytes(0).is_err());
        assert!(github_max_artifact_bytes(MAX_REMOTE_ARTIFACT_BYTES / MIB + 1).is_err());
    }
}
