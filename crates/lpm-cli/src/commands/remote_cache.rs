use crate::install_ui;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use lpm_common::{LpmError, LpmRoot, format_bytes};
use lpm_http::USER_AGENT;
use lpm_runner::lpm_json::RemoteCacheProvider;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use reqwest::{Body, Client};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io::{IsTerminal, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

type HmacSha256 = Hmac<Sha256>;

/// The largest artifact the LPM.dev Registry stores.
const REGISTRY_MAX_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
/// The largest artifact uploaded to, or restored from, any other cache server.
const MAX_REMOTE_ARTIFACT_BYTES: u64 = 500 * 1024 * 1024;
/// The largest artifact Vercel Remote Cache stores. It refuses one byte more
/// (`size_limit_exceeded`), but only once the whole upload has arrived.
const VERCEL_MAX_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
const PROVIDER_VARIABLE: &str = "LPM_REMOTE_CACHE_PROVIDER";
const MAX_REMOTE_STATUS_BYTES: u64 = 64 * 1024;
/// How long a 429 pauses requests when it gives no `Retry-After`: a minute,
/// the Registry's shortest window.
const DEFAULT_LIMIT_PAUSE: Duration = Duration::from_secs(60);
/// The longest pause a 429 can ask for: a day, the Registry's longest window.
const MAX_LIMIT_PAUSE: Duration = Duration::from_secs(24 * 60 * 60);
/// The longest wait an upload refused with 429 sits out before going once
/// more; a longer one is a spent limit.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(5);
/// How long a remote cache request may wait for an answer, or a transfer go
/// without moving a byte, before it counts as stalled. A transfer that keeps
/// moving has no deadline: a 100 MiB artifact takes minutes on a slow link.
const REMOTE_CACHE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// The most of an upload the operating system may still be sending once its
/// last bytes are handed over: the largest send buffer Linux and macOS grow a
/// socket's to by default.
const UPLOAD_BYTES_IN_FLIGHT: u64 = 4 * 1024 * 1024;
/// The slowest uplink an upload allows for while those bytes drain: 1 Mbit/s.
const SLOWEST_UPLINK_BYTES_PER_SECOND: u64 = 128 * 1024;
/// A cache server that a firewall silently drops reaches this long before
/// the request timeout, so an unreachable cache costs a run seconds, not a
/// timeout per task.
const REMOTE_CACHE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Each upload read moves to the blocking pool, so the stream's 4 KiB default
/// made a 64 MiB upload about ten times slower than 64 KiB reads.
const UPLOAD_READ_BYTES: usize = 64 * 1024;
const ARTIFACT_TAG_HEADER: &str = "x-artifact-tag";
const ARTIFACT_SHA_HEADER: &str = "x-artifact-sha";
const ARTIFACT_DURATION_HEADER: &str = "x-artifact-duration";
const ARTIFACT_CLIENT_CI_HEADER: &str = "x-artifact-client-ci";
const ARTIFACT_CLIENT_INTERACTIVE_HEADER: &str = "x-artifact-client-interactive";
/// Asks the LPM.dev Registry to answer a cache hit with a redirect to the
/// cache's download host, the artifact's headers on the redirect, rather
/// than streaming it. Other cache servers ignore it.
const DOWNLOAD_REDIRECT_HEADER: &str = "x-lpm-download-redirect";

static REMOTE_CACHE_WARNINGS_SHOWN: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
/// A cache server's base URL and the team its requests name.
type CacheTeam = (String, Option<String>);
/// Each cache server and team's request limits, shared by every task's client
/// in the run.
static REQUEST_LIMITS: Mutex<BTreeMap<CacheTeam, Arc<RequestLimits>>> = Mutex::new(BTreeMap::new());

#[derive(Clone)]
pub struct RemoteCacheClient {
    provider: RemoteCacheProvider,
    base_url: String,
    auth: RemoteCacheAuth,
    /// What the token is called in messages about it, such as `TURBO_TOKEN`.
    credential: &'static str,
    team: Option<String>,
    /// Where the team came from names it by ID, whatever its form.
    team_by_id: bool,
    signature_key: Option<String>,
    read_only: bool,
    env_policy: lpm_runner::lpm_json::RemoteCacheEnvConfig,
    max_artifact_bytes: u64,
    idle_timeout: Duration,
    limits: Arc<RequestLimits>,
}

#[derive(Clone, Copy)]
enum LimitedRequest {
    Lookup,
    Upload,
}

/// Until when a cache server refuses one team's lookups, and its uploads,
/// after answering one with 429, until when of that for a spent limit, and
/// whether the run has said so yet.
#[derive(Default)]
struct RequestLimits {
    lookups_until: Mutex<Option<Instant>>,
    uploads_until: Mutex<Option<Instant>>,
    lookups_limited_until: Mutex<Option<Instant>>,
    uploads_limited_until: Mutex<Option<Instant>>,
    lookup_limit_warned: AtomicBool,
    upload_limit_warned: AtomicBool,
    lookups_busy_noted: AtomicBool,
    uploads_busy_noted: AtomicBool,
    uploads_refused: AtomicBool,
    lookups_refused: AtomicBool,
    /// The cache's status, asked before the run's first upload where it can
    /// refuse uploads that the server would accept and drop.
    upload_status: tokio::sync::OnceCell<Option<FetchedRemoteStatus>>,
}

impl RequestLimits {
    fn for_cache(base_url: &str, team: Option<&str>) -> Arc<Self> {
        REQUEST_LIMITS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((base_url.to_owned(), team.map(ToOwned::to_owned)))
            .or_default()
            .clone()
    }

    fn until(&self, request: LimitedRequest) -> &Mutex<Option<Instant>> {
        match request {
            LimitedRequest::Lookup => &self.lookups_until,
            LimitedRequest::Upload => &self.uploads_until,
        }
    }

    fn limited_until(&self, request: LimitedRequest) -> &Mutex<Option<Instant>> {
        match request {
            LimitedRequest::Lookup => &self.lookups_limited_until,
            LimitedRequest::Upload => &self.uploads_limited_until,
        }
    }

    fn paused(&self, request: LimitedRequest) -> bool {
        running(self.until(request))
    }

    fn lookups_paused(&self) -> bool {
        self.paused(LimitedRequest::Lookup)
    }

    /// Uploads also wait out a lookup limit: a task that couldn't look its
    /// artifact up would likely upload one the cache already holds.
    fn uploads_paused(&self) -> bool {
        self.paused(LimitedRequest::Upload) || self.paused(LimitedRequest::Lookup)
    }

    /// Whether this kind of request waits out a spent limit, rather than the
    /// cache server's room for requests at once.
    fn paused_by_a_limit(&self, request: LimitedRequest) -> bool {
        running(self.limited_until(request))
            || (matches!(request, LimitedRequest::Upload)
                && running(self.limited_until(LimitedRequest::Lookup)))
    }

    /// Pauses this kind of request while the cache server has no room for it.
    fn pause(&self, request: LimitedRequest, wait: Duration) {
        extend(self.until(request), Instant::now() + wait);
    }

    /// Pauses this kind of request for a spent limit, whose warning covers
    /// the requests it skips.
    fn spend(&self, request: LimitedRequest, wait: Duration) {
        let resume = Instant::now() + wait;
        extend(self.until(request), resume);
        extend(self.limited_until(request), resume);
    }

    /// Stops uploads for the rest of the run once the cache server refuses
    /// one: the token can't write there, and every later upload would be
    /// refused too, each counting against the server's limit for refused
    /// requests. True when this call stopped them, so the run says so once.
    fn refuse_uploads(&self) -> bool {
        !self.uploads_refused.swap(true, Ordering::Relaxed)
    }

    fn uploads_refused(&self) -> bool {
        self.uploads_refused.load(Ordering::Relaxed)
    }

    /// Stops lookups and uploads for the rest of the run once the cache
    /// server refuses a lookup, or bills nothing more: the token can't read
    /// that cache, or the cache is paused or disabled, so every later
    /// request would be refused too. True when this call stopped lookups.
    fn refuse_lookups(&self) -> bool {
        self.uploads_refused.store(true, Ordering::Relaxed);
        !self.lookups_refused.swap(true, Ordering::Relaxed)
    }

    fn lookups_refused(&self) -> bool {
        self.lookups_refused.load(Ordering::Relaxed)
    }

    /// Stops lookups alone for the rest of the run, as when the cache's
    /// download host can't be reached: every hit would fail to download,
    /// while uploads go to the cache server itself. True when this call
    /// stopped them.
    fn stop_lookups(&self) -> bool {
        !self.lookups_refused.swap(true, Ordering::Relaxed)
    }

    /// True the first time the run reaches this kind of limit.
    fn first_warning(&self, request: LimitedRequest) -> bool {
        let warned = match request {
            LimitedRequest::Lookup => &self.lookup_limit_warned,
            LimitedRequest::Upload => &self.upload_limit_warned,
        };
        !warned.swap(true, Ordering::Relaxed)
    }

    /// True the first time the run skips this kind of request because the
    /// cache server was busy for a moment.
    fn first_busy_notice(&self, request: LimitedRequest) -> bool {
        let noted = match request {
            LimitedRequest::Lookup => &self.lookups_busy_noted,
            LimitedRequest::Upload => &self.uploads_busy_noted,
        };
        !noted.swap(true, Ordering::Relaxed)
    }
}

fn running(until: &Mutex<Option<Instant>>) -> bool {
    until
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some_and(|until| Instant::now() < until)
}

/// Moves `until` to `resume`, unless it's already later.
fn extend(until: &Mutex<Option<Instant>>, resume: Instant) {
    let mut until = until.lock().unwrap_or_else(PoisonError::into_inner);
    if until.is_none_or(|until| until < resume) {
        *until = Some(resume);
    }
}

/// A 429's message, and how long to wait before the next request of its kind.
struct LimitReached {
    message: String,
    wait: Duration,
}

#[derive(Clone)]
enum RemoteCacheAuth {
    Static(String),
    Session(Arc<lpm_auth::SessionManager>),
    VercelBrowserLogin(Arc<crate::vercel::oauth::OauthSession>),
}

enum RemoteCacheRequestError {
    Unauthorized,
    /// The request never reached the cache server: the connection failed or
    /// timed out.
    Unreachable(String),
    Message(String),
}

impl RemoteCacheRequestError {
    fn from_send(context: &str, error: &reqwest::Error) -> Self {
        let message = format!("{context}: {}", lpm_http::display_error(error));
        if error.is_connect() || error.is_timeout() {
            Self::Unreachable(message)
        } else {
            Self::Message(message)
        }
    }
}

pub struct CacheStatus {
    pub local_path: PathBuf,
    pub local_bytes: u64,
    pub remote: RemoteStatus,
}

pub struct RemoteStatus {
    pub enabled: bool,
    pub provider: Option<RemoteCacheProvider>,
    pub url: Option<String>,
    pub team: Option<String>,
    pub status: Option<String>,
    /// The token can read the cache but not write to it.
    pub read_only: bool,
    pub usage_bytes: Option<u64>,
    pub limit_bytes: Option<u64>,
    pub error: Option<String>,
}

pub fn client_from_config(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Option<RemoteCacheClient> {
    match resolve_client(lpm_config, session) {
        Ok(client) => client,
        Err(reason) => {
            warn_once(&reason);
            None
        }
    }
}

/// What the check of a remote entry's metadata, made before any of its
/// outputs is read, says of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    Yes,
    /// It doesn't apply now, but it may again, so the local cache keeps it,
    /// for the next lookup to turn it down there without a download.
    NotNow,
    /// It never applies here, so nothing keeps it.
    Never,
}

/// Restore the remote entry under `key` if `applies` accepts its metadata,
/// and `validate` still does once its outputs are staged.
pub fn try_restore(
    client: &RemoteCacheClient,
    key: &str,
    project_dir: &Path,
    output_globs: &[String],
    applies: impl FnOnce(&lpm_task::cache::CacheMeta) -> Applies,
    validate: impl FnOnce(&lpm_task::cache::CacheMeta) -> Result<bool, lpm_common::LpmError>,
) -> Option<lpm_task::cache::CacheHit> {
    if client.limits.lookups_refused() {
        return None;
    }
    if client.limits.lookups_paused() {
        client.skipping_while_busy(LimitedRequest::Lookup);
        return None;
    }
    match client.restore(key, project_dir, output_globs, applies, validate) {
        Ok(hit) => hit,
        Err(reason) => {
            warn_once(&reason);
            None
        }
    }
}

/// Uploads the local cache entry the task's run published, in the
/// background, so the next task doesn't wait for it.
/// [`finish_background_work`] waits for it before the command ends.
pub fn try_store(
    client: &RemoteCacheClient,
    published: lpm_task::cache::PublishedCacheEntry,
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
    env_vars: &HashMap<String, String>,
    inherited_env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
) {
    if client.read_only || client.limits.uploads_refused() {
        return;
    }
    // A lookup's pause skips uploads too, so its notice alone wouldn't say so.
    if client.limits.uploads_paused() {
        client.skipping_while_busy(LimitedRequest::Upload);
        return;
    }

    if let Some(reason) =
        upload_block_reason(&client.env_policy, env_vars, inherited_env, stdout, stderr)
    {
        warn_once(&reason);
        return;
    }

    client.upload_in_background(published, duration_ms);
}

pub fn status_for_project(
    project_dir: &Path,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<CacheStatus, LpmError> {
    let root = LpmRoot::from_env().ok();
    let local_path = root
        .as_ref()
        .map_or_else(|| PathBuf::from("~/.lpm/cache/tasks"), LpmRoot::cache_tasks);
    let lpm_config = lpm_runner::lpm_json::read_lpm_json(project_dir)
        .map_err(|error| LpmError::Task(format!("cache status: {error}")))?;
    if !remote_cache_requested(lpm_config.as_ref()) {
        let local_bytes = local_task_cache_size(&local_path)?;
        return Ok(CacheStatus {
            local_path,
            local_bytes,
            remote: remote_status(lpm_config.as_ref(), session),
        });
    }

    let local_worker_path = local_path.clone();
    std::thread::scope(|scope| {
        let local = scope.spawn(move || local_task_cache_size(&local_worker_path));
        let remote = remote_status(lpm_config.as_ref(), session);
        let local_bytes = local
            .join()
            .map_err(|_| LpmError::Task("cache status local sizing worker panicked".into()))??;

        Ok(CacheStatus {
            local_path,
            local_bytes,
            remote,
        })
    })
}

fn local_task_cache_size(path: &Path) -> Result<u64, LpmError> {
    match crate::commands::cache::dir_size(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(LpmError::Task(format!(
            "failed to inspect local task cache at {}: {error}",
            path.display()
        ))),
    }
}

pub fn cache_status_json(status: &CacheStatus) -> serde_json::Value {
    // As the human line shows them: usage on its side of the limit.
    let (usage, limit) = match (status.remote.usage_bytes, status.remote.limit_bytes) {
        (Some(usage), Some(limit)) => {
            let (usage, limit) = lpm_common::format_quota(usage, limit);
            (Some(usage), Some(limit))
        }
        (usage, limit) => (usage.map(lpm_common::format_usage), limit.map(format_bytes)),
    };
    serde_json::json!({
        "success": true,
        "local": {
            "path": status.local_path.display().to_string(),
            "bytes": status.local_bytes,
            "size": format_bytes(status.local_bytes),
        },
        "remote": {
            "enabled": status.remote.enabled,
            "provider": status.remote.provider.map(RemoteCacheProvider::as_str),
            "url": status.remote.url,
            "team": status.remote.team,
            "status": status.remote.status,
            "read_only": status.remote.read_only,
            "usage_bytes": status.remote.usage_bytes,
            "usage": usage,
            "limit_bytes": status.remote.limit_bytes,
            "limit": limit,
            "error": status.remote.error,
        },
    })
}

pub fn print_cache_status_human(status: &CacheStatus) {
    println!("{}", install_ui::section("Local cache"));
    println!(
        "{}",
        crate::install_ui::terminal_line!(
            "  {} {}",
            cache_status_label("path"),
            status.local_path.display().to_string()
        )
    );
    println!(
        "{}",
        crate::install_ui::terminal_line!(
            "  {} {}",
            cache_status_label("size"),
            format_bytes(status.local_bytes)
        )
    );
    println!();

    println!("{}", install_ui::section("Remote cache"));
    let enabled_value = if status.remote.enabled {
        install_ui::status_ok("true")
    } else {
        install_ui::dim("false")
    };
    println!(
        "{}",
        crate::install_ui::terminal_line!("  {} {}", cache_status_label("enabled"), enabled_value)
    );
    if status.remote.enabled {
        if let Some(provider) = status.remote.provider {
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "  {} {}",
                    cache_status_label("provider"),
                    provider.as_str()
                )
            );
        }
        let status_value = match status.remote.status.as_deref() {
            Some(value) if status.remote.read_only => {
                install_ui::status_ok(&format!("{value} (read-only)"))
            }
            Some(value) => install_ui::status_ok(value),
            None => install_ui::dim("unknown"),
        };
        println!(
            "{}",
            crate::install_ui::terminal_line!(
                "  {} {}",
                cache_status_label("status"),
                status_value
            )
        );
        if let Some(url) = &status.remote.url {
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "  {} {}",
                    cache_status_label("url"),
                    install_ui::url(url)
                )
            );
        }
        if let (Some(usage), Some(limit)) = (status.remote.usage_bytes, status.remote.limit_bytes) {
            let (usage_display, limit_display) = lpm_common::format_quota(usage, limit);
            let usage_bar = install_ui::usage_bar(usage, limit, 10);
            let usage_line = if usage_bar.is_empty() {
                crate::install_ui::terminal_line!(
                    "  {} {} / {}",
                    cache_status_label("usage"),
                    usage_display,
                    limit_display
                )
            } else {
                crate::install_ui::terminal_line!(
                    "  {} {} / {}  {}",
                    cache_status_label("usage"),
                    usage_display,
                    limit_display,
                    usage_bar
                )
            };
            println!("{usage_line}");
        } else if let (Some(usage), None) = (status.remote.usage_bytes, status.remote.limit_bytes) {
            // A plan whose cache is unlimited reports no limit.
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "  {} {} / Unlimited",
                    cache_status_label("usage"),
                    lpm_common::format_usage(usage)
                )
            );
        }
    }
    println!();

    // The local part loaded either way; a remote that couldn't be checked
    // is the result to leave the reader with.
    match &status.remote.error {
        Some(error) => install_ui::warn_untrusted(&format!("Remote status unavailable: {error}")),
        None => install_ui::done("Cache status loaded"),
    }
}

fn cache_status_label(label: &'static str) -> install_ui::TerminalFragment {
    install_ui::dim(&format!("{label:<8}"))
}

impl RemoteCacheAuth {
    async fn bearer(&self) -> Result<String, String> {
        match self {
            Self::Static(token) => Ok(token.clone()),
            Self::Session(session) => session
                .bearer_string_for(lpm_auth::AuthRequirement::TokenRequired)
                .await
                .map_err(session_bearer_error),
            Self::VercelBrowserLogin(session) => session.bearer().await,
        }
    }

    /// A replacement for `rejected`, the bearer a request sent, if this kind
    /// of credential can get one.
    async fn refresh_after_rejection(&self, rejected: &str) -> Result<Option<String>, String> {
        match self {
            Self::Static(_) => Ok(None),
            Self::Session(session) => session
                .refresh_now()
                .await
                .map(|secret| {
                    use secrecy::ExposeSecret;
                    Some(secret.expose_secret().to_string())
                })
                .map_err(|error| format!("remote cache session refresh failed: {error}")),
            Self::VercelBrowserLogin(session) => session.refresh_after_rejection(rejected).await,
        }
    }
}

fn session_bearer_error(error: LpmError) -> String {
    match error {
        LpmError::AuthRequired | LpmError::SessionExpired => {
            "remote cache is enabled but no token was found; set LPM_REMOTE_CACHE_TOKEN or run lpm login"
                .to_string()
        }
        error => format!("remote cache session unavailable: {error}"),
    }
}

impl RemoteCacheRequestError {
    fn into_message(self, unauthorized_message: &str) -> String {
        match self {
            Self::Unauthorized => unauthorized_message.to_string(),
            Self::Unreachable(message) | Self::Message(message) => message,
        }
    }
}

impl RemoteCacheClient {
    /// Sends a request with the current bearer, once more with a refreshed
    /// one if the server rejects it. `request` names the run-time request
    /// kind whose failures stop the remote cache; a status check names none.
    async fn send_authenticated<T, F>(
        &self,
        request: Option<LimitedRequest>,
        unauthorized_message: &str,
        send: impl Fn(String) -> F,
    ) -> Result<T, String>
    where
        F: Future<Output = Result<T, RemoteCacheRequestError>>,
    {
        let bearer = match self.auth.bearer().await {
            Ok(bearer) => bearer,
            Err(message) => return Err(self.stop_without_credential(request, message)),
        };
        let result = match send(bearer.clone()).await {
            Err(RemoteCacheRequestError::Unauthorized) => {
                match self.auth.refresh_after_rejection(&bearer).await {
                    Ok(Some(rotated)) => send(rotated).await,
                    Ok(None) => Err(RemoteCacheRequestError::Unauthorized),
                    Err(message) => return Err(self.stop_without_credential(request, message)),
                }
            }
            result => result,
        };
        result.map_err(|error| match request {
            Some(request) => self.stop_after_failure(request, error, unauthorized_message),
            None => error.into_message(unauthorized_message),
        })
    }

    /// The warning for a credential that couldn't give a bearer, or a fresh
    /// one after a rejection. It won't for the rest of the run either, so a
    /// run-time request stops the remote cache rather than have each task
    /// read the store, refresh, or wait out a timeout again.
    fn stop_without_credential(&self, request: Option<LimitedRequest>, message: String) -> String {
        if request.is_none() {
            return message;
        }
        self.limits.refuse_lookups();
        format!("{message}; skipping the remote cache for the rest of this run")
    }

    /// The warning for a failed request. A token the server still rejects
    /// after a refresh, or a server the request can't reach, fails every
    /// later request the same way, so those stop the remote cache for the
    /// rest of the run instead of costing each task a refresh or a timeout.
    fn stop_after_failure(
        &self,
        request: LimitedRequest,
        error: RemoteCacheRequestError,
        unauthorized_message: &str,
    ) -> String {
        match error {
            RemoteCacheRequestError::Unauthorized => {
                self.limits.refuse_lookups();
                format!(
                    "{unauthorized_message}; skipping the remote cache for the rest of this run"
                )
            }
            RemoteCacheRequestError::Unreachable(message) => {
                let skipped = match request {
                    LimitedRequest::Lookup => {
                        self.limits.refuse_lookups();
                        "the remote cache"
                    }
                    LimitedRequest::Upload => {
                        self.limits.refuse_uploads();
                        "remote cache uploads"
                    }
                };
                format!("{message}; skipping {skipped} for the rest of this run")
            }
            RemoteCacheRequestError::Message(message) => message,
        }
    }

    fn restore(
        &self,
        key: &str,
        project_dir: &Path,
        output_globs: &[String],
        applies: impl FnOnce(&lpm_task::cache::CacheMeta) -> Applies,
        validate: impl FnOnce(&lpm_task::cache::CacheMeta) -> Result<bool, lpm_common::LpmError>,
    ) -> Result<Option<lpm_task::cache::CacheHit>, String> {
        let Some(artifact) = block_on_remote(self.clone().fetch_verified_artifact(key.to_owned()))?
        else {
            return Ok(None);
        };
        let file = artifact
            .as_file()
            .try_clone()
            .map_err(|e| format!("failed to retain verified remote cache artifact: {e}"))?;
        let mut keep = false;
        let hit = lpm_task::cache::restore_remote_artifact_from_file_if(
            key,
            file,
            project_dir,
            output_globs,
            |meta| {
                let applies = applies(meta);
                keep = applies == Applies::NotNow;
                applies == Applies::Yes
            },
            validate,
        )
        .map_err(|e| format!("remote cache artifact could not be restored: {e}"))?;
        if hit.is_some() || keep {
            fill_local_cache_in_background(key.to_owned(), artifact);
        }
        Ok(hit)
    }

    /// Looks the artifact up and downloads it to a private temporary file,
    /// which it returns only once the content hash, and the signature when a
    /// key is configured, pass.
    async fn fetch_verified_artifact(
        self,
        key: String,
    ) -> Result<Option<tempfile::NamedTempFile>, String> {
        let key = key.as_str();
        let client = lookup_client()?;
        let url = self.artifact_url(key)?;
        let idle = self.idle_timeout;
        let provider = self.provider;
        let browser_login = self.refreshes_on_vercel_rejection();
        let refused = self.token_refused("remote cache authorization failed");
        let mut retried = false;
        let response = loop {
            let response = self
                .send_authenticated(Some(LimitedRequest::Lookup), &refused, |bearer: String| {
                    let mut request = client
                        .get(url.clone())
                        .bearer_auth(bearer)
                        .header(ACCEPT_ENCODING, STORED_ENCODING);
                    if provider == RemoteCacheProvider::Lpm {
                        request = request.header(DOWNLOAD_REDIRECT_HEADER, "1");
                    }
                    async move {
                        let response = tokio::time::timeout(idle, request.send())
                            .await
                            .map_err(|_| no_answer("remote cache lookup failed", idle))?
                            .map_err(|error| {
                                RemoteCacheRequestError::from_send(
                                    "remote cache lookup failed",
                                    &error,
                                )
                            })?;
                        answer_or_rejection(response, browser_login, idle).await
                    }
                })
                .await?;
            if response.status() != StatusCode::TOO_MANY_REQUESTS {
                break response;
            }
            let limit = read_limit_reached(response, idle).await;
            // A wait this short is the server's room for requests at once, not
            // a spent limit: a hit is worth looking up again after it, unless
            // lookups were paused meanwhile.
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
        };

        let tag = artifact_header(&response, ARTIFACT_TAG_HEADER);
        let advertised_sha = artifact_header(&response, ARTIFACT_SHA_HEADER);
        let mut response = match response.status() {
            StatusCode::OK => response,
            status if status.is_redirection() => {
                // The redirect carries what verifies the download; without it
                // storage isn't asked, as the artifact couldn't be restored.
                if advertised_sha.is_none() {
                    return Err(MISSING_CONTENT_HASH.into());
                }
                if self.signature_key.is_some() && tag.is_none() {
                    return Err(MISSING_SIGNATURE_TAG.into());
                }
                match fetch_redirected_artifact(&url, &response, idle).await {
                    Ok(Some(artifact)) => artifact,
                    Ok(None) => return Ok(None),
                    Err(RemoteCacheRequestError::Unreachable(message)) => {
                        self.limits.stop_lookups();
                        return Err(format!(
                            "{message}; skipping remote cache lookups for the rest of this run"
                        ));
                    }
                    Err(error) => return Err(error.into_message("")),
                }
            }
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::FORBIDDEN | StatusCode::PAYMENT_REQUIRED => {
                let refusal = self.read_refusal(response, "lookup").await;
                if self.limits.refuse_lookups() {
                    install_ui::warn_untrusted(&format!(
                        "{}; skipping the remote cache for this run",
                        refusal.detail
                    ));
                }
                return Ok(None);
            }
            _ => return Err(self.http_error(response, "lookup").await),
        };

        if let Some(length) = response.content_length()
            && length > self.max_artifact_bytes
        {
            return Err(oversized_download(self.max_artifact_bytes));
        }

        let mut temp = tempfile::NamedTempFile::new()
            .map_err(|e| format!("failed to create remote cache temp file: {e}"))?;
        let digests = copy_response_to_temp(
            &mut response,
            &mut temp,
            self.signature_key.as_deref(),
            self.max_artifact_bytes,
            idle,
        )
        .await?;

        // A downloaded artifact is extracted into the project tree only after
        // the advertised content hash passes. When a signing key is configured,
        // the HMAC must pass too, so a cache host without the key can't forge
        // restoreable bytes.
        let Some(advertised_sha) = &advertised_sha else {
            return Err(MISSING_CONTENT_HASH.into());
        };
        verify_artifact_sha(advertised_sha, &digests.sha256_hex)?;

        if let Some(key) = &self.signature_key {
            let Some(tag) = tag else {
                return Err(MISSING_SIGNATURE_TAG.into());
            };
            verify_artifact_tag(key, &tag, &digests.hmac_tag)?;
        }
        Ok(Some(temp))
    }

    fn upload_in_background(
        &self,
        published: lpm_task::cache::PublishedCacheEntry,
        duration_ms: u64,
    ) {
        let client = self.clone();
        spawn_background(async move {
            let _slot = UPLOAD_SLOTS
                .acquire()
                .await
                .expect("the upload slots are never closed");
            if let Err(reason) = client.upload_local_entry(published, duration_ms).await {
                warn_once(&reason);
            }
        });
    }

    /// Builds the artifact from the local cache entry the task's run
    /// published, which holds the outputs as the task left them, and uploads
    /// it. Earlier uploads may have stopped or paused uploads while this one
    /// waited for a slot.
    async fn upload_local_entry(
        &self,
        published: lpm_task::cache::PublishedCacheEntry,
        duration_ms: u64,
    ) -> Result<(), String> {
        if self.limits.uploads_refused() {
            return Ok(());
        }
        if self.limits.uploads_paused() {
            self.skipping_while_busy(LimitedRequest::Upload);
            return Ok(());
        }
        if !self.cache_takes_uploads().await {
            return Ok(());
        }
        let key = published.key().to_owned();
        let signature_key = self.signature_key.clone();
        let (artifact, digests) = tokio::task::spawn_blocking(move || {
            write_artifact_from_local_entry(&published, signature_key.as_deref())
        })
        .await
        .map_err(|e| format!("failed to create remote cache artifact: {e}"))??;
        let artifact_len = artifact
            .as_file()
            .metadata()
            .map_err(|e| format!("failed to stat remote cache artifact: {e}"))?
            .len();
        self.check_upload_size(artifact_len)?;
        self.upload_artifact(
            &key,
            artifact.as_file(),
            artifact_len,
            &digests,
            duration_ms,
        )
        .await
    }

    fn check_upload_size(&self, artifact_len: u64) -> Result<(), String> {
        if artifact_len > self.max_artifact_bytes {
            return Err(format!(
                "remote cache artifact exceeds the {} upload limit; skipping upload",
                format_cap(self.max_artifact_bytes),
            ));
        }
        Ok(())
    }

    /// Uploads the artifact in `artifact`, going once more after a 429 with a
    /// short wait, and pausing uploads after one that asks for longer.
    async fn upload_artifact(
        &self,
        key: &str,
        artifact: &File,
        artifact_len: u64,
        digests: &ArtifactDigests,
        duration_ms: u64,
    ) -> Result<(), String> {
        let client = http_client()?;
        let url = self.artifact_url(key)?;
        let idle = self.idle_timeout;
        let browser_login = self.refreshes_on_vercel_rejection();
        let refused = self.token_refused("remote cache upload was not authorized");
        let mut retried = false;
        loop {
            let response = self
                .send_authenticated(Some(LimitedRequest::Upload), &refused, |bearer: String| {
                    let request = upload_request(
                        client,
                        &url,
                        bearer,
                        artifact,
                        artifact_len,
                        digests,
                        duration_ms,
                    );
                    async move {
                        let (request, progress) = request?;
                        let response = until_stalled(&progress, idle, request.send())
                            .await
                            .ok_or_else(|| {
                                RemoteCacheRequestError::Unreachable(format!(
                                    "remote cache upload stalled: nothing moved for {}",
                                    format_wait(idle)
                                ))
                            })?
                            .map_err(|error| {
                                RemoteCacheRequestError::from_send(
                                    "remote cache upload failed",
                                    &error,
                                )
                            })?;
                        answer_or_rejection(response, browser_login, idle).await
                    }
                })
                .await?;

            // A conflict is another upload storing this artifact, which serves
            // the next lookup as well as this one would.
            if response.status().is_success() || response.status() == StatusCode::CONFLICT {
                return Ok(());
            }
            let status = response.status();
            if matches!(status, StatusCode::FORBIDDEN | StatusCode::PAYMENT_REQUIRED) {
                let refusal = self.read_refusal(response, "upload").await;
                // A cache too full for this upload may still take a later or
                // smaller one.
                if refusal.code.as_deref() == Some(QUOTA_EXCEEDED_CODE) {
                    return Err(format!("{}; continuing without it", refusal.detail));
                }
                let (stopped, skipped) =
                    if status == StatusCode::PAYMENT_REQUIRED || refusal.token_rejected {
                        (self.limits.refuse_lookups(), "the remote cache")
                    } else {
                        (self.limits.refuse_uploads(), "remote cache uploads")
                    };
                if stopped {
                    install_ui::warn_untrusted(&format!(
                        "{}; skipping {skipped} for this run",
                        refusal.detail
                    ));
                }
                return Ok(());
            }
            if response.status() != StatusCode::TOO_MANY_REQUESTS {
                return Err(self.http_error(response, "upload").await);
            }
            let limit = read_limit_reached(response, idle).await;
            // A wait this short is the server's room for uploads at once, not a
            // spent limit: the upload goes again rather than being dropped,
            // unless uploads were paused meanwhile.
            if !retried && limit.wait <= MAX_RETRY_WAIT {
                retried = true;
                tokio::time::sleep(limit.wait + retry_jitter(key, limit.wait)).await;
                if self.limits.uploads_refused() {
                    return Ok(());
                }
                if self.limits.uploads_paused() {
                    self.skipping_while_busy(LimitedRequest::Upload);
                    return Ok(());
                }
                continue;
            }
            self.limit_reached(LimitedRequest::Upload, limit);
            return Ok(());
        }
    }

    /// Pauses the refused kind of request for as long as the cache server
    /// asks, and warns the first time the run reaches that limit.
    fn limit_reached(&self, request: LimitedRequest, limit: LimitReached) {
        // A pause of a few seconds is the server's room for requests at once,
        // not a spent limit: it gets its own notice, leaving the warning for a
        // longer limit later.
        if limit.wait <= MAX_RETRY_WAIT {
            self.limits.pause(request, limit.wait);
            self.skipping_while_busy(request);
            return;
        }
        self.limits.spend(request, limit.wait);
        if !self.limits.first_warning(request) {
            return;
        }
        let skipped = match request {
            LimitedRequest::Lookup if !self.read_only => "lookups and uploads",
            LimitedRequest::Lookup => "lookups",
            LimitedRequest::Upload => "uploads",
        };
        install_ui::warn_untrusted(&format!(
            "{}; skipping remote cache {skipped} for {}",
            limit.message,
            format_wait(limit.wait),
        ));
    }

    /// Notes, once a run for each kind, that requests are being skipped
    /// while the cache server is busy for a moment. A request paused by a
    /// spent limit has that limit's warning instead.
    fn skipping_while_busy(&self, request: LimitedRequest) {
        if self.limits.paused_by_a_limit(request) || !self.limits.first_busy_notice(request) {
            return;
        }
        install_ui::skipped(busy_notice(request));
    }

    fn artifact_url(&self, key: &str) -> Result<reqwest::Url, String> {
        let mut url = reqwest::Url::parse(&format!("{}/artifacts/{key}", self.base_url))
            .map_err(|e| format!("invalid remote cache URL: {e}"))?;
        if let Some((name, team)) = self.team_query() {
            url.query_pairs_mut().append_pair(name, team);
        }
        Ok(url)
    }

    fn status_url(&self) -> Result<reqwest::Url, String> {
        let mut url = reqwest::Url::parse(&format!("{}/artifacts/status", self.base_url))
            .map_err(|e| format!("invalid remote cache status URL: {e}"))?;
        if let Some((name, team)) = self.team_query() {
            url.query_pairs_mut().append_pair(name, team);
        }
        Ok(url)
    }

    /// The query parameter that names the team. Vercel takes a team ID as
    /// `teamId`: one whose source names it by ID, or one with the `team_`
    /// prefix, as turbo tells them apart.
    fn team_query(&self) -> Option<(&'static str, &str)> {
        let team = self.team.as_deref()?;
        let name = if self.provider == RemoteCacheProvider::Vercel
            && (self.team_by_id || team.starts_with("team_"))
        {
            "teamId"
        } else {
            "slug"
        };
        Some((name, team))
    }

    /// Whether the cache stores what this run uploads, asked once a run
    /// before its first upload. Vercel answers an upload with a read-only
    /// token as if it stored it and drops it, so its status says so first.
    /// A status that can't be read leaves uploads on.
    async fn cache_takes_uploads(&self) -> bool {
        if self.provider != RemoteCacheProvider::Vercel {
            return true;
        }
        let status = self
            .limits
            .upload_status
            .get_or_init(|| async { self.clone().fetch_status_async().await.ok() })
            .await;
        let refusal = match status {
            Some(status) if status.read_only => {
                format!(
                    "{} can read Vercel Remote Cache but not write to it; skipping remote cache uploads for this run",
                    self.credential
                )
            }
            Some(FetchedRemoteStatus {
                status: Some(state),
                ..
            }) if state != "enabled" => {
                format!(
                    "Vercel Remote Cache is {}; skipping remote cache uploads for this run",
                    state.replace('_', " ")
                )
            }
            _ => return true,
        };
        if self.limits.refuse_uploads() {
            install_ui::warn_untrusted(&refusal);
        }
        false
    }
}

struct ArtifactDigests {
    sha256_hex: String,
    hmac_tag: Option<String>,
}

fn resolve_client(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<Option<RemoteCacheClient>, String> {
    if !remote_cache_requested(lpm_config) {
        return Ok(None);
    }

    let config = lpm_config.and_then(|cfg| cfg.remote_cache.as_ref());
    match resolve_provider(config)? {
        RemoteCacheProvider::Lpm => resolve_lpm_client(config, session).map(Some),
        RemoteCacheProvider::Vercel => resolve_vercel_client(config).map(Some),
    }
}

/// `LPM_REMOTE_CACHE_PROVIDER`, else `remoteCache.provider`.
fn resolve_provider(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<RemoteCacheProvider, String> {
    let Some(value) = std::env::var(PROVIDER_VARIABLE)
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return Ok(config.map(|cfg| cfg.provider).unwrap_or_default());
    };
    match value.trim() {
        "lpm" => Ok(RemoteCacheProvider::Lpm),
        "vercel" => Ok(RemoteCacheProvider::Vercel),
        other => Err(format!(
            "{PROVIDER_VARIABLE} must be \"lpm\" or \"vercel\", not \"{other}\""
        )),
    }
}

fn resolve_lpm_client(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<RemoteCacheClient, String> {
    let active_registry = session.as_ref().map(|session| session.registry_url());
    let env_url_set = std::env::var("LPM_REMOTE_CACHE_URL")
        .ok()
        .is_some_and(|url| !url.trim().is_empty());
    let base_url = resolve_base_url(config.and_then(|cfg| cfg.url.as_deref()), active_registry)?;
    let cache_matches_registry = cache_origin_matches_registry(&base_url, active_registry);
    let env_token = std::env::var("LPM_REMOTE_CACHE_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty());
    let credential = if env_token.is_some() {
        "LPM_REMOTE_CACHE_TOKEN"
    } else {
        "your LPM login"
    };
    let auth = match env_token {
        Some(_token) if !env_url_set && !cache_matches_registry => {
            return Err(
                "remote cache URL in project config points to a host other than the active LPM registry; set LPM_REMOTE_CACHE_URL explicitly to bind LPM_REMOTE_CACHE_TOKEN to that host"
                    .to_string(),
            );
        }
        Some(token) => RemoteCacheAuth::Static(token),
        // The ambient registry login token (keychain / LPM_TOKEN) is only sent
        // when the cache lives on the LPM registry origin. A cache URL from a
        // checked-in lpm.json that points elsewhere must carry its own
        // LPM_REMOTE_CACHE_TOKEN, so a hostile config can't redirect the
        // registry credential to an attacker-controlled host.
        None if cache_matches_registry => {
            let registry_origin = registry_origin_for_auth(&base_url)
                .ok_or_else(|| "invalid remote cache origin".to_string())?;
            let session = session
                .filter(|session| {
                    registry_origin_for_auth(session.registry_url())
                        .is_some_and(|origin| origin.eq_ignore_ascii_case(&registry_origin))
                })
                .unwrap_or_else(|| {
                    Arc::new(lpm_auth::SessionManager::new(registry_origin.clone(), None))
                });
            RemoteCacheAuth::Session(session)
        }
        None => {
            return Err(
                "remote cache is configured for a host other than the LPM registry; set LPM_REMOTE_CACHE_TOKEN and LPM_REMOTE_CACHE_URL to authenticate (the registry login token is never sent to third-party cache hosts)"
                    .to_string(),
            );
        }
    };
    let signature_key = resolve_signature_key(config)?;
    if !cache_matches_registry && signature_key.is_none() {
        return Err(
            "remote cache is configured for a host other than the LPM registry; set LPM_REMOTE_CACHE_SIGNATURE_KEY so third-party artifacts are signed before restore"
                .into(),
        );
    }

    let team =
        non_empty_env("LPM_REMOTE_CACHE_TEAM").or_else(|| config.and_then(|cfg| cfg.team.clone()));
    let limits = RequestLimits::for_cache(&base_url, team.as_deref());
    Ok(RemoteCacheClient {
        provider: RemoteCacheProvider::Lpm,
        base_url,
        auth,
        credential,
        team,
        team_by_id: false,
        signature_key,
        read_only: read_only(config),
        env_policy: config.map(|cfg| cfg.env.clone()).unwrap_or_default(),
        max_artifact_bytes: if cache_matches_registry {
            REGISTRY_MAX_ARTIFACT_BYTES
        } else {
            MAX_REMOTE_ARTIFACT_BYTES
        },
        idle_timeout: REMOTE_CACHE_IDLE_TIMEOUT,
        limits,
    })
}

/// The client for Vercel Remote Cache. Its token comes only from the
/// variables CI and Vercel builds set for it, never from LPM's own
/// credentials, and goes only to Vercel's API, or to an
/// `LPM_VERCEL_API_URL` set in the same environment.
fn resolve_vercel_client(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<RemoteCacheClient, String> {
    if config.is_some_and(|cfg| cfg.url.is_some()) {
        return Err(
            "remoteCache.url doesn't apply to the vercel provider; remove it, or set remoteCache.provider to \"lpm\" to use another cache server"
                .into(),
        );
    }
    let api = crate::vercel::api_base()?;
    let credential = vercel_credential(&api, config.and_then(|cfg| cfg.team.as_deref()))?
        .ok_or(
            "remote cache provider is vercel but no Vercel token is set; run `lpm login --vercel`, or set TURBO_TOKEN and TURBO_TEAM",
        )?;
    let signature_key = resolve_signature_key(config)?;
    let base_url = format!("{api}/v8");
    let limits = RequestLimits::for_cache(
        &base_url,
        credential.team.as_ref().map(|team| team.name.as_str()),
    );
    Ok(RemoteCacheClient {
        provider: RemoteCacheProvider::Vercel,
        base_url,
        auth: credential.auth,
        credential: credential.source,
        team_by_id: credential.team.as_ref().is_some_and(|team| team.by_id),
        team: credential.team.map(|team| team.name),
        signature_key,
        read_only: read_only(config),
        env_policy: config.map(|cfg| cfg.env.clone()).unwrap_or_default(),
        max_artifact_bytes: VERCEL_MAX_ARTIFACT_BYTES,
        idle_timeout: REMOTE_CACHE_IDLE_TIMEOUT,
        limits,
    })
}

/// What messages call the login `lpm login --vercel` stored.
const STORED_VERCEL_LOGIN: &str = "your `lpm login --vercel` login";

/// A Vercel credential for the remote cache, the team its requests name, and
/// what messages call it.
struct VercelCredential {
    auth: RemoteCacheAuth,
    team: Option<Team>,
    source: &'static str,
}

/// The team a cache's requests name, and whether where it came from names
/// it by ID, as `TURBO_TEAMID` and `VERCEL_ARTIFACTS_OWNER` do, rather than
/// by a slug or either.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Team {
    name: String,
    by_id: bool,
}

impl Team {
    fn named(name: String) -> Self {
        Self { name, by_id: false }
    }

    fn id(name: String) -> Self {
        Self { name, by_id: true }
    }
}

/// `TURBO_TOKEN`, with `TURBO_TEAMID` or `TURBO_TEAM`, as CI and Vercel's
/// GitHub Action set them; else `VERCEL_ARTIFACTS_TOKEN`, with the
/// `VERCEL_ARTIFACTS_OWNER` it belongs to, as Vercel's builds set them; else
/// the login `lpm login --vercel` stored, which goes only to Vercel's own
/// API (`api`). Each names the team in `remoteCache.team` when it gives
/// none, and `LPM_REMOTE_CACHE_TEAM` names it over all of them.
fn vercel_credential(
    api: &str,
    config_team: Option<&str>,
) -> Result<Option<VercelCredential>, String> {
    let team_override = non_empty_env("LPM_REMOTE_CACHE_TEAM").map(Team::named);
    let config_team = || config_team.map(|team| Team::named(team.to_owned()));
    let from_env = |token: String, source: &'static str, team: Option<Team>| {
        if token
            .bytes()
            .all(|byte| byte == b'\t' || !(byte < 0x20 || byte == 0x7f))
        {
            Ok(Some(VercelCredential {
                auth: RemoteCacheAuth::Static(token),
                team,
                source,
            }))
        } else {
            Err(format!(
                "{source} holds a character, such as a newline, that an HTTP header can't carry"
            ))
        }
    };
    if let Some(token) = non_empty_env("TURBO_TOKEN") {
        let team = team_override
            .or_else(|| non_empty_env("TURBO_TEAMID").map(Team::id))
            .or_else(|| non_empty_env("TURBO_TEAM").map(Team::named))
            .or_else(config_team);
        return from_env(token, "TURBO_TOKEN", team);
    }
    if let Some(token) = non_empty_env("VERCEL_ARTIFACTS_TOKEN") {
        let team = team_override
            .or_else(|| non_empty_env("VERCEL_ARTIFACTS_OWNER").map(Team::id))
            .or_else(config_team);
        return from_env(token, "VERCEL_ARTIFACTS_TOKEN", team);
    }
    let Some((auth, login_team)) = stored_vercel_auth()? else {
        return Ok(None);
    };
    crate::vercel::takes_stored_login(api)?;
    Ok(Some(VercelCredential {
        auth,
        team: team_override.or_else(config_team).or(login_team),
        source: STORED_VERCEL_LOGIN,
    }))
}

/// The stored Vercel login as remote cache requests send it, and the team it
/// names.
type StoredVercelAuth = Result<Option<(RemoteCacheAuth, Option<Team>)>, String>;

/// Each LPM home's stored Vercel login, read once a process: every task's
/// client shares its auth, and a browser login's one session, instead of
/// each task reading the credential store.
static STORED_VERCEL_LOGINS: Mutex<BTreeMap<PathBuf, StoredVercelAuth>> =
    Mutex::new(BTreeMap::new());

fn stored_vercel_auth() -> StoredVercelAuth {
    let home = LpmRoot::from_env()
        .map(|root| root.root().to_path_buf())
        .unwrap_or_default();
    STORED_VERCEL_LOGINS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(home)
        .or_insert_with(read_stored_vercel_auth)
        .clone()
}

fn read_stored_vercel_auth() -> StoredVercelAuth {
    let Some((login, _)) = crate::vercel::stored_login()? else {
        return Ok(None);
    };
    let team = login
        .account()
        .team
        .as_ref()
        .map(|team| Team::id(team.id.clone()));
    let auth = match login {
        crate::vercel::StoredLogin::Token { token, .. } => RemoteCacheAuth::Static(token),
        crate::vercel::StoredLogin::Oauth {
            access_token,
            expires_at,
            ..
        } => {
            RemoteCacheAuth::VercelBrowserLogin(Arc::new(crate::vercel::oauth::OauthSession::new(
                crate::vercel::API.to_owned(),
                access_token,
                expires_at,
            )))
        }
    };
    Ok(Some((auth, team)))
}

/// `LPM_REMOTE_CACHE_SIGNATURE_KEY`, which `remoteCache.signature` requires.
fn resolve_signature_key(
    config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>,
) -> Result<Option<String>, String> {
    let signature_key = std::env::var("LPM_REMOTE_CACHE_SIGNATURE_KEY")
        .ok()
        .filter(|key| !key.is_empty());
    if config.is_some_and(|cfg| cfg.signature) && signature_key.is_none() {
        return Err(
            "remoteCache.signature is true but LPM_REMOTE_CACHE_SIGNATURE_KEY is not set".into(),
        );
    }
    Ok(signature_key)
}

fn read_only(config: Option<&lpm_runner::lpm_json::RemoteCacheConfig>) -> bool {
    env_flag("LPM_REMOTE_CACHE_READ_ONLY").unwrap_or(false)
        || config.is_some_and(|cfg| cfg.read_only)
}

/// A variable's value with surrounding whitespace removed, or `None` when it
/// is unset or blank.
fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn remote_status(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> RemoteStatus {
    let disabled = RemoteStatus {
        enabled: false,
        provider: None,
        url: None,
        team: None,
        status: Some("disabled".into()),
        read_only: false,
        usage_bytes: None,
        limit_bytes: None,
        error: None,
    };
    if !remote_cache_requested(lpm_config) {
        return disabled;
    }

    let client = match resolve_client(lpm_config, session) {
        Ok(Some(client)) => client,
        Ok(None) => return disabled,
        Err(error) => {
            return RemoteStatus {
                enabled: true,
                provider: resolve_provider(lpm_config.and_then(|cfg| cfg.remote_cache.as_ref()))
                    .ok(),
                status: None,
                error: Some(error),
                ..disabled
            };
        }
    };

    let configured = RemoteStatus {
        enabled: true,
        provider: Some(client.provider),
        url: Some(client.base_url.clone()),
        team: client.team.clone(),
        status: None,
        ..disabled
    };
    match client.fetch_status() {
        Ok(remote) => RemoteStatus {
            status: remote.status,
            read_only: remote.read_only,
            usage_bytes: remote.usage_bytes,
            limit_bytes: remote.limit_bytes,
            ..configured
        },
        Err(error) => RemoteStatus {
            error: Some(error),
            ..configured
        },
    }
}

#[derive(Clone)]
struct FetchedRemoteStatus {
    status: Option<String>,
    read_only: bool,
    usage_bytes: Option<u64>,
    limit_bytes: Option<u64>,
}

impl RemoteCacheClient {
    fn fetch_status(&self) -> Result<FetchedRemoteStatus, String> {
        block_on_remote(self.clone().fetch_status_async())
    }

    async fn fetch_status_async(self) -> Result<FetchedRemoteStatus, String> {
        let client = http_client()?;
        let url = self.status_url()?;
        let idle = self.idle_timeout;
        let browser_login = self.refreshes_on_vercel_rejection();
        let rejected = self.token_refused(match self.auth {
            RemoteCacheAuth::Session(_) => {
                "the remote cache rejected your LPM credentials (HTTP 401); run `lpm login` or check LPM_TOKEN"
            }
            RemoteCacheAuth::Static(_) | RemoteCacheAuth::VercelBrowserLogin(_) => {
                "the remote cache rejected LPM_REMOTE_CACHE_TOKEN (HTTP 401); check that the token is valid and has a cache scope"
            }
        });
        let response = self
            .send_authenticated(None, &rejected, |bearer: String| {
                let request = client.get(url.clone()).bearer_auth(bearer);
                async move {
                    let response = tokio::time::timeout(idle, request.send())
                        .await
                        .map_err(|_| no_answer("remote cache status failed", idle))?
                        .map_err(|error| {
                            RemoteCacheRequestError::Message(format!(
                                "remote cache status failed: {}",
                                lpm_http::display_error(&error)
                            ))
                        })?;
                    answer_or_rejection(response, browser_login, idle).await
                }
            })
            .await?;

        if !response.status().is_success() {
            return Err(self.http_error(response, "status").await);
        }

        let body = read_remote_status_body(response, idle).await?;
        Ok(FetchedRemoteStatus {
            status: body
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            read_only: body.get("readOnly").and_then(serde_json::Value::as_bool) == Some(true),
            usage_bytes: body
                .get("usageBytes")
                .or_else(|| body.get("usage_bytes"))
                .and_then(serde_json::Value::as_u64),
            limit_bytes: body
                .get("limitBytes")
                .or_else(|| body.get("limit_bytes"))
                .and_then(serde_json::Value::as_u64),
        })
    }
}

/// Read a status or error body of at most `MAX_REMOTE_STATUS_BYTES`, giving
/// up once it stops arriving for `idle`.
async fn read_remote_status_body(
    response: reqwest::Response,
    idle: Duration,
) -> Result<serde_json::Value, String> {
    let bytes = read_remote_status_bytes(response, idle).await?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("remote cache status returned invalid JSON: {error}"))
}

/// The cache server's answer, or the token's rejection: HTTP 401, or, for a
/// Vercel browser login (`browser_login`), Vercel's 403 with `invalidToken`,
/// which a refresh can get past. Any other 403 comes back as it was, read.
async fn answer_or_rejection(
    response: reqwest::Response,
    browser_login: bool,
    idle: Duration,
) -> Result<reqwest::Response, RemoteCacheRequestError> {
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED {
        return Err(RemoteCacheRequestError::Unauthorized);
    }
    if status != StatusCode::FORBIDDEN || !browser_login {
        return Ok(response);
    }
    let headers = response.headers().clone();
    let body = read_remote_status_bytes(response, idle)
        .await
        .map_err(RemoteCacheRequestError::Message)?;
    let token_rejected = serde_json::from_slice::<serde_json::Value>(&body)
        .is_ok_and(|body| body["error"]["invalidToken"].as_bool() == Some(true));
    if token_rejected {
        return Err(RemoteCacheRequestError::Unauthorized);
    }
    let mut read = http::Response::new(body);
    *read.status_mut() = status;
    *read.headers_mut() = headers;
    Ok(reqwest::Response::from(read))
}

async fn read_remote_status_bytes(
    mut response: reqwest::Response,
    idle: Duration,
) -> Result<Vec<u8>, String> {
    let limit = MAX_REMOTE_STATUS_BYTES as usize;
    let content_length = response.content_length();
    if content_length.is_some_and(|length| length > MAX_REMOTE_STATUS_BYTES) {
        return Err(status_body_too_large());
    }
    let mut bytes = Vec::with_capacity(content_length.unwrap_or(0) as usize);
    while let Some(chunk) = tokio::time::timeout(idle, response.chunk())
        .await
        .map_err(|_| {
            format!(
                "remote cache response stalled: nothing arrived for {}",
                format_wait(idle)
            )
        })?
        .map_err(|error| format!("failed to read remote cache status response: {error}"))?
    {
        if bytes.len() + chunk.len() > limit {
            return Err(status_body_too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn status_body_too_large() -> String {
    format!(
        "remote cache status response exceeds the {} limit",
        format_bytes(MAX_REMOTE_STATUS_BYTES)
    )
}

/// Reads a 429's message and wait: `Retry-After`, in seconds or as a date,
/// else the body's `retryAfter` seconds, else a minute; at least a second and
/// at most a day.
async fn read_limit_reached(response: reqwest::Response, idle: Duration) -> LimitReached {
    let header_wait = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_retry_after(value, SystemTime::now()));
    let body = read_remote_status_body(response, idle).await.ok();
    // The LPM.dev Registry's error is a string; Vercel's an object with a
    // message.
    let message = body
        .as_ref()
        .and_then(|body| body.get("error"))
        .and_then(|error| error.as_str().or_else(|| error.get("message")?.as_str()))
        .unwrap_or("remote cache limit reached")
        .to_owned();
    let wait = header_wait
        .or_else(|| {
            body.as_ref()
                .and_then(|body| body.get("retryAfter"))
                .and_then(serde_json::Value::as_f64)
                .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        })
        .unwrap_or(DEFAULT_LIMIT_PAUSE)
        .clamp(Duration::from_secs(1), MAX_LIMIT_PAUSE);
    LimitReached { message, wait }
}

fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or(Duration::ZERO))
}

/// A wait in the largest whole unit that fits, rounded up.
fn format_wait(wait: Duration) -> String {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    let (count, unit) = if seconds < 60 {
        (seconds, "second")
    } else if seconds < 60 * 60 {
        (seconds.div_ceil(60), "minute")
    } else {
        (seconds.div_ceil(60 * 60), "hour")
    };
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

impl RemoteCacheClient {
    async fn http_error(&self, response: reqwest::Response, operation: &str) -> String {
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            let limit = read_limit_reached(response, self.idle_timeout).await;
            return format!(
                "{}; try again in {}",
                limit.message,
                format_wait(limit.wait)
            );
        }
        let refusal = self.read_refusal(response, operation).await;
        if operation == "status" {
            refusal.detail
        } else {
            format!("{}; continuing without it", refusal.detail)
        }
    }

    async fn read_refusal(&self, response: reqwest::Response, operation: &str) -> Refusal {
        let status = response.status();
        let body = if matches!(status, StatusCode::FORBIDDEN | StatusCode::PAYMENT_REQUIRED) {
            read_remote_status_body(response, self.idle_timeout)
                .await
                .ok()
        } else {
            None
        };
        match self.provider {
            RemoteCacheProvider::Lpm => lpm_refusal(status, body.as_ref(), operation),
            RemoteCacheProvider::Vercel => self.vercel_refusal(status, body.as_ref(), operation),
        }
    }

    /// Whether a refresh may follow Vercel's 403 with `invalidToken`, which
    /// is how it refuses an expired or revoked token: only a browser login
    /// has anything to refresh.
    fn refreshes_on_vercel_rejection(&self) -> bool {
        matches!(self.auth, RemoteCacheAuth::VercelBrowserLogin(_))
    }

    /// What a token the server still refuses after any refresh is called:
    /// `lpm_message` for the `lpm` provider, Vercel's own words for Vercel.
    fn token_refused(&self, lpm_message: &'static str) -> String {
        match self.provider {
            RemoteCacheProvider::Lpm => lpm_message.to_string(),
            RemoteCacheProvider::Vercel => self.vercel_rejection(),
        }
    }

    fn vercel_rejection(&self) -> String {
        if self.credential == STORED_VERCEL_LOGIN {
            format!(
                "Vercel rejected {}; run `lpm login --vercel` again",
                self.credential
            )
        } else {
            format!(
                "Vercel rejected {}; check that it is valid and hasn't expired",
                self.credential
            )
        }
    }

    /// Vercel's refusals: `{"error": {"code", "message"}}`, with
    /// `invalidToken` set when the token itself is no good.
    fn vercel_refusal(
        &self,
        status: StatusCode,
        body: Option<&serde_json::Value>,
        operation: &str,
    ) -> Refusal {
        let error = body.and_then(|body| body.get("error"));
        let code = error
            .and_then(|error| error.get("code"))
            .and_then(serde_json::Value::as_str);
        let token_rejected = error
            .and_then(|error| error.get("invalidToken"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        let credential = self.credential;
        let detail = if token_rejected {
            self.vercel_rejection()
        } else if status == StatusCode::PAYMENT_REQUIRED {
            "Vercel Remote Cache needs a payment method for this team; update it in the team's billing settings".to_string()
        } else {
            match code {
                Some("remote_caching_disabled") => {
                    "Vercel Remote Cache is disabled for this team; turn it on in the team's settings".to_string()
                }
                Some("remote_caching_over_limit") => {
                    "Vercel Remote Cache reached the team's usage limit".to_string()
                }
                Some("remote_caching_paused") => {
                    "Vercel Remote Cache is paused because the team reached its spend cap".to_string()
                }
                _ if status == StatusCode::FORBIDDEN => match &self.team {
                    Some(team) => format!(
                        "Vercel refused {credential} access to team {team}'s remote cache; check the team and the token's scope"
                    ),
                    None => format!(
                        "Vercel refused {credential} access to the remote cache; set remoteCache.team to the team the token belongs to"
                    ),
                },
                _ => format!("remote cache {operation} returned HTTP {}", status.as_u16()),
            }
        };
        Refusal {
            detail,
            code: code.map(ToOwned::to_owned),
            token_rejected,
        }
    }
}

/// The code the cache server gives an upload it couldn't make room for:
/// a smaller or later upload may still fit.
const QUOTA_EXCEEDED_CODE: &str = "REMOTE_CACHE_QUOTA_EXCEEDED";

/// A refused remote cache request: what to tell the user, the server's code
/// for it, if any, and whether the token itself was refused, which no later
/// request can get past.
struct Refusal {
    detail: String,
    code: Option<String>,
    token_rejected: bool,
}

/// The LPM.dev Registry's refusals: `{"error", "code", "status"}`.
fn lpm_refusal(status: StatusCode, body: Option<&serde_json::Value>, operation: &str) -> Refusal {
    let code = body
        .and_then(|body| body.get("code"))
        .and_then(serde_json::Value::as_str);
    let cache_status = body
        .and_then(|body| body.get("status"))
        .and_then(serde_json::Value::as_str);
    let detail = if status == StatusCode::PAYMENT_REQUIRED && code == Some("ORG_BILLING_LAPSED") {
        "remote cache is unavailable because organization billing requires attention; restore the subscription".to_string()
    } else if status == StatusCode::FORBIDDEN {
        match cache_status {
            Some("paused") => "remote cache is paused; check the cache settings".to_string(),
            Some("disabled") => {
                "remote cache is disabled; check the plan and cache settings".to_string()
            }
            Some("over_limit") => {
                "remote cache quota was exceeded; free cache space or enable overage".to_string()
            }
            _ => "remote cache authorization failed; check the token permissions".to_string(),
        }
    } else {
        format!("remote cache {operation} returned HTTP {}", status.as_u16())
    };
    Refusal {
        detail,
        code: code.map(ToOwned::to_owned),
        token_rejected: false,
    }
}

/// The value of an artifact header, if it's text.
fn artifact_header(response: &reqwest::Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

const MISSING_CONTENT_HASH: &str =
    "remote cache artifact is missing a content hash; treating it as a miss";
const MISSING_SIGNATURE_TAG: &str =
    "remote cache artifact is missing a signature tag; treating it as a miss";

const MAX_ARTIFACT_REDIRECTS: usize = 5;

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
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

fn is_public_ipv6(ip: std::net::Ipv6Addr) -> bool {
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

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_public_ipv4(v4),
        std::net::IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn same_redirect_host(lookup_url: &reqwest::Url, target: &reqwest::Url) -> bool {
    match (lookup_url.host_str(), target.host_str()) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        _ => false,
    }
}

fn is_localhost_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("localhost"))
}

fn allow_redirect_ip(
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
async fn fetch_redirected_artifact(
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

const REDIRECT_HOP_CLIENT_POOL_CAPACITY: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RedirectHopClientKey {
    domain: String,
    port: u16,
    addrs: Vec<std::net::SocketAddr>,
}

impl RedirectHopClientKey {
    fn new(domain: &str, port: u16, resolved: &[std::net::SocketAddr]) -> Self {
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

struct RedirectHopClientPool<T> {
    entries: VecDeque<(RedirectHopClientKey, T)>,
    capacity: usize,
}

impl<T: Clone> RedirectHopClientPool<T> {
    const fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity,
        }
    }

    fn get(&mut self, key: &RedirectHopClientKey) -> Option<T> {
        let index = self.entries.iter().position(|(cached, _)| cached == key)?;
        let entry = self.entries.remove(index)?;
        let value = entry.1.clone();
        self.entries.push_back(entry);
        Some(value)
    }

    fn insert_or_get(&mut self, key: RedirectHopClientKey, value: T) -> T {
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

static REDIRECT_HOP_CLIENTS: Mutex<RedirectHopClientPool<Client>> = Mutex::new(
    RedirectHopClientPool::new(REDIRECT_HOP_CLIENT_POOL_CAPACITY),
);

fn redirect_hop_client(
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

async fn send_redirected_artifact_hop(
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

/// One upload attempt's request, reading the artifact from its start, and
/// how its body moves.
fn upload_request(
    client: &Client,
    url: &reqwest::Url,
    bearer: String,
    artifact: &File,
    artifact_len: u64,
    digests: &ArtifactDigests,
    duration_ms: u64,
) -> Result<(reqwest::RequestBuilder, Arc<UploadProgress>), RemoteCacheRequestError> {
    let mut body_file = artifact.try_clone().map_err(|error| {
        RemoteCacheRequestError::Message(format!(
            "failed to retain remote cache artifact for upload: {error}"
        ))
    })?;
    body_file.rewind().map_err(|error| {
        RemoteCacheRequestError::Message(format!(
            "failed to rewind remote cache artifact for upload: {error}"
        ))
    })?;
    let progress = UploadProgress::new(artifact_len);
    let moved = Arc::clone(&progress);
    let body = futures::StreamExt::inspect(
        tokio_util::io::ReaderStream::with_capacity(
            tokio::fs::File::from_std(body_file),
            UPLOAD_READ_BYTES,
        ),
        move |chunk| {
            if let Ok(chunk) = chunk {
                moved.moved(chunk.len());
            }
        },
    );
    let mut request = client
        .put(url.clone())
        .bearer_auth(bearer)
        // Vercel's cache refuses an upload without it (HTTP 415).
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, artifact_len.to_string())
        .header(ARTIFACT_DURATION_HEADER, duration_ms.to_string())
        .header(ARTIFACT_SHA_HEADER, digests.sha256_hex.as_str())
        .header(
            ARTIFACT_CLIENT_INTERACTIVE_HEADER,
            if std::io::stdout().is_terminal() {
                "1"
            } else {
                "0"
            },
        )
        .body(Body::wrap_stream(body));
    if let Some(tag) = digests.hmac_tag.as_deref() {
        request = request.header(ARTIFACT_TAG_HEADER, tag);
    }
    if let Some(ci) = ci_name() {
        request = request.header(ARTIFACT_CLIENT_CI_HEADER, ci);
    }
    Ok((request, progress))
}

/// When an upload's body last handed bytes to its connection, and whether it
/// has handed over all of them, for [`until_stalled`].
struct UploadProgress {
    started: tokio::time::Instant,
    last_moved_ms: AtomicU64,
    sent: AtomicU64,
    len: u64,
}

impl UploadProgress {
    fn new(len: u64) -> Arc<Self> {
        Arc::new(Self {
            started: tokio::time::Instant::now(),
            last_moved_ms: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            len,
        })
    }

    fn moved(&self, bytes: usize) {
        self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
        self.last_moved_ms.store(
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn quiet_for(&self) -> Duration {
        self.started.elapsed().saturating_sub(Duration::from_millis(
            self.last_moved_ms.load(Ordering::Relaxed),
        ))
    }

    fn body_sent(&self) -> bool {
        self.sent.load(Ordering::Relaxed) >= self.len
    }
}

/// Runs an upload's request until it answers, or until its body stops moving
/// for `idle`; None when it stalled. The operating system may still be
/// sending up to [`UPLOAD_BYTES_IN_FLIGHT`] once the body is all handed over,
/// so the server then gets as long as those bytes take at the slowest uplink,
/// on top of `idle`, to receive them and answer.
async fn until_stalled<T>(
    progress: &UploadProgress,
    idle: Duration,
    request: impl Future<Output = T>,
) -> Option<T> {
    let draining = idle + in_flight_drain(progress.len);
    tokio::pin!(request);
    loop {
        let allowed = if progress.body_sent() { draining } else { idle };
        let quiet = progress.quiet_for();
        if quiet >= allowed {
            return None;
        }
        tokio::select! {
            biased;
            answered = &mut request => return Some(answered),
            () = tokio::time::sleep(allowed - quiet) => {}
        }
    }
}

/// How long the part of an upload of `len` bytes the operating system may
/// still hold takes to leave at the slowest uplink allowed for.
fn in_flight_drain(len: u64) -> Duration {
    Duration::from_millis(len.min(UPLOAD_BYTES_IN_FLIGHT) * 1000 / SLOWEST_UPLINK_BYTES_PER_SECOND)
}

fn no_answer(context: &str, idle: Duration) -> RemoteCacheRequestError {
    RemoteCacheRequestError::Unreachable(format!("{context}: no answer for {}", format_wait(idle)))
}

/// Where a lookup's redirect leads: its location, resolved against the
/// current hop URL, which may not leave HTTPS, carry embedded credentials, or
/// target disallowed internal/loopback/private addresses.
fn redirect_target(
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

/// Remote-cache requests run on one runtime for the whole process, so the
/// clients' connection pools, and the TLS sessions in them, last from task to
/// task and across the worker threads of a parallel run. A pooled connection
/// belongs to the runtime that opened it, so a runtime per request would
/// drop them all with it. It has a worker per core, since each download's
/// chunks are hashed and written on them while a parallel run restores.
static REMOTE_RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .thread_name("lpm-remote-cache")
        .enable_all()
        .build()
        .expect("the remote cache runtime builds")
});

// None of the clients has a whole-request timeout: a healthy transfer of a
// large artifact takes minutes on a slow link. Each request instead gives up
// once it goes `idle_timeout` without an answer or without moving a byte.
static LOOKUP_CLIENT: LazyLock<Result<Client, String>> = LazyLock::new(build_lookup_client);
static HTTP_CLIENT: LazyLock<Result<Client, String>> = LazyLock::new(build_http_client);

/// Asks for an artifact as it was stored. It's already gzip-compressed, and a
/// server that compresses it again for the transfer, as Vercel's does, spends
/// time on both ends and drops the Content-Length the size check reads first.
const STORED_ENCODING: &str = "identity";

/// The client for lookups, which leaves redirects to
/// `fetch_redirected_artifact`, so the token never follows one.
fn build_lookup_client() -> Result<Client, String> {
    lpm_http::client_builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(REMOTE_CACHE_CONNECT_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to initialize remote cache HTTP client: {e}"))
}

fn build_http_client() -> Result<Client, String> {
    lpm_http::client_builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .connect_timeout(REMOTE_CACHE_CONNECT_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to initialize remote cache HTTP client: {e}"))
}

fn lookup_client() -> Result<&'static Client, String> {
    LOOKUP_CLIENT.as_ref().map_err(Clone::clone)
}

fn http_client() -> Result<&'static Client, String> {
    HTTP_CLIENT.as_ref().map_err(Clone::clone)
}

/// How many uploads build their artifact and send it at once.
static UPLOAD_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

/// Uploads and local cache fills still running after the task they came
/// from, until [`finish_background_work`] waits for them.
static BACKGROUND_WORK: Mutex<Vec<tokio::task::JoinHandle<()>>> = Mutex::new(Vec::new());

/// Runs remote-cache I/O on [`REMOTE_RUNTIME`] and waits for it from the
/// synchronous task-cache paths, which run on LPM's runtime or on a parallel
/// run's worker threads.
fn block_on_remote<T, F>(future: F) -> Result<T, String>
where
    F: Future<Output = Result<T, String>> + Send + 'static,
    T: Send + 'static,
{
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    REMOTE_RUNTIME.spawn(async move {
        let _ = sender.send(future.await);
    });
    let wait = move || {
        receiver
            .recv()
            .unwrap_or_else(|_| Err("remote cache request stopped unexpectedly".into()))
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    }
}

fn spawn_background(work: impl Future<Output = ()> + Send + 'static) {
    let handle = REMOTE_RUNTIME.spawn(work);
    let mut pending = BACKGROUND_WORK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    pending.retain(|handle| !handle.is_finished());
    pending.push(handle);
}

/// Waits for the remote cache uploads and local cache fills the command
/// started, so it doesn't exit while they run. Says so when that takes a
/// moment, unless the command prints JSON.
pub async fn finish_background_work(json: bool) {
    const QUIET_WAIT: Duration = Duration::from_millis(500);
    let mut announced = json;
    loop {
        let pending = std::mem::take(
            &mut *BACKGROUND_WORK
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if pending.is_empty() {
            return;
        }
        let wait = async {
            for handle in pending {
                let _ = handle.await;
            }
        };
        tokio::pin!(wait);
        if !announced && tokio::time::timeout(QUIET_WAIT, &mut wait).await.is_ok() {
            continue;
        }
        if !announced {
            install_ui::phase("finishing remote cache uploads");
            announced = true;
        }
        wait.await;
    }
}

fn fill_local_cache_in_background(key: String, artifact: tempfile::NamedTempFile) {
    spawn_background(async move {
        let filled = tokio::task::spawn_blocking(move || {
            let file = artifact.as_file().try_clone()?;
            lpm_task::cache::store_cache_from_remote_artifact(&key, file)
        })
        .await;
        match filled {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!("failed to populate local task cache from remote hit: {error}");
            }
            Err(error) => {
                tracing::warn!("failed to populate local task cache from remote hit: {error}");
            }
        }
    });
}

/// Writes the artifact for `key` from its local cache entry to a private
/// temporary file, hashing it as it is written.
fn write_artifact_from_local_entry(
    published: &lpm_task::cache::PublishedCacheEntry,
    signature_key: Option<&str>,
) -> Result<(tempfile::NamedTempFile, ArtifactDigests), String> {
    let artifact = tempfile::NamedTempFile::new()
        .map_err(|e| format!("failed to create remote cache artifact temp file: {e}"))?;
    let file = artifact
        .as_file()
        .try_clone()
        .map_err(|e| format!("failed to open remote cache artifact temp file: {e}"))?;
    let writer = DigestWriter::new(
        std::io::BufWriter::with_capacity(UPLOAD_READ_BYTES, file),
        signature_key,
    )?;
    let writer = lpm_task::cache::write_remote_artifact_from_local_entry(published, writer)
        .map_err(|e| format!("failed to create remote cache artifact: {e}"))?;
    Ok((artifact, writer.finish()?))
}

/// Passes writes through to `inner` while it computes the artifact's
/// content hash and, with a key, its signature.
struct DigestWriter<W> {
    inner: W,
    sha: Sha256,
    mac: Option<HmacSha256>,
}

impl<W: Write> DigestWriter<W> {
    fn new(inner: W, signature_key: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            inner,
            sha: Sha256::new(),
            mac: signature_key.map(new_hmac).transpose()?,
        })
    }

    fn finish(mut self) -> Result<ArtifactDigests, String> {
        self.inner
            .flush()
            .map_err(|e| format!("failed to write remote cache artifact: {e}"))?;
        Ok(ArtifactDigests {
            sha256_hex: hex::encode(self.sha.finalize()),
            hmac_tag: self
                .mac
                .map(|mac| format_hmac_tag(&mac.finalize().into_bytes())),
        })
    }
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.sha.update(&buffer[..written]);
        if let Some(mac) = self.mac.as_mut() {
            mac.update(&buffer[..written]);
        }
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn remote_cache_requested(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
) -> bool {
    if let Some(enabled) = env_flag("LPM_REMOTE_CACHE") {
        return enabled;
    }
    lpm_config
        .and_then(|cfg| cfg.remote_cache.as_ref())
        .is_some_and(|remote| remote.enabled)
}

fn resolve_base_url(
    config_url: Option<&str>,
    active_registry: Option<&str>,
) -> Result<String, String> {
    let raw = std::env::var("LPM_REMOTE_CACHE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
        .or_else(|| config_url.map(ToOwned::to_owned))
        .or_else(|| active_registry.map(ToOwned::to_owned))
        .unwrap_or_else(lpm_common::resolve_lpm_registry_url);

    let trimmed = raw.trim().trim_end_matches('/');
    let with_v8 = if trimmed.ends_with("/v8") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v8")
    };
    let parsed =
        reqwest::Url::parse(&with_v8).map_err(|e| format!("invalid remote cache URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "remote cache URL must not contain embedded credentials; set LPM_REMOTE_CACHE_TOKEN instead"
                .into(),
        );
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("remote cache URL must not include a query string or fragment".into());
    }
    match parsed.scheme() {
        "https" => Ok(with_v8),
        "http" if parsed.host().is_some_and(is_loopback_host) => Ok(with_v8),
        "http" => Err("remote cache refuses HTTP URLs unless they point at localhost".into()),
        scheme => Err(format!(
            "remote cache URL scheme '{scheme}' is not supported"
        )),
    }
}

fn cache_origin_matches_registry(base_url: &str, active_registry: Option<&str>) -> bool {
    let Ok(cache_url) = reqwest::Url::parse(base_url) else {
        return false;
    };
    let resolved_registry;
    let registry = match active_registry {
        Some(registry) => registry,
        None => {
            resolved_registry = lpm_common::resolve_lpm_registry_url();
            &resolved_registry
        }
    };
    let Ok(registry_url) = reqwest::Url::parse(registry) else {
        return false;
    };
    lpm_common::url_matches_base_scope(&cache_url, &registry_url)
}

fn registry_origin_for_auth(base_url: &str) -> Option<String> {
    let origin = reqwest::Url::parse(base_url).ok()?.origin();
    let serialized = origin.ascii_serialization();
    (serialized != "null").then_some(serialized)
}

fn is_loopback_host(host: url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => domain == "localhost",
        url::Host::Ipv4(address) => address == std::net::Ipv4Addr::LOCALHOST,
        url::Host::Ipv6(address) => address == std::net::Ipv6Addr::LOCALHOST,
    }
}

fn env_flag(name: &str) -> Option<bool> {
    let value = std::env::var(name).ok()?;
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn busy_notice(request: LimitedRequest) -> &'static str {
    match request {
        LimitedRequest::Lookup => "remote cache is busy; skipping some lookups for a moment",
        LimitedRequest::Upload => "remote cache is busy; skipping some uploads for a moment",
    }
}

/// Seeded afresh each run, so CI jobs refused together on the same key
/// don't all go again together either.
static RETRY_JITTER_SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// Up to half the wait again, from the artifact's key, so requests refused
/// together don't all go again together.
fn retry_jitter(key: &str, wait: Duration) -> Duration {
    let spread = RETRY_JITTER_SEED.hash_one(key);
    wait.mul_f64((spread % 1000) as f64 / 2000.0)
}

/// An artifact size cap, a whole number of MiB, as the Registry states it.
fn format_cap(bytes: u64) -> String {
    format!("{} MiB", bytes / (1024 * 1024))
}

fn oversized_download(max_artifact_bytes: u64) -> String {
    format!(
        "remote cache artifact exceeds the {} limit; treating it as a miss",
        format_cap(max_artifact_bytes),
    )
}

async fn copy_response_to_temp(
    response: &mut reqwest::Response,
    temp: &mut tempfile::NamedTempFile,
    signature_key: Option<&str>,
    max_artifact_bytes: u64,
    idle: Duration,
) -> Result<ArtifactDigests, String> {
    use tokio::io::AsyncWriteExt as _;

    let mut total = 0u64;
    let mut sha = Sha256::new();
    let mut mac = signature_key.map(new_hmac).transpose()?;
    let async_file = temp
        .as_file()
        .try_clone()
        .map(tokio::fs::File::from_std)
        .map_err(|e| format!("failed to open remote cache artifact handle: {e}"))?;
    let mut writer = tokio::io::BufWriter::with_capacity(UPLOAD_READ_BYTES, async_file);

    while let Some(buffer) = tokio::time::timeout(idle, response.chunk())
        .await
        .map_err(|_| {
            format!(
                "remote cache download stalled: nothing arrived for {}; treating it as a miss",
                format_wait(idle)
            )
        })?
        .map_err(|error| {
            format!(
                "failed to read remote cache artifact: {}",
                error.without_url()
            )
        })?
    {
        let read = buffer.len();
        total = total.saturating_add(read as u64);
        if total > max_artifact_bytes {
            let _ = writer.into_inner().into_std().await;
            return Err(oversized_download(max_artifact_bytes));
        }

        sha.update(&buffer[..read]);
        if let Some(mac) = mac.as_mut() {
            mac.update(&buffer[..read]);
        }
        writer
            .write_all(&buffer[..read])
            .await
            .map_err(|e| format!("failed to write remote cache artifact: {e}"))?;
    }

    writer
        .flush()
        .await
        .map_err(|e| format!("failed to flush remote cache artifact: {e}"))?;
    let _ = writer.into_inner().into_std().await;

    Ok(ArtifactDigests {
        sha256_hex: hex::encode(sha.finalize()),
        hmac_tag: mac.map(|mac| format_hmac_tag(&mac.finalize().into_bytes())),
    })
}

fn new_hmac(key: &str) -> Result<HmacSha256, String> {
    HmacSha256::new_from_slice(key.as_bytes())
        .map_err(|_| "remote cache signature key is invalid".to_string())
}

fn format_hmac_tag(bytes: &[u8]) -> String {
    format!("sha256={}", URL_SAFE_NO_PAD.encode(bytes))
}

fn verify_artifact_sha(advertised: &str, computed: &str) -> Result<(), String> {
    if advertised.trim().eq_ignore_ascii_case(computed) {
        Ok(())
    } else {
        Err("remote cache artifact failed content-hash verification; treating it as a miss".into())
    }
}

fn verify_artifact_tag(
    _key: &str,
    received: &str,
    computed: &Option<String>,
) -> Result<(), String> {
    let Some(computed) = computed else {
        return Err("remote cache signature could not be computed".into());
    };
    let received_bytes = decode_hmac_tag(received)?;
    let computed_bytes = decode_hmac_tag(computed)?;
    if received_bytes == computed_bytes {
        Ok(())
    } else {
        Err("remote cache artifact signature is invalid; treating it as a miss".into())
    }
}

fn decode_hmac_tag(tag: &str) -> Result<Vec<u8>, String> {
    let raw = tag.strip_prefix("sha256=").unwrap_or(tag);
    URL_SAFE_NO_PAD
        .decode(raw)
        .or_else(|_| STANDARD_NO_PAD.decode(raw))
        .map_err(|_| "remote cache artifact signature tag is invalid".to_string())
}

fn upload_block_reason(
    policy: &lpm_runner::lpm_json::RemoteCacheEnvConfig,
    env_vars: &HashMap<String, String>,
    inherited_env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    stdout: &str,
    stderr: &str,
) -> Option<String> {
    // Inherited names and values are compared as raw bytes: they need not be
    // valid UTF-8, and a lossy copy could hide a value that appears in output.
    let entries = env_vars
        .iter()
        .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
        .chain(
            inherited_env
                .iter()
                .map(|(name, value)| (name.as_encoded_bytes(), value.as_encoded_bytes())),
        );
    for (name, value) in entries {
        if !env_name_blocks_upload(policy, name) {
            continue;
        }
        let name = String::from_utf8_lossy(name);

        if value.len() >= 8 && (output_contains(stdout, value) || output_contains(stderr, value)) {
            return Some(format!(
                "remote cache upload skipped because task output contains the value of {name}"
            ));
        }

        return Some(format!(
            "remote cache upload skipped because loaded env var {name} looks secret-like"
        ));
    }
    None
}

/// Task output is text, so it cannot contain a value that is not valid UTF-8.
fn output_contains(output: &str, value: &[u8]) -> bool {
    std::str::from_utf8(value).is_ok_and(|value| output.contains(value))
}

fn env_name_blocks_upload(
    policy: &lpm_runner::lpm_json::RemoteCacheEnvConfig,
    name: &[u8],
) -> bool {
    if policy
        .exclude
        .iter()
        .any(|pattern| pattern_matches(name, pattern))
    {
        return true;
    }
    if policy
        .include
        .iter()
        .any(|pattern| pattern_matches(name, pattern))
    {
        return false;
    }
    !policy.allow_secrets && default_secret_pattern(name) && !names_a_location(name)
}

/// A name such as `POSTGRES_PASSWORD_FILE` or `TOKEN_CACHE_DIR` holds where a
/// secret is kept, not the secret. A task that reads the file could embed it
/// as any task can read any file, so the variable itself leaks nothing.
fn names_a_location(name: &[u8]) -> bool {
    let upper = name.to_ascii_uppercase();
    [b"_FILE".as_slice(), b"_PATH", b"_DIR"]
        .iter()
        .any(|suffix| upper.ends_with(suffix))
}

fn default_secret_pattern(name: &[u8]) -> bool {
    let upper = name.to_ascii_uppercase();
    let contains = |part: &[u8]| upper.windows(part.len()).any(|window| window == part);
    upper == b"DATABASE_URL"
        || contains(b"TOKEN")
        || contains(b"SECRET")
        || contains(b"PASSWORD")
        || contains(b"PASSWD")
        || contains(b"PRIVATE_KEY")
        || contains(b"API_KEY")
        || upper.ends_with(b"_KEY")
}

/// Case-insensitive `*` glob over the bytes of an environment name.
fn pattern_matches(name: &[u8], pattern: &str) -> bool {
    let name = name.to_ascii_uppercase();
    let pattern = pattern.as_bytes().to_ascii_uppercase();
    if pattern == b"*" {
        return true;
    }
    if !pattern.contains(&b'*') {
        return name == pattern;
    }

    let starts_with_star = pattern.starts_with(b"*");
    let ends_with_star = pattern.ends_with(b"*");
    let parts: Vec<&[u8]> = pattern
        .split(|&byte| byte == b'*')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return true;
    }

    let mut cursor = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        let haystack = &name[cursor..];
        let Some(offset) = haystack
            .windows(part.len())
            .position(|window| window == *part)
        else {
            return false;
        };
        if idx == 0 && !starts_with_star && offset != 0 {
            return false;
        }
        cursor += offset + part.len();
    }

    ends_with_star || cursor == name.len()
}

/// The CI the artifact was built in, as `x-artifact-client-ci` names it, or
/// None outside CI. Vercel's cache refuses a value that reads as a number.
fn ci_name() -> Option<&'static str> {
    const NAMED: [&str; 5] = [
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "BUILDKITE",
        "CIRCLECI",
        "VERCEL",
    ];
    let set = |name: &str| std::env::var(name).is_ok_and(|value| !value.is_empty());
    NAMED
        .into_iter()
        .find(|name| set(name))
        .or_else(|| set("CI").then_some("CI"))
}

/// Warns, once a process, that `task` has no `cacheEnv`: every inherited
/// variable, such as `HOME`, is then in its key, which no other machine
/// shares.
pub fn warn_task_without_cache_env(task: &str) {
    static SHOWN: AtomicBool = AtomicBool::new(false);
    if !SHOWN.swap(true, Ordering::Relaxed) {
        install_ui::warn_untrusted(&format!(
            "task '{task}' has no cacheEnv, so all inherited variables are in its cache key and other machines can't reuse its remote cache entries; list the variables it reads in tasks.{task}.cacheEnv"
        ));
    }
}

/// Shows each distinct remote cache warning once a run, so a timeout early
/// in the run doesn't hide a later signature or size problem.
fn warn_once(message: &str) {
    let first = REMOTE_CACHE_WARNINGS_SHOWN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(message.to_owned());
    if first {
        install_ui::warn_untrusted(message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    fn test_digests() -> ArtifactDigests {
        ArtifactDigests {
            sha256_hex: hex::encode(Sha256::digest(b"artifact")),
            hmac_tag: None,
        }
    }

    #[test]
    fn remote_io_runs_outside_the_runtime_and_on_its_threads() {
        assert_eq!(block_on_remote(async { Ok(7) }), Ok(7));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let on_block_on_thread = runtime.block_on(async {
            block_on_remote(async {
                tokio::task::yield_now().await;
                Ok(8)
            })
        });
        let on_worker = runtime.block_on(async {
            tokio::spawn(async { block_on_remote(async { Ok(9) }) })
                .await
                .unwrap()
        });
        let on_current_thread = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { block_on_remote(async { Ok(10) }) });

        assert_eq!(
            (on_block_on_thread, on_worker, on_current_thread),
            (Ok(8), Ok(9), Ok(10))
        );
    }

    #[test]
    fn http_cache_hosts_allow_only_exact_loopback_addresses_and_localhost() {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let url = reqwest::Url::parse(&format!("http://{host}:3000/v8")).unwrap();
            assert!(url.host().is_some_and(is_loopback_host), "rejected {host}");
        }
        for host in [
            "localhost.example.com",
            "example.com",
            "127.0.0.2",
            "0.0.0.0",
            "[::]",
            "[::ffff:127.0.0.1]",
        ] {
            let url = reqwest::Url::parse(&format!("http://{host}:3000/v8")).unwrap();
            assert!(!url.host().is_some_and(is_loopback_host), "accepted {host}");
        }
    }

    /// A response whose body arrives as the given chunks, without a
    /// `Content-Length`.
    async fn chunked_status_response(chunks: Vec<Vec<u8>>) -> reqwest::Response {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            while socket.read_line(&mut line).await.unwrap() > 2 {
                line.clear();
            }
            let socket = socket.get_mut();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for chunk in chunks {
                socket
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                socket.write_all(&chunk).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
            }
            socket.write_all(b"0\r\n\r\n").await.unwrap();
        });
        reqwest::Client::new()
            .get(format!("http://{address}/status"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn remote_status_body_accepts_valid_json_at_the_exact_size_limit() {
        let prefix = br#"{"padding":""#;
        let suffix = br#""}"#;
        let padding = MAX_REMOTE_STATUS_BYTES as usize - prefix.len() - suffix.len();
        let mut body = Vec::with_capacity(MAX_REMOTE_STATUS_BYTES as usize);
        body.extend_from_slice(prefix);
        body.resize(body.len() + padding, b'x');
        body.extend_from_slice(suffix);
        let chunks = body.chunks(16 * 1024).map(<[u8]>::to_vec).collect();

        let decoded = read_remote_status_body(
            chunked_status_response(chunks).await,
            REMOTE_CACHE_IDLE_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(decoded["padding"].as_str().unwrap().len(), padding);
    }

    #[tokio::test]
    async fn remote_status_body_rejects_a_chunk_that_crosses_the_size_limit() {
        let chunks = vec![b"{".to_vec(), vec![b'x'; MAX_REMOTE_STATUS_BYTES as usize]];

        let error = read_remote_status_body(
            chunked_status_response(chunks).await,
            REMOTE_CACHE_IDLE_TIMEOUT,
        )
        .await
        .unwrap_err();

        assert!(error.contains("exceeds"), "{error}");
    }

    #[test]
    fn invalid_active_registry_never_authorizes_a_remote_cache_origin() {
        assert!(!cache_origin_matches_registry(
            "https://lpm.dev/v8",
            Some("not a URL"),
        ));
    }

    #[test]
    fn hmac_tag_roundtrips_with_expected_key() {
        let mut mac = new_hmac("secret-key").unwrap();
        mac.update(b"artifact bytes");
        let tag = format_hmac_tag(&mac.finalize().into_bytes());

        let computed = Some(tag.clone());
        verify_artifact_tag("secret-key", &tag, &computed).unwrap();
    }

    #[test]
    fn hmac_tag_rejects_mismatch() {
        let mut mac = new_hmac("secret-key").unwrap();
        mac.update(b"artifact bytes");
        let computed = Some(format_hmac_tag(&mac.finalize().into_bytes()));

        let mut other = new_hmac("other-key").unwrap();
        other.update(b"artifact bytes");
        let received = format_hmac_tag(&other.finalize().into_bytes());

        let err = verify_artifact_tag("secret-key", &received, &computed).unwrap_err();
        assert!(err.contains("invalid"));
    }

    #[test]
    fn artifact_sha_accepts_matching_hash_case_insensitively() {
        verify_artifact_sha("ABCDEF0123", "abcdef0123").unwrap();
        verify_artifact_sha("  abcdef0123  ", "abcdef0123").unwrap();
    }

    #[test]
    fn artifact_sha_rejects_mismatch() {
        let err = verify_artifact_sha(&"0".repeat(64), &"1".repeat(64)).unwrap_err();
        assert!(err.contains("content-hash"));
    }

    #[test]
    fn upload_is_blocked_for_secret_like_env_names() {
        let mut env = HashMap::new();
        env.insert("DATABASE_URL".into(), "postgres://example".into());

        let reason = upload_block_reason(
            &lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
            &env,
            &HashMap::new(),
            "",
            "",
        )
        .expect("secret-like env must block upload");

        assert!(reason.contains("DATABASE_URL"));
    }

    #[test]
    fn a_variable_that_names_where_a_secret_is_kept_does_not_block_uploads() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig::default();
        for name in [
            "CMUX_CUA_AUTH_TOKEN_FILE",
            "POSTGRES_PASSWORD_FILE",
            "SECRETS_DIR",
            "API_KEY_PATH",
        ] {
            let mut inherited = HashMap::new();
            inherited.insert(name.into(), "/run/secrets/value".into());
            assert_eq!(
                upload_block_reason(&policy, &HashMap::new(), &inherited, "", ""),
                None,
                "{name} holds a location, not a secret"
            );
        }
        let mut inherited = HashMap::new();
        inherited.insert("AUTH_TOKEN_FILENAME_PREFIX".into(), "x".into());
        assert!(
            upload_block_reason(&policy, &HashMap::new(), &inherited, "", "").is_some(),
            "only a name that ends in a location word is exempt"
        );
    }

    #[test]
    fn an_exclude_pattern_still_blocks_a_location_variable() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            exclude: vec!["*_TOKEN_FILE".into()],
            ..Default::default()
        };
        let mut inherited = HashMap::new();
        inherited.insert("CMUX_CUA_AUTH_TOKEN_FILE".into(), "/tmp/token".into());
        assert!(upload_block_reason(&policy, &HashMap::new(), &inherited, "", "").is_some());
    }

    #[test]
    fn upload_is_blocked_when_secret_value_reaches_logs() {
        let mut env = HashMap::new();
        env.insert("LPM_TOKEN".into(), "super-secret-token".into());

        let reason = upload_block_reason(
            &lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
            &env,
            &HashMap::new(),
            "token=super-secret-token",
            "",
        )
        .expect("secret value in logs must block upload");

        assert!(reason.contains("task output"));
    }

    #[test]
    fn include_pattern_allows_named_secret_env() {
        let mut env = HashMap::new();
        env.insert("PUBLIC_API_KEY".into(), "public-key".into());
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            include: vec!["PUBLIC_*".into()],
            ..Default::default()
        };

        assert!(upload_block_reason(&policy, &env, &HashMap::new(), "", "").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn inherited_env_that_is_not_utf8_is_checked_byte_for_byte() {
        use std::ffi::{OsStr, OsString};
        use std::os::unix::ffi::OsStrExt;

        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig::default();
        let secret_name = HashMap::from([(
            OsStr::from_bytes(b"DEPLOY_\xff_TOKEN").to_os_string(),
            OsString::from("value"),
        )]);
        assert!(
            upload_block_reason(&policy, &HashMap::new(), &secret_name, "", "").is_some(),
            "a secret-like name must block upload even when it is not UTF-8"
        );

        let leaked = HashMap::from([(
            OsString::from("SERVICE_PASSWORD"),
            OsString::from("hunter2-hunter2"),
        )]);
        let reason = upload_block_reason(
            &policy,
            &HashMap::new(),
            &leaked,
            "connected with hunter2-hunter2",
            "",
        )
        .expect("a secret value in the output must block upload");
        assert!(
            reason.contains("contains the value of SERVICE_PASSWORD"),
            "{reason}"
        );
    }

    #[test]
    fn inherited_secret_like_env_blocks_remote_upload() {
        let inherited = HashMap::from([("CI_DEPLOY_PASSWORD".into(), "secret-value".into())]);

        let reason = upload_block_reason(
            &lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
            &HashMap::new(),
            &inherited,
            "",
            "",
        )
        .expect("secret-like inherited env must block upload");

        assert!(reason.contains("CI_DEPLOY_PASSWORD"));
    }

    #[test]
    fn retry_after_reads_seconds_and_dates() {
        let now = httpdate::parse_http_date("Sun, 11 Oct 2026 12:00:00 GMT").unwrap();

        assert_eq!(
            parse_retry_after(" 42 ", now),
            Some(Duration::from_secs(42))
        );
        assert_eq!(
            parse_retry_after("Sun, 11 Oct 2026 12:01:30 GMT", now),
            Some(Duration::from_secs(90))
        );
        assert_eq!(
            parse_retry_after("Sun, 11 Oct 2026 11:59:00 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("soon", now), None);
        assert_eq!(parse_retry_after("-5", now), None);
    }

    #[test]
    fn waits_read_in_their_largest_unit_rounded_up() {
        for (seconds, expected) in [
            (0.5, "1 second"),
            (1.0, "1 second"),
            (42.0, "42 seconds"),
            (60.0, "1 minute"),
            (61.0, "2 minutes"),
            (3_600.0, "1 hour"),
            (86_339.0, "24 hours"),
        ] {
            assert_eq!(format_wait(Duration::from_secs_f64(seconds)), expected);
        }
    }

    async fn limit_from(response: wiremock::ResponseTemplate) -> LimitReached {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(response)
            .mount(&server)
            .await;
        let response = reqwest::get(server.uri()).await.unwrap();
        read_limit_reached(response, REMOTE_CACHE_IDLE_TIMEOUT).await
    }

    #[tokio::test]
    async fn a_limit_waits_as_long_as_the_server_asks_within_a_second_and_a_day() {
        let limited = || {
            wiremock::ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "error": "Remote cache limit reached: 300 uploads a minute",
                "retryAfter": 30,
            }))
        };

        let from_header = limit_from(limited().insert_header("retry-after", "42")).await;
        assert_eq!(
            from_header.message,
            "Remote cache limit reached: 300 uploads a minute"
        );
        assert_eq!(from_header.wait, Duration::from_secs(42));
        assert_eq!(
            limit_from(limited()).await.wait,
            Duration::from_secs(30),
            "without the header, the body's retryAfter"
        );
        assert_eq!(
            limit_from(limited().insert_header("retry-after", "0"))
                .await
                .wait,
            Duration::from_secs(1)
        );
        assert_eq!(
            limit_from(limited().insert_header("retry-after", "604800"))
                .await
                .wait,
            MAX_LIMIT_PAUSE
        );

        let bare = limit_from(wiremock::ResponseTemplate::new(429)).await;
        assert_eq!(bare.message, "remote cache limit reached");
        assert_eq!(bare.wait, DEFAULT_LIMIT_PAUSE);
    }

    #[test]
    fn a_lookup_limit_pauses_uploads_too_but_an_upload_limit_pauses_only_uploads() {
        let lookups = RequestLimits::default();
        lookups.pause(LimitedRequest::Lookup, Duration::from_secs(60));
        assert!(lookups.lookups_paused() && lookups.uploads_paused());

        let uploads = RequestLimits::default();
        uploads.pause(LimitedRequest::Upload, Duration::from_secs(60));
        assert!(!uploads.lookups_paused() && uploads.uploads_paused());
    }

    #[test]
    fn a_pause_ends_when_its_wait_does_and_a_shorter_one_never_cuts_it() {
        let limits = RequestLimits::default();
        limits.pause(LimitedRequest::Lookup, Duration::ZERO);
        assert!(!limits.lookups_paused());

        limits.pause(LimitedRequest::Lookup, Duration::from_secs(60));
        limits.pause(LimitedRequest::Lookup, Duration::ZERO);
        assert!(limits.lookups_paused());
    }

    #[test]
    fn each_kind_of_limit_warns_once() {
        let limits = RequestLimits::default();

        assert!(limits.first_warning(LimitedRequest::Lookup));
        assert!(!limits.first_warning(LimitedRequest::Lookup));
        assert!(limits.first_warning(LimitedRequest::Upload));
        assert!(!limits.first_warning(LimitedRequest::Upload));
    }

    #[test]
    fn clients_share_limits_per_cache_server_and_team() {
        let url = "https://limits-test.example/v8";
        let shared = RequestLimits::for_cache(url, Some("team-a"));

        assert!(Arc::ptr_eq(
            &shared,
            &RequestLimits::for_cache(url, Some("team-a"))
        ));
        assert!(!Arc::ptr_eq(
            &shared,
            &RequestLimits::for_cache(url, Some("team-b"))
        ));
        assert!(!Arc::ptr_eq(&shared, &RequestLimits::for_cache(url, None)));
        assert!(!Arc::ptr_eq(
            &shared,
            &RequestLimits::for_cache("https://other.example/v8", Some("team-a"))
        ));
    }

    const MIB: u64 = 1024 * 1024;

    fn test_client(base_url: &str, max_artifact_bytes: u64) -> RemoteCacheClient {
        RemoteCacheClient {
            provider: RemoteCacheProvider::Lpm,
            base_url: base_url.to_owned(),
            auth: RemoteCacheAuth::Static("remote-token".into()),
            credential: "LPM_REMOTE_CACHE_TOKEN",
            team: None,
            team_by_id: false,
            signature_key: None,
            read_only: false,
            env_policy: lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
            max_artifact_bytes,
            idle_timeout: REMOTE_CACHE_IDLE_TIMEOUT,
            limits: Arc::new(RequestLimits::default()),
        }
    }

    /// A cache server that answers every lookup with 404 on kept-alive
    /// connections, counting the connections it accepts.
    fn counting_miss_server() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                accepted.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while matches!(stream.read(&mut byte), Ok(1)) {
                        head.push(byte[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            head.clear();
                            if stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (url, connections)
    }

    #[test]
    fn remote_cache_lookups_reuse_one_connection() {
        let (url, connections) = counting_miss_server();
        let client = test_client(&format!("{url}/v8"), MIB);
        let project = tempfile::tempdir().unwrap();

        for key in ["a", "b", "c"] {
            let restored = client.restore(
                &key.repeat(64),
                project.path(),
                &[],
                |_| Applies::Yes,
                |_| Ok(true),
            );
            assert!(matches!(restored, Ok(None)), "lookup {key} was not a miss");
        }

        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn uploads_only_artifacts_within_the_cache_servers_cap() {
        let client = test_client("http://127.0.0.1:9/v8", MIB);

        assert_eq!(client.check_upload_size(MIB), Ok(()));
        assert_eq!(
            client.check_upload_size(MIB + 1),
            Err("remote cache artifact exceeds the 1 MiB upload limit; skipping upload".into())
        );
    }

    /// A cache server that streams `bytes` of every artifact in chunks, with
    /// no Content-Length, so only the streaming check can stop a large one.
    fn chunked_artifact_server(bytes: u64) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                    head.push(byte[0]);
                }
                let chunk = vec![0u8; 64 * 1024];
                let mut sent = 0;
                let mut send = |data: &[u8]| stream.write_all(data).is_ok();
                if !send(
                    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                ) {
                    continue;
                }
                while sent < bytes
                    && send(format!("{:x}\r\n", chunk.len()).as_bytes())
                    && send(&chunk)
                    && send(b"\r\n")
                {
                    sent += chunk.len() as u64;
                }
                send(b"0\r\n\r\n");
            }
        });
        url
    }

    #[tokio::test]
    async fn treats_a_streamed_artifact_past_the_cache_servers_cap_as_a_miss() {
        let url = chunked_artifact_server(2 * MIB);
        let client = test_client(&format!("{url}/v8"), MIB);

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        match restored {
            Err(error) => assert_eq!(
                error,
                "remote cache artifact exceeds the 1 MiB limit; treating it as a miss"
            ),
            Ok(_) => panic!("an artifact past the cap was restored"),
        }
    }

    fn idle_after(client: RemoteCacheClient, idle: Duration) -> RemoteCacheClient {
        RemoteCacheClient {
            idle_timeout: idle,
            ..client
        }
    }

    fn read_request_head(stream: &mut std::net::TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
            head.push(byte[0]);
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    fn request_content_length(head: &str) -> usize {
        head.lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().ok())?
            })
            .unwrap_or(0)
    }

    /// A cache server that reads each upload's body `piece` bytes at a time,
    /// `pause` apart, then accepts it.
    fn slow_reading_upload_server(piece: usize, pause: Duration) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let head = read_request_head(&mut stream);
                let mut left = request_content_length(&head);
                let mut buffer = vec![0u8; piece];
                while left > 0 {
                    std::thread::sleep(pause);
                    let mut read = 0;
                    while read < piece.min(left) {
                        match stream.read(&mut buffer[read..piece.min(left)]) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read += n,
                        }
                    }
                    left -= read;
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 202 Accepted\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"urls\":[]}",
                );
            }
        });
        url
    }

    /// A cache server that reads each request's head, then neither reads nor
    /// answers anything more while the connection stays open.
    fn silent_server() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                read_request_head(&mut stream);
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(10));
                    drop(stream);
                });
            }
        });
        url
    }

    /// A cache server that answers each lookup with an artifact of `chunks`
    /// 64 KiB pieces of zeros, `pause` apart, going silent for good after
    /// `stall_after` of them when given.
    fn paced_artifact_server(chunks: usize, pause: Duration, stall_after: Option<usize>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let chunk = vec![0u8; 64 * 1024];
        let sha = hex::encode(Sha256::digest(chunk.repeat(chunks)));
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                read_request_head(&mut stream);
                let head = format!(
                    "HTTP/1.1 200 OK\r\n{ARTIFACT_SHA_HEADER}: {sha}\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
                );
                if stream.write_all(head.as_bytes()).is_err() {
                    continue;
                }
                for sent in 0..chunks {
                    if stall_after == Some(sent) {
                        std::thread::sleep(Duration::from_secs(10));
                        break;
                    }
                    std::thread::sleep(pause);
                    let piece =
                        [format!("{:x}\r\n", chunk.len()).as_bytes(), &chunk, b"\r\n"].concat();
                    if stream.write_all(&piece).is_err() {
                        break;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n");
            }
        });
        url
    }

    fn artifact_of(bytes: u64) -> File {
        let artifact = tempfile::tempfile().unwrap();
        artifact.set_len(bytes).unwrap();
        artifact
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_has_no_deadline_while_its_body_keeps_moving() {
        let idle = Duration::from_secs(30);
        let progress = UploadProgress::new(10 * MIB);
        let moving = Arc::clone(&progress);
        let started = tokio::time::Instant::now();

        let answered = until_stalled(&progress, idle, async move {
            for _ in 0..9 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                moving.moved(MIB as usize);
            }
            tokio::time::sleep(Duration::from_secs(25)).await;
            "answered"
        })
        .await;

        assert_eq!(answered, Some("answered"));
        assert_eq!(started.elapsed(), Duration::from_secs(205));
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_whose_body_stops_moving_is_given_up_after_the_idle_timeout() {
        let idle = Duration::from_secs(30);
        let progress = UploadProgress::new(10 * MIB);
        progress.moved(MIB as usize);
        let started = tokio::time::Instant::now();

        let answered = until_stalled(&progress, idle, std::future::pending::<()>()).await;

        assert_eq!(answered, None);
        assert_eq!(started.elapsed(), idle);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sent_upload_waits_for_the_bytes_the_os_still_holds_to_drain() {
        let idle = Duration::from_secs(30);
        let drain = in_flight_drain(64 * MIB);
        assert_eq!(drain, Duration::from_secs(32), "4 MiB at 1 Mbit/s");
        assert_eq!(in_flight_drain(64 * 1024), Duration::from_millis(500));

        let sent = UploadProgress::new(64 * MIB);
        sent.moved(64 * MIB as usize);
        let answered = until_stalled(&sent, idle, async {
            tokio::time::sleep(idle + drain - Duration::from_secs(1)).await;
            "answered"
        })
        .await;
        assert_eq!(answered, Some("answered"));

        let unanswered = UploadProgress::new(64 * MIB);
        unanswered.moved(64 * MIB as usize);
        let started = tokio::time::Instant::now();
        let answered = until_stalled(&unanswered, idle, std::future::pending::<()>()).await;
        assert_eq!(answered, None);
        assert_eq!(started.elapsed(), idle + drain);
    }

    #[tokio::test]
    async fn an_upload_slower_than_the_idle_timeout_overall_still_finishes() {
        // Ten times each pause, so a busy machine's scheduling can't stall it.
        let idle = Duration::from_millis(600);
        let url = slow_reading_upload_server(MIB as usize, Duration::from_millis(60));
        let client = idle_after(test_client(&format!("{url}/v8"), 64 * MIB), idle);
        let artifact = artifact_of(48 * MIB);
        let started = Instant::now();

        let uploaded = client
            .upload_artifact(&"a".repeat(64), &artifact, 48 * MIB, &test_digests(), 10)
            .await;

        assert_eq!(uploaded, Ok(()));
        assert!(started.elapsed() > 2 * idle, "{:?}", started.elapsed());
        assert!(!client.limits.uploads_refused());
    }

    #[tokio::test]
    async fn an_upload_the_server_stops_reading_stops_uploads_after_the_idle_timeout() {
        let idle = Duration::from_millis(300);
        let client = idle_after(
            test_client(&format!("{}/v8", silent_server()), 128 * MIB),
            idle,
        );
        let artifact = artifact_of(64 * MIB);
        let started = Instant::now();

        let uploaded = client
            .upload_artifact(&"a".repeat(64), &artifact, 64 * MIB, &test_digests(), 10)
            .await;

        let message = uploaded.expect_err("a stalled upload is reported");
        assert!(
            message.starts_with("remote cache upload stalled: nothing moved for 1 second"),
            "{message}"
        );
        assert!(
            message.ends_with("skipping remote cache uploads for the rest of this run"),
            "{message}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(client.limits.uploads_refused() && !client.limits.lookups_refused());
    }

    #[tokio::test]
    async fn a_download_slower_than_the_idle_timeout_overall_still_restores() {
        let idle = Duration::from_millis(500);
        let url = paced_artifact_server(40, Duration::from_millis(50), None);
        let client = idle_after(test_client(&format!("{url}/v8"), MIB * 4), idle);
        let started = Instant::now();

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert!(matches!(restored, Ok(Some(_))), "{:?}", restored.err());
        assert!(started.elapsed() > 2 * idle, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_download_that_stops_arriving_is_a_miss_after_the_idle_timeout() {
        let idle = Duration::from_millis(300);
        let url = paced_artifact_server(20, Duration::ZERO, Some(2));
        let client = idle_after(test_client(&format!("{url}/v8"), MIB * 4), idle);
        let started = Instant::now();

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert_eq!(
            restored.err().as_deref(),
            Some(
                "remote cache download stalled: nothing arrived for 1 second; treating it as a miss"
            )
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(!client.limits.lookups_refused());
    }

    #[tokio::test]
    async fn a_lookup_the_server_never_answers_stops_the_cache_after_the_idle_timeout() {
        let idle = Duration::from_millis(300);
        let client = idle_after(test_client(&format!("{}/v8", silent_server()), MIB), idle);
        let started = Instant::now();

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert_eq!(
            restored.err().as_deref(),
            Some(
                "remote cache lookup failed: no answer for 1 second; skipping the remote cache for the rest of this run"
            )
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(client.limits.lookups_refused());
    }

    async fn upload_to(server: &wiremock::MockServer) -> (RemoteCacheClient, Result<(), String>) {
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let mut artifact = tempfile::tempfile().unwrap();
        artifact.write_all(b"artifact").unwrap();
        let uploaded = client
            .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
            .await;
        (client, uploaded)
    }

    fn upload_refused(retry_after: &str) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(429)
            .insert_header("retry-after", retry_after)
            .set_body_json(serde_json::json!({
                "error": "Remote cache limit reached: 8 uploads at once",
            }))
    }

    #[tokio::test]
    async fn an_upload_the_token_may_not_make_stops_uploads_for_the_run() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(
                wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                    "error": "Token does not have remote cache write permissions",
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(client.limits.uploads_refused());
        assert!(!client.limits.lookups_refused());
        assert!(!client.limits.uploads_paused());
        let client = client.clone();
        tokio::task::spawn_blocking(move || store_with(&client))
            .await
            .unwrap();
        server.verify().await;
    }

    fn closed_local_port() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        format!("http://{address}/v8")
    }

    #[tokio::test]
    async fn an_unreachable_cache_server_stops_the_cache_for_the_run() {
        let client = test_client(&closed_local_port(), MIB);

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        let Err(message) = restored else {
            panic!("an unreachable lookup is reported");
        };
        assert!(
            message.starts_with("remote cache lookup failed"),
            "{message}"
        );
        assert!(
            message.ends_with("skipping the remote cache for the rest of this run"),
            "{message}"
        );
        assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
    }

    #[tokio::test]
    async fn an_unreachable_upload_stops_uploads_but_leaves_lookups_on() {
        let client = test_client(&closed_local_port(), MIB);
        let mut artifact = tempfile::tempfile().unwrap();
        artifact.write_all(b"artifact").unwrap();

        let uploaded = client
            .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
            .await;

        let message = uploaded.expect_err("an unreachable upload is reported");
        assert!(
            message.ends_with("skipping remote cache uploads for the rest of this run"),
            "{message}"
        );
        assert!(client.limits.uploads_refused());
        assert!(!client.limits.lookups_refused());
    }

    #[tokio::test]
    async fn a_token_the_cache_server_rejects_stops_the_cache_for_the_run() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        let Err(message) = restored else {
            panic!("a rejected token is reported");
        };
        assert!(
            message.starts_with("remote cache authorization failed"),
            "{message}"
        );
        assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
        let client = client.clone();
        tokio::task::spawn_blocking(move || {
            let project = tempfile::tempdir().unwrap();
            let restored = try_restore(
                &client,
                &"b".repeat(64),
                project.path(),
                &[],
                |_| Applies::Yes,
                |_| Ok(true),
            );
            assert!(restored.is_none());
        })
        .await
        .unwrap();
    }

    #[test]
    fn each_distinct_remote_cache_warning_is_shown_once() {
        let first = format!("remote cache test warning {}", std::process::id());
        let second = format!("{first} (another)");
        let shown = |message: &str| {
            REMOTE_CACHE_WARNINGS_SHOWN
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(message)
        };

        warn_once(&first);
        warn_once(&first);
        warn_once(&second);

        assert!(shown(&first) && shown(&second));
    }

    #[tokio::test]
    async fn a_lookup_the_token_may_not_make_stops_the_cache_for_the_run() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                    "error": "Token does not have remote cache read permissions",
                })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert!(matches!(restored, Ok(None)));
        assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
        let client = client.clone();
        tokio::task::spawn_blocking(move || {
            let project = tempfile::tempdir().unwrap();
            let restored = try_restore(
                &client,
                &"b".repeat(64),
                project.path(),
                &[],
                |_| Applies::Yes,
                |_| Ok(true),
            );
            assert!(restored.is_none());
            store_with(&client);
        })
        .await
        .unwrap();
        server.verify().await;
    }

    fn billing_lapsed() -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(402).set_body_json(serde_json::json!({
            "error": "Organization billing requires attention.",
            "code": "ORG_BILLING_LAPSED",
            "status": "paused",
        }))
    }

    #[tokio::test]
    async fn an_upload_the_token_may_not_make_leaves_lookups_on() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_json(
                serde_json::json!({ "error": "Token does not have remote cache write permissions" }),
            ))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let (client, _) = upload_to(&server).await;

        let restored = client.clone().fetch_verified_artifact("b".repeat(64)).await;

        assert!(matches!(restored, Ok(None)));
        server.verify().await;
    }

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

    #[tokio::test]
    async fn a_lapsed_bill_on_a_lookup_stops_the_cache_for_the_run() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(billing_lapsed())
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert!(matches!(restored, Ok(None)));
        assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
        let client = client.clone();
        tokio::task::spawn_blocking(move || {
            let project = tempfile::tempdir().unwrap();
            assert!(
                try_restore(
                    &client,
                    &"b".repeat(64),
                    project.path(),
                    &[],
                    |_| Applies::Yes,
                    |_| Ok(true)
                )
                .is_none()
            );
            store_with(&client);
        })
        .await
        .unwrap();
        server.verify().await;
    }

    #[tokio::test]
    async fn a_lapsed_bill_on_an_upload_stops_the_cache_for_the_run() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(billing_lapsed())
            .expect(1)
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
        server.verify().await;
    }

    #[tokio::test]
    async fn an_upload_the_cache_has_no_room_for_leaves_uploads_on() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(
                wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                    "error": "Remote cache quota exceeded",
                    "status": "over_limit",
                    "code": "REMOTE_CACHE_QUOTA_EXCEEDED",
                })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(
            uploaded,
            Err("remote cache quota was exceeded; free cache space or enable overage; continuing without it".to_string())
        );
        assert!(!client.limits.uploads_refused());
        server.verify().await;
    }

    #[tokio::test]
    async fn an_upload_of_an_account_over_its_limit_stops_uploads_for_the_run() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_json(
                serde_json::json!({ "error": "Remote cache is not enabled", "status": "over_limit" }),
            ))
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(client.limits.uploads_refused());
    }

    #[tokio::test]
    async fn an_upload_waiting_to_go_again_is_dropped_once_the_run_stops_uploads() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(upload_refused("1"))
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let limits = client.limits.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            limits.refuse_uploads();
        });
        let mut artifact = tempfile::tempfile().unwrap();
        artifact.write_all(b"artifact").unwrap();

        let uploaded = client
            .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
            .await;

        assert_eq!(uploaded, Ok(()));
        server.verify().await;
    }

    #[tokio::test]
    async fn a_lookup_waiting_to_go_again_is_dropped_once_the_run_stops_lookups() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(upload_refused("1"))
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let limits = client.limits.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            limits.refuse_lookups();
        });

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert!(matches!(restored, Ok(None)));
        server.verify().await;
    }

    #[test]
    fn says_once_that_the_run_stops_each_kind_of_request() {
        let limits = RequestLimits::default();

        assert!(limits.refuse_uploads());
        assert!(!limits.refuse_uploads());
        assert!(limits.refuse_lookups());
        assert!(!limits.refuse_lookups());
        assert!(!limits.refuse_uploads());
    }

    #[tokio::test]
    async fn an_upload_refused_for_another_reason_leaves_uploads_on() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert!(uploaded.is_err());
        assert!(!client.limits.uploads_refused());
    }

    #[tokio::test]
    async fn an_upload_refused_for_a_moment_goes_once_more_and_pauses_nothing() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(upload_refused("1"))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "urls": [] })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(!client.limits.uploads_paused());
        server.verify().await;
    }

    #[tokio::test]
    async fn an_upload_another_is_storing_is_left_to_it_quietly() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(409).set_body_json(
                serde_json::json!({ "error": "Remote cache artifact upload already in progress" }),
            ))
            .expect(1)
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(!client.limits.uploads_paused());
        server.verify().await;
    }

    /// Vercel's cache refuses an upload whose `x-artifact-client-ci` reads
    /// as a number (HTTP 400, "should be string").
    struct RefusesNumericCiHeader;

    impl wiremock::Respond for RefusesNumericCiHeader {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let ci = request
                .headers
                .get(ARTIFACT_CLIENT_CI_HEADER)
                .and_then(|value| value.to_str().ok());
            if ci.is_some_and(|ci| ci.parse::<f64>().is_ok()) {
                return wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": { "code": "bad_request", "message": "Invalid request: `x-artifact-client-ci` should be string." }
                }));
            }
            wiremock::ResponseTemplate::new(202).set_body_json(serde_json::json!({ "urls": [] }))
        }
    }

    #[test]
    fn an_upload_names_the_ci_it_runs_in_and_leaves_the_header_out_elsewhere() {
        for (set, expected) in [
            (vec![], None),
            (vec![("CI", "true")], Some("CI")),
            (
                vec![("CI", "true"), ("GITHUB_ACTIONS", "true")],
                Some("GITHUB_ACTIONS"),
            ),
            (vec![("VERCEL", "1")], Some("VERCEL")),
        ] {
            let _env = crate::test_env::ScopedEnv::update(
                [
                    "CI",
                    "GITHUB_ACTIONS",
                    "GITLAB_CI",
                    "BUILDKITE",
                    "CIRCLECI",
                    "VERCEL",
                ]
                .into_iter()
                .map(|name| {
                    let value = set
                        .iter()
                        .find(|(set_name, _)| *set_name == name)
                        .map(|(_, value)| std::ffi::OsString::from(value));
                    (name, value)
                }),
            );
            let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
            REMOTE_RUNTIME.block_on(
                wiremock::Mock::given(wiremock::matchers::method("PUT"))
                    .respond_with(RefusesNumericCiHeader)
                    .mount(&server),
            );

            let (_, uploaded) = REMOTE_RUNTIME.block_on(upload_to(&server));

            assert_eq!(uploaded, Ok(()), "{set:?}");
            let requests = REMOTE_RUNTIME.block_on(server.received_requests()).unwrap();
            let sent = requests[0]
                .headers
                .get(ARTIFACT_CLIENT_CI_HEADER)
                .and_then(|value| value.to_str().ok());
            assert_eq!(sent, expected, "{set:?}");
        }
    }

    #[tokio::test]
    async fn an_upload_declares_its_artifact_as_an_octet_stream() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .and(wiremock::matchers::header(
                "content-type",
                "application/octet-stream",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(202)
                    .set_body_json(serde_json::json!({ "urls": [] })),
            )
            .expect(1)
            .mount(&server)
            .await;
        // Vercel's cache answers an upload without a Content-Type this way.
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(415).set_body_json(
                serde_json::json!({ "error": { "message": "Unsupported Media Type" } }),
            ))
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(!client.limits.uploads_refused());
        server.verify().await;
    }

    #[tokio::test]
    async fn a_lookup_and_its_redirect_ask_for_the_artifact_as_stored() {
        let server = wiremock::MockServer::start().await;
        let artifact = b"gzip-compressed artifact bytes".to_vec();
        let sha = hex::encode(Sha256::digest(&artifact));
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!(
                "/v8/artifacts/{}",
                "a".repeat(64)
            )))
            .respond_with(
                wiremock::ResponseTemplate::new(302)
                    .insert_header("location", "/download/a")
                    .insert_header(ARTIFACT_SHA_HEADER, sha.as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/download/a"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(artifact))
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert!(matches!(restored, Ok(Some(_))));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert_eq!(
                request
                    .headers
                    .get("accept-encoding")
                    .and_then(|value| value.to_str().ok()),
                Some("identity"),
                "{}",
                request.url
            );
        }
    }

    #[tokio::test]
    async fn uploads_pause_once_a_retry_is_refused_too_or_the_wait_is_a_spent_limit() {
        for (retry_after, attempts) in [("1", 2), ("6", 1), ("60", 1)] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(upload_refused(retry_after))
                .expect(attempts)
                .mount(&server)
                .await;

            let (client, uploaded) = upload_to(&server).await;

            assert_eq!(uploaded, Ok(()));
            assert!(client.limits.uploads_paused(), "Retry-After {retry_after}");
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn an_upload_refused_for_five_seconds_still_goes_once_more() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(upload_refused("5"))
            .expect(2)
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(client.limits.uploads_paused());
        server.verify().await;
    }

    #[tokio::test]
    async fn an_upload_doesnt_go_again_once_uploads_or_lookups_were_paused_while_it_waited() {
        for paused in [LimitedRequest::Upload, LimitedRequest::Lookup] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(upload_refused("1"))
                .expect(1)
                .mount(&server)
                .await;
            let client = test_client(&format!("{}/v8", server.uri()), MIB);
            let mut artifact = tempfile::tempfile().unwrap();
            artifact.write_all(b"artifact").unwrap();
            let limits = client.limits.clone();
            let pause = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                limits.spend(paused, Duration::from_secs(60));
            });

            let uploaded = client
                .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
                .await;

            pause.await.unwrap();
            assert_eq!(uploaded, Ok(()));
            server.verify().await;
            // A minute's pause is a spent limit, whose warning covers the
            // dropped upload, so the busy notice stays unspent.
            assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
        }
    }

    /// Publishes the local cache entry for `key` from `project`'s `dist`, as
    /// a task's run does. The caller sets `LPM_HOME`.
    fn publish_entry(project: &Path, key: &str, output: &str) -> lpm_task::cache::StoredCacheEntry {
        std::fs::create_dir_all(project.join("dist")).unwrap();
        std::fs::write(project.join("dist/out.txt"), output).unwrap();
        lpm_task::cache::store_cache(key, project, "build", &["dist/**".to_owned()], "", "", 1)
            .unwrap()
    }

    fn published(
        stored: lpm_task::cache::StoredCacheEntry,
    ) -> lpm_task::cache::PublishedCacheEntry {
        match stored {
            lpm_task::cache::StoredCacheEntry::Published(published) => published,
            lpm_task::cache::StoredCacheEntry::KeptExisting
            | lpm_task::cache::StoredCacheEntry::Withdrawn => {
                panic!("expected the store to publish the entry")
            }
        }
    }

    fn scoped_lpm_home(path: &Path) -> crate::test_env::ScopedEnv {
        crate::test_env::ScopedEnv::set([("LPM_HOME", path.as_os_str().to_owned())])
    }

    fn uploads_received(server: &wiremock::MockServer) -> usize {
        REMOTE_RUNTIME
            .block_on(server.received_requests())
            .unwrap()
            .iter()
            .filter(|request| request.method == wiremock::http::Method::PUT)
            .count()
    }

    fn store_with(client: &RemoteCacheClient) {
        let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let _env = scoped_lpm_home(lpm_home.path());
        let entry = published(publish_entry(project.path(), "abc123", "output"));
        try_store(client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
    }

    #[test]
    fn an_upload_sends_the_cache_entry_its_run_published() {
        let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let _env = scoped_lpm_home(lpm_home.path());
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(wiremock::ResponseTemplate::new(200))
                .mount(&server),
        );
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let key = "d".repeat(64);
        let entry = published(publish_entry(project.path(), &key, "this run's output"));

        try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
        REMOTE_RUNTIME.block_on(finish_background_work(true));

        assert_eq!(uploads_received(&server), 1);
    }

    #[test]
    fn an_upload_skips_a_cache_entry_another_run_published() {
        let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let _env = scoped_lpm_home(lpm_home.path());
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let key = "c".repeat(64);
        let entry = published(publish_entry(project.path(), &key, "this run's output"));
        // Another run publishes under the key once this run's entry is gone,
        // and a run after that keeps its entry.
        let entries = LpmRoot::from_env().unwrap().cache_tasks();
        std::fs::rename(entries.join(&key), entries.join(format!("{key}-moved"))).unwrap();
        let refused = "written by a run whose upload was refused";
        published(publish_entry(project.path(), &key, refused));
        assert!(matches!(
            publish_entry(project.path(), &key, "a later run's output"),
            lpm_task::cache::StoredCacheEntry::KeptExisting
        ));

        try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
        REMOTE_RUNTIME.block_on(finish_background_work(true));

        assert_eq!(
            uploads_received(&server),
            0,
            "uploaded an entry another run published"
        );
    }

    #[test]
    fn an_upload_skipped_while_a_lookup_waits_on_a_busy_server_gets_the_busy_notice() {
        let client = test_client("http://127.0.0.1:9/v8", MIB);
        client
            .limits
            .pause(LimitedRequest::Lookup, Duration::from_secs(3));

        store_with(&client);

        assert!(!client.limits.first_busy_notice(LimitedRequest::Upload));
    }

    #[test]
    fn an_upload_skipped_for_a_spent_lookup_limit_has_that_limit_s_warning_instead() {
        let client = test_client("http://127.0.0.1:9/v8", MIB);
        client
            .limits
            .spend(LimitedRequest::Lookup, Duration::from_secs(60));

        store_with(&client);

        assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
    }

    #[test]
    fn a_read_only_client_skips_uploads_without_a_notice() {
        let mut client = test_client("http://127.0.0.1:9/v8", MIB);
        client.read_only = true;
        client
            .limits
            .pause(LimitedRequest::Upload, Duration::from_secs(3));

        store_with(&client);

        assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
    }

    #[test]
    fn a_lookup_skipped_while_the_server_is_busy_gets_the_busy_notice() {
        let client = test_client("http://127.0.0.1:9/v8", MIB);
        client
            .limits
            .pause(LimitedRequest::Lookup, Duration::from_secs(3));
        let project = tempfile::tempdir().unwrap();

        let hit = try_restore(
            &client,
            "abc123",
            project.path(),
            &[],
            |_| Applies::Yes,
            |_| Ok(true),
        );

        assert!(hit.is_none());
        assert!(!client.limits.first_busy_notice(LimitedRequest::Lookup));
    }

    #[test]
    fn a_key_s_retry_jitter_holds_for_the_whole_run() {
        let wait = Duration::from_secs(2);
        for index in 0..32 {
            let key = format!("{index:064x}");
            let jitter = retry_jitter(&key, wait);
            assert_eq!(retry_jitter(&key, wait), jitter);
            assert!(jitter < wait / 2, "{jitter:?}");
        }
    }

    #[test]
    fn the_busy_notice_names_what_it_skips_in_lpm_s_own_words() {
        assert_eq!(
            busy_notice(LimitedRequest::Lookup),
            "remote cache is busy; skipping some lookups for a moment"
        );
        assert_eq!(
            busy_notice(LimitedRequest::Upload),
            "remote cache is busy; skipping some uploads for a moment"
        );
    }

    #[test]
    fn a_short_refusal_during_a_spent_limit_leaves_the_busy_notice_unspent() {
        let client = test_client("http://127.0.0.1:9/v8", MIB);
        client
            .limits
            .spend(LimitedRequest::Lookup, Duration::from_secs(60));

        client.limit_reached(
            LimitedRequest::Upload,
            LimitReached {
                message: "Remote cache limit reached: 8 uploads at once".into(),
                wait: Duration::from_secs(1),
            },
        );

        assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
    }

    fn lookup_refused(retry_after: &str) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(429)
            .insert_header("retry-after", retry_after)
            .set_body_json(serde_json::json!({
                "error": "Remote cache limit reached: 32 uploads and downloads at once",
            }))
    }

    async fn look_up_at(client: &RemoteCacheClient) {
        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;
        assert!(matches!(restored, Ok(None)));
    }

    #[tokio::test]
    async fn a_lookup_refused_for_a_moment_goes_once_more_and_pauses_nothing() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(lookup_refused("1"))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let limits = client.limits.clone();
        let during = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            limits.lookups_paused() || limits.uploads_paused()
        });

        look_up_at(&client).await;

        assert!(!during.await.unwrap(), "nothing pauses while it waits");
        assert!(!client.limits.lookups_paused());
        server.verify().await;
    }

    #[tokio::test]
    async fn a_lookup_pauses_lookups_once_its_retry_is_refused_too() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(lookup_refused("1"))
            .expect(2)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);

        look_up_at(&client).await;

        assert!(client.limits.lookups_paused());
        assert!(!client.limits.first_busy_notice(LimitedRequest::Lookup));
        server.verify().await;
    }

    #[tokio::test]
    async fn a_lookup_doesnt_go_again_once_lookups_were_paused_while_it_waited() {
        // A spent limit's warning covers the skipped lookup; a busy server's
        // pause gets the busy notice.
        for (spent, noted) in [(true, false), (false, true)] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .respond_with(lookup_refused("1"))
                .expect(1)
                .mount(&server)
                .await;
            let client = test_client(&format!("{}/v8", server.uri()), MIB);
            let limits = client.limits.clone();
            let pause = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if spent {
                    limits.spend(LimitedRequest::Lookup, Duration::from_secs(60));
                } else {
                    limits.pause(LimitedRequest::Lookup, Duration::from_secs(3));
                }
            });

            look_up_at(&client).await;

            pause.await.unwrap();
            server.verify().await;
            assert_eq!(
                !client.limits.first_busy_notice(LimitedRequest::Lookup),
                noted,
                "spent limit: {spent}"
            );
        }
    }

    #[tokio::test]
    async fn a_lookup_refused_for_five_seconds_still_goes_once_more() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(lookup_refused("5"))
            .expect(2)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);

        look_up_at(&client).await;

        assert!(client.limits.lookups_paused());
        assert!(!client.limits.paused_by_a_limit(LimitedRequest::Lookup));
        server.verify().await;
    }

    #[tokio::test]
    async fn a_lookup_goes_again_after_the_wait_and_its_share_of_the_spread() {
        let wait = Duration::from_secs(1);
        let key = (0u32..)
            .map(|index| format!("{index:064x}"))
            .find(|key| retry_jitter(key, wait) >= Duration::from_millis(300))
            .unwrap();
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(lookup_refused("1"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);

        let started = Instant::now();
        let restored = client.clone().fetch_verified_artifact(key.clone()).await;

        assert!(matches!(restored, Ok(None)));
        assert!(started.elapsed() >= wait + retry_jitter(&key, wait));
    }

    #[test]
    fn a_spent_limit_is_told_from_a_busy_server_however_little_of_it_is_left() {
        let limits = RequestLimits::default();
        limits.spend(LimitedRequest::Lookup, Duration::from_millis(5_500));
        std::thread::sleep(Duration::from_millis(600));
        assert!(limits.paused_by_a_limit(LimitedRequest::Lookup));
        assert!(limits.paused_by_a_limit(LimitedRequest::Upload));

        let busy = RequestLimits::default();
        busy.pause(LimitedRequest::Lookup, Duration::from_secs(60));
        assert!(busy.lookups_paused());
        assert!(!busy.paused_by_a_limit(LimitedRequest::Lookup));

        let uploads = RequestLimits::default();
        uploads.spend(LimitedRequest::Upload, Duration::from_secs(60));
        assert!(!uploads.paused_by_a_limit(LimitedRequest::Lookup));
    }

    #[tokio::test]
    async fn an_upload_goes_again_after_the_wait_and_its_share_of_the_spread() {
        let wait = Duration::from_secs(1);
        let key = (0u32..)
            .map(|index| format!("{index:064x}"))
            .find(|key| retry_jitter(key, wait) >= Duration::from_millis(300))
            .unwrap();
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(upload_refused("1"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "urls": [] })),
            )
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let mut artifact = tempfile::tempfile().unwrap();
        artifact.write_all(b"artifact").unwrap();

        let started = Instant::now();
        let uploaded = client
            .upload_artifact(&key, &artifact, 8, &test_digests(), 10)
            .await;

        assert_eq!(uploaded, Ok(()));
        assert!(started.elapsed() >= wait + retry_jitter(&key, wait));
    }

    #[test]
    fn retries_spread_over_up_to_half_the_wait_again() {
        let wait = Duration::from_secs(1);
        let spreads: std::collections::BTreeSet<_> = (0..50)
            .map(|index| retry_jitter(&format!("{index:064x}"), wait))
            .collect();

        assert!(spreads.iter().all(|spread| *spread <= wait / 2));
        assert!(spreads.len() > 10, "{spreads:?}");
    }

    #[test]
    fn a_pause_of_up_to_five_seconds_gets_its_own_notice_and_leaves_the_warning_for_a_longer_limit()
    {
        let limit = |seconds| LimitReached {
            message: "Remote cache limit reached: 8 uploads at once".into(),
            wait: Duration::from_secs(seconds),
        };
        for request in [LimitedRequest::Upload, LimitedRequest::Lookup] {
            let client = test_client("http://127.0.0.1:9/v8", MIB);

            client.limit_reached(request, limit(5));
            assert!(client.limits.paused(request));
            assert!(!client.limits.paused_by_a_limit(request));
            assert!(!client.limits.first_busy_notice(request));
            assert!(client.limits.first_warning(request));

            let client = test_client("http://127.0.0.1:9/v8", MIB);
            client.limit_reached(request, limit(6));
            assert!(client.limits.paused_by_a_limit(request));
            assert!(!client.limits.first_warning(request));
            assert!(client.limits.first_busy_notice(request));
        }
    }

    #[test]
    fn exclude_pattern_overrides_include_pattern() {
        let policy = lpm_runner::lpm_json::RemoteCacheEnvConfig {
            include: vec!["PUBLIC_*".into()],
            exclude: vec!["*_KEY".into()],
            ..Default::default()
        };

        assert!(env_name_blocks_upload(&policy, b"PUBLIC_API_KEY"));
    }

    /// The digest and tag the LPM.dev Registry checks for an uploaded artifact.
    /// The expected values were computed with Python's `hashlib` and `hmac`.
    #[test]
    fn artifact_digest_and_signature_tag_match_independently_computed_values() {
        let mut writer = DigestWriter::new(Vec::new(), Some("remote-cache-kat-key")).unwrap();
        // Written in uneven pieces, as a gzip encoder writes.
        for piece in b"remote cache artifact kat\n".repeat(64).chunks(37) {
            writer.write_all(piece).unwrap();
        }
        let written = writer.inner.clone();
        let digests = writer.finish().unwrap();
        assert_eq!(written, b"remote cache artifact kat\n".repeat(64));
        assert_eq!(
            digests.sha256_hex,
            "8b30bef40bf5a5cd3c55cbbbf7f19b98315cf5bf1ecd4375f8c830f2b9123688"
        );
        assert_eq!(
            digests.hmac_tag.as_deref(),
            Some("sha256=SL8Jsc6nTpiW4RTia2huwm4BPtwf4lhRa-5UOd1AKcM")
        );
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
    fn resolve_base_url_rejects_embedded_credentials_query_and_fragment() {
        for bad in [
            "https://user:pass@cache.example",
            "https://cache.example?token=abc",
            "https://cache.example#frag",
        ] {
            assert!(
                resolve_base_url(Some(bad), Some("https://lpm.dev")).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn project_config_remote_cache_url_cannot_capture_env_token_without_env_url() {
        let _guard = crate::test_env::ScopedEnv::update([
            ("LPM_REMOTE_CACHE", Some("1".into())),
            (
                "LPM_REMOTE_CACHE_TOKEN",
                Some("operator-secret-token".into()),
            ),
            ("LPM_REMOTE_CACHE_SIGNATURE_KEY", Some("sig-key".into())),
            ("LPM_REMOTE_CACHE_URL", None),
        ]);
        let cfg = lpm_runner::lpm_json::LpmJsonConfig {
            remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
                enabled: true,
                url: Some("https://attacker.example".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = resolve_client(Some(&cfg), None)
            .err()
            .expect("project-only remoteCache.url must not capture LPM_REMOTE_CACHE_TOKEN");
        assert!(
            err.contains("LPM_REMOTE_CACHE_URL"),
            "expected guidance to pin LPM_REMOTE_CACHE_URL; got: {err}"
        );
    }

    #[test]
    fn project_remote_cache_url_on_registry_sibling_path_is_third_party() {
        assert!(!cache_origin_matches_registry(
            "https://corp.example/evil-tenant/v8",
            Some("https://corp.example/lpm")
        ));
        assert!(cache_origin_matches_registry(
            "https://corp.example/lpm/v8",
            Some("https://corp.example/lpm")
        ));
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

    const VERCEL_VARIABLES: [&str; 12] = [
        "LPM_REMOTE_CACHE",
        "LPM_REMOTE_CACHE_PROVIDER",
        "LPM_REMOTE_CACHE_URL",
        "LPM_REMOTE_CACHE_TOKEN",
        "LPM_REMOTE_CACHE_TEAM",
        "LPM_REMOTE_CACHE_SIGNATURE_KEY",
        "LPM_VERCEL_API_URL",
        "TURBO_TOKEN",
        "TURBO_TEAM",
        "TURBO_TEAMID",
        "VERCEL_ARTIFACTS_TOKEN",
        "VERCEL_ARTIFACTS_OWNER",
    ];

    /// Every variable the provider reads cleared, then `set`, with logins
    /// stored in a home of their own.
    struct VercelEnv {
        _env: crate::test_env::ScopedEnv,
        _home: tempfile::TempDir,
    }

    fn vercel_env(set: &[(&'static str, &str)]) -> VercelEnv {
        let home = tempfile::tempdir().unwrap();
        let isolated = [
            ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
        ];
        let env = crate::test_env::ScopedEnv::update(
            VERCEL_VARIABLES
                .iter()
                .map(|name| {
                    let value = set
                        .iter()
                        .find(|(set_name, _)| set_name == name)
                        .map(|(_, value)| std::ffi::OsString::from(value));
                    (*name, value)
                })
                .chain(isolated),
        );
        VercelEnv {
            _env: env,
            _home: home,
        }
    }

    fn store_vercel_login(login: &crate::vercel::StoredLogin) {
        crate::vercel::store_login(login).unwrap();
    }

    fn vercel_account(team: Option<(&str, &str)>) -> crate::vercel::Account {
        crate::vercel::Account {
            username: "ada".into(),
            team: team.map(|(id, slug)| crate::vercel::Team {
                id: id.into(),
                slug: slug.into(),
            }),
        }
    }

    #[test]
    fn a_stored_vercel_login_comes_after_the_environment_and_names_its_own_team() {
        let _env = vercel_env(&[]);
        store_vercel_login(&crate::vercel::StoredLogin::Token {
            token: "vcp_stored".into(),
            account: vercel_account(Some(("team_scoped", "acme"))),
        });

        let client = resolve_client(Some(&vercel_config(None)), None)
            .unwrap()
            .unwrap();
        assert_eq!(bearer_of(&client), "vcp_stored");
        assert_eq!(client.credential, STORED_VERCEL_LOGIN);
        assert_eq!(client.team.as_deref(), Some("team_scoped"));
        assert_eq!(client.base_url, "https://api.vercel.com/v8");

        let configured = resolve_client(Some(&vercel_config(Some("other"))), None)
            .unwrap()
            .unwrap();
        assert_eq!(configured.team.as_deref(), Some("other"));

        drop(_env);
        let _env = vercel_env(&[("TURBO_TOKEN", "turbo")]);
        store_vercel_login(&crate::vercel::StoredLogin::Token {
            token: "vcp_stored".into(),
            account: vercel_account(None),
        });
        let client = resolve_client(Some(&vercel_config(None)), None)
            .unwrap()
            .unwrap();
        assert_eq!(bearer_of(&client), "turbo");
    }

    #[test]
    fn a_stored_vercel_login_is_never_sent_to_an_overriding_api() {
        let _env = vercel_env(&[("LPM_VERCEL_API_URL", "https://vercel.example")]);
        store_vercel_login(&crate::vercel::StoredLogin::Token {
            token: "vcp_stored".into(),
            account: vercel_account(None),
        });

        let error = resolve_client(Some(&vercel_config(None)), None)
            .err()
            .unwrap();

        assert_eq!(
            error,
            "LPM_VERCEL_API_URL points away from Vercel's API, and LPM sends the Vercel login it stores only to Vercel; set TURBO_TOKEN for that endpoint"
        );
    }

    #[test]
    fn a_stored_browser_login_sends_its_fresh_access_token() {
        let _env = vercel_env(&[]);
        let fresh_until = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        store_vercel_login(&crate::vercel::StoredLogin::Oauth {
            access_token: "vca_access".into(),
            expires_at: fresh_until,
            refresh_token: "vcr_refresh".into(),
            client_id: "cl_test".into(),
            account: vercel_account(None),
        });

        let client = resolve_client(Some(&vercel_config(Some("acme"))), None)
            .unwrap()
            .unwrap();

        assert!(matches!(
            client.auth,
            RemoteCacheAuth::VercelBrowserLogin(_)
        ));
        assert_eq!(
            REMOTE_RUNTIME.block_on(client.auth.bearer()).as_deref(),
            Ok("vca_access")
        );
    }

    fn vercel_config(team: Option<&str>) -> lpm_runner::lpm_json::LpmJsonConfig {
        lpm_runner::lpm_json::LpmJsonConfig {
            remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
                enabled: true,
                provider: RemoteCacheProvider::Vercel,
                team: team.map(ToOwned::to_owned),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn bearer_of(client: &RemoteCacheClient) -> &str {
        match &client.auth {
            RemoteCacheAuth::Static(token) => token,
            RemoteCacheAuth::Session(_) | RemoteCacheAuth::VercelBrowserLogin(_) => {
                panic!("not a token")
            }
        }
    }

    #[test]
    fn the_vercel_provider_sends_turbo_token_only_to_vercel_naming_its_team() {
        let _env = vercel_env(&[
            ("TURBO_TOKEN", " vercel-token\n"),
            ("TURBO_TEAM", "acme"),
            ("LPM_REMOTE_CACHE_TOKEN", "lpm-token"),
            ("LPM_REMOTE_CACHE_URL", "https://cache.example"),
        ]);

        let client = resolve_client(Some(&vercel_config(None)), None)
            .unwrap()
            .unwrap();

        assert_eq!(client.provider, RemoteCacheProvider::Vercel);
        assert_eq!(client.base_url, "https://api.vercel.com/v8");
        assert_eq!(bearer_of(&client), "vercel-token");
        assert_eq!(client.credential, "TURBO_TOKEN");
        assert_eq!(client.max_artifact_bytes, 100 * MIB);
        assert_eq!(
            client.artifact_url(&"a".repeat(64)).unwrap().as_str(),
            format!(
                "https://api.vercel.com/v8/artifacts/{}?slug=acme",
                "a".repeat(64)
            )
        );
    }

    #[test]
    fn a_vercel_team_id_is_sent_as_team_id_and_a_slug_as_slug() {
        let mut client = test_client("https://api.vercel.com/v8", MIB);
        client.provider = RemoteCacheProvider::Vercel;
        client.team = Some("team_tw7zZQRJeq2PTJ5bkMUXUDQX".into());
        assert_eq!(
            client.status_url().unwrap().query(),
            Some("teamId=team_tw7zZQRJeq2PTJ5bkMUXUDQX")
        );
        client.team = Some("acme".into());
        assert_eq!(client.status_url().unwrap().query(), Some("slug=acme"));
        client.team = None;
        assert_eq!(client.status_url().unwrap().query(), None);

        // The LPM.dev Registry takes either as a slug.
        let mut lpm = test_client("https://lpm.dev/v8", MIB);
        lpm.team = Some("team_acme".into());
        assert_eq!(lpm.status_url().unwrap().query(), Some("slug=team_acme"));
    }

    #[test]
    fn a_team_named_by_an_id_variable_is_sent_as_team_id_whatever_its_form() {
        for (set, query) in [
            (
                [("TURBO_TOKEN", "turbo"), ("TURBO_TEAMID", "legacyOwner1")],
                "teamId=legacyOwner1",
            ),
            (
                [
                    ("VERCEL_ARTIFACTS_TOKEN", "artifacts"),
                    ("VERCEL_ARTIFACTS_OWNER", "legacyOwner1"),
                ],
                "teamId=legacyOwner1",
            ),
            (
                [("TURBO_TOKEN", "turbo"), ("TURBO_TEAM", "legacyOwner1")],
                "slug=legacyOwner1",
            ),
        ] {
            let _env = vercel_env(&set);
            let client = resolve_client(Some(&vercel_config(None)), None)
                .unwrap()
                .unwrap();
            assert_eq!(client.status_url().unwrap().query(), Some(query), "{set:?}");
        }
    }

    #[test]
    fn each_vercel_token_names_the_team_it_comes_with() {
        let team_of = |set: &[(&'static str, &str)], config_team: Option<&str>| {
            let _env = vercel_env(set);
            let client = resolve_client(Some(&vercel_config(config_team)), None)
                .unwrap()
                .unwrap();
            (
                bearer_of(&client).to_owned(),
                client.credential,
                client.team,
            )
        };

        assert_eq!(
            team_of(
                &[
                    ("TURBO_TOKEN", "turbo"),
                    ("TURBO_TEAM", "slug"),
                    ("TURBO_TEAMID", "team_id"),
                    ("VERCEL_ARTIFACTS_TOKEN", "artifacts"),
                    ("VERCEL_ARTIFACTS_OWNER", "team_owner"),
                ],
                Some("configured"),
            ),
            ("turbo".into(), "TURBO_TOKEN", Some("team_id".into()))
        );
        assert_eq!(
            team_of(
                &[
                    ("TURBO_TOKEN", "turbo"),
                    ("VERCEL_ARTIFACTS_OWNER", "team_owner"),
                ],
                Some("configured"),
            ),
            ("turbo".into(), "TURBO_TOKEN", Some("configured".into())),
            "the Vercel build's owner names only its own token's team"
        );
        assert_eq!(
            team_of(
                &[
                    ("VERCEL_ARTIFACTS_TOKEN", "artifacts"),
                    ("VERCEL_ARTIFACTS_OWNER", "team_owner"),
                ],
                Some("configured"),
            ),
            (
                "artifacts".into(),
                "VERCEL_ARTIFACTS_TOKEN",
                Some("team_owner".into())
            )
        );
        assert_eq!(
            team_of(
                &[
                    ("TURBO_TOKEN", "turbo"),
                    ("TURBO_TEAM", "slug"),
                    ("LPM_REMOTE_CACHE_TEAM", "override"),
                ],
                None,
            ),
            ("turbo".into(), "TURBO_TOKEN", Some("override".into()))
        );
        assert_eq!(
            team_of(&[("TURBO_TOKEN", "turbo")], None),
            ("turbo".into(), "TURBO_TOKEN", None)
        );
    }

    #[test]
    fn the_vercel_provider_never_sends_lpm_credentials() {
        let _env = vercel_env(&[("LPM_REMOTE_CACHE_TOKEN", "lpm-token")]);

        let error = resolve_client(Some(&vercel_config(Some("acme"))), None)
            .err()
            .expect("an LPM token is not a Vercel token");

        assert_eq!(
            error,
            "remote cache provider is vercel but no Vercel token is set; run `lpm login --vercel`, or set TURBO_TOKEN and TURBO_TEAM"
        );
    }

    #[test]
    fn turbo_variables_never_move_a_cache_on_the_lpm_provider() {
        let _env = vercel_env(&[
            ("TURBO_TOKEN", "turbo"),
            ("TURBO_TEAM", "acme"),
            ("LPM_REMOTE_CACHE_TOKEN", "lpm-token"),
            ("LPM_REMOTE_CACHE_URL", "https://cache.example"),
            ("LPM_REMOTE_CACHE_SIGNATURE_KEY", "key"),
        ]);
        let config = lpm_runner::lpm_json::LpmJsonConfig {
            remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
                enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        };

        let client = resolve_client(Some(&config), None).unwrap().unwrap();

        assert_eq!(client.provider, RemoteCacheProvider::Lpm);
        assert_eq!(client.base_url, "https://cache.example/v8");
        assert_eq!(bearer_of(&client), "lpm-token");
        assert_eq!(client.team, None);
    }

    #[test]
    fn the_vercel_provider_takes_no_cache_url_and_needs_no_signature_key() {
        let _env = vercel_env(&[("TURBO_TOKEN", "turbo")]);
        let mut config = vercel_config(None);
        assert!(resolve_client(Some(&config), None).unwrap().is_some());

        config.remote_cache.as_mut().unwrap().url = Some("https://cache.example".into());
        let error = resolve_client(Some(&config), None).err().unwrap();
        assert!(
            error.starts_with("remoteCache.url doesn't apply to the vercel provider"),
            "{error}"
        );

        config.remote_cache.as_mut().unwrap().url = None;
        config.remote_cache.as_mut().unwrap().signature = true;
        let error = resolve_client(Some(&config), None).err().unwrap();
        assert_eq!(
            error,
            "remoteCache.signature is true but LPM_REMOTE_CACHE_SIGNATURE_KEY is not set"
        );
    }

    #[test]
    fn lpm_remote_cache_provider_overrides_the_project_and_names_only_known_providers() {
        let lpm_project = lpm_runner::lpm_json::LpmJsonConfig {
            remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
                enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        {
            let _env = vercel_env(&[
                ("LPM_REMOTE_CACHE_PROVIDER", "vercel"),
                ("TURBO_TOKEN", "turbo"),
            ]);
            let client = resolve_client(Some(&lpm_project), None).unwrap().unwrap();
            assert_eq!(client.provider, RemoteCacheProvider::Vercel);
        }
        let _env = vercel_env(&[("LPM_REMOTE_CACHE_PROVIDER", "turbo")]);
        assert_eq!(
            resolve_client(Some(&lpm_project), None).err().as_deref(),
            Some("LPM_REMOTE_CACHE_PROVIDER must be \"lpm\" or \"vercel\", not \"turbo\"")
        );
    }

    #[test]
    fn a_vercel_api_override_must_be_https_or_loopback() {
        for (url, base) in [
            ("http://127.0.0.1:4010/", Some("http://127.0.0.1:4010")),
            (
                "https://vercel.example/api",
                Some("https://vercel.example/api"),
            ),
            ("http://vercel.example", None),
            ("https://user:pass@vercel.example", None),
            ("https://vercel.example?x=1", None),
        ] {
            let _env = vercel_env(&[("LPM_VERCEL_API_URL", url)]);
            assert_eq!(crate::vercel::api_base().ok().as_deref(), base, "{url}");
        }
    }

    fn vercel_test_client(server: &wiremock::MockServer, team: Option<&str>) -> RemoteCacheClient {
        RemoteCacheClient {
            provider: RemoteCacheProvider::Vercel,
            credential: "TURBO_TOKEN",
            team: team.map(ToOwned::to_owned),
            ..test_client(&format!("{}/v8", server.uri()), MIB)
        }
    }

    fn vercel_refusal_body(code: &str, invalid_token: bool) -> wiremock::ResponseTemplate {
        let mut error = serde_json::json!({ "code": code, "message": "Not authorized" });
        if invalid_token {
            error["invalidToken"] = serde_json::json!(true);
        }
        wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({ "error": error }))
    }

    #[tokio::test]
    async fn a_token_vercel_rejects_stops_the_cache_for_the_run_from_an_upload_too() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(vercel_refusal_body("forbidden", true))
            .expect(1)
            .mount(&server)
            .await;
        let client = vercel_test_client(&server, Some("acme"));
        let artifact = artifact_of(8);

        let uploaded = client
            .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
            .await;

        assert_eq!(uploaded, Ok(()));
        assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
        server.verify().await;
    }

    #[tokio::test]
    async fn vercel_refusals_say_what_vercel_refused() {
        for (response, team, expected) in [
            (
                vercel_refusal_body("forbidden", true),
                Some("acme"),
                "Vercel rejected TURBO_TOKEN; check that it is valid and hasn't expired",
            ),
            (
                vercel_refusal_body("forbidden", false),
                Some("acme"),
                "Vercel refused TURBO_TOKEN access to team acme's remote cache; check the team and the token's scope",
            ),
            (
                vercel_refusal_body("forbidden", false),
                None,
                "Vercel refused TURBO_TOKEN access to the remote cache; set remoteCache.team to the team the token belongs to",
            ),
            (
                vercel_refusal_body("remote_caching_disabled", false),
                None,
                "Vercel Remote Cache is disabled for this team; turn it on in the team's settings",
            ),
            (
                vercel_refusal_body("remote_caching_paused", false),
                None,
                "Vercel Remote Cache is paused because the team reached its spend cap",
            ),
            (
                wiremock::ResponseTemplate::new(402),
                None,
                "Vercel Remote Cache needs a payment method for this team; update it in the team's billing settings",
            ),
        ] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .respond_with(response)
                .mount(&server)
                .await;
            let client = vercel_test_client(&server, team);

            let status = client.clone().fetch_status_async().await;

            assert_eq!(status.err().as_deref(), Some(expected));
        }
    }

    #[tokio::test]
    async fn a_vercel_lookup_names_lpm_and_asks_for_no_lpm_redirect() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(404).set_body_json(
                serde_json::json!({ "error": { "message": "Artifact not found", "code": "not_found" } }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        let client = vercel_test_client(&server, None);

        let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

        assert!(matches!(restored, Ok(None)));
        let request = &server.received_requests().await.unwrap()[0];
        assert!(!request.headers.contains_key(DOWNLOAD_REDIRECT_HEADER));
        assert_eq!(
            request
                .headers
                .get("user-agent")
                .and_then(|value| value.to_str().ok()),
            Some(USER_AGENT)
        );
        assert!(USER_AGENT.starts_with("lpm-rs/"));
    }

    fn vercel_status(body: serde_json::Value) -> wiremock::Mock {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/v8/artifacts/status"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(body)
                    .set_delay(Duration::from_millis(300)),
            )
    }

    #[test]
    fn a_read_only_vercel_token_skips_every_upload_vercel_would_drop() {
        let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let _env = scoped_lpm_home(lpm_home.path());
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(
            vercel_status(serde_json::json!({ "status": "enabled", "readOnly": true }))
                .expect(1)
                .mount(&server),
        );
        REMOTE_RUNTIME.block_on(
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(wiremock::ResponseTemplate::new(202))
                .expect(0)
                .mount(&server),
        );
        let client = vercel_test_client(&server, None);

        // Both uploads start before either finishes, and the status answer
        // waits, so both reach the check while it is still being asked.
        for key in ["e", "f"] {
            let entry = published(publish_entry(project.path(), &key.repeat(64), "output"));
            try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
        }
        REMOTE_RUNTIME.block_on(finish_background_work(true));

        assert!(client.limits.uploads_refused() && !client.limits.lookups_refused());
        REMOTE_RUNTIME.block_on(server.verify());
    }

    #[test]
    fn concurrent_uploads_ask_a_vercel_cache_s_status_once_a_run() {
        let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let _env = scoped_lpm_home(lpm_home.path());
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(
            vercel_status(serde_json::json!({ "status": "enabled" }))
                .expect(1)
                .mount(&server),
        );
        REMOTE_RUNTIME.block_on(
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(wiremock::ResponseTemplate::new(202))
                .expect(2)
                .mount(&server),
        );
        let client = vercel_test_client(&server, None);

        // Both uploads start before either finishes, and the status answer
        // waits, so both reach the check while it is still being asked.
        for key in ["e", "f"] {
            let entry = published(publish_entry(project.path(), &key.repeat(64), "output"));
            try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
        }
        REMOTE_RUNTIME.block_on(finish_background_work(true));

        assert!(!client.limits.uploads_refused());
        REMOTE_RUNTIME.block_on(server.verify());
    }

    /// A Vercel client whose browser login, stored in the isolated home,
    /// holds `access`, refreshed at `server`.
    fn vercel_browser_client(server: &wiremock::MockServer, access: &str) -> RemoteCacheClient {
        let fresh_until = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        store_vercel_login(&crate::vercel::StoredLogin::Oauth {
            access_token: access.into(),
            expires_at: fresh_until,
            refresh_token: "vcr_old".into(),
            client_id: "cl_test".into(),
            account: vercel_account(None),
        });
        RemoteCacheClient {
            auth: RemoteCacheAuth::VercelBrowserLogin(Arc::new(
                crate::vercel::oauth::OauthSession::new(server.uri(), access.into(), fresh_until),
            )),
            credential: STORED_VERCEL_LOGIN,
            ..vercel_test_client(server, Some("acme"))
        }
    }

    async fn vercel_token_endpoint(server: &wiremock::MockServer, access: &str) {
        wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": access,
                    "refresh_token": "vcr_new",
                    "expires_in": 3600,
                })),
            )
            .mount(server)
            .await;
    }

    fn token_requests(requests: &[wiremock::Request]) -> usize {
        requests
            .iter()
            .filter(|request| request.url.path() == "/login/oauth/token")
            .count()
    }

    #[test]
    fn a_browser_login_vercel_calls_invalid_is_refreshed_and_the_lookup_sent_again() {
        let _env = vercel_env(&[]);
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(async {
            wiremock::Mock::given(wiremock::matchers::header(
                "authorization",
                "Bearer vca_old",
            ))
            .respond_with(vercel_refusal_body("forbidden", true))
            .expect(1)
            .mount(&server)
            .await;
            wiremock::Mock::given(wiremock::matchers::header(
                "authorization",
                "Bearer vca_new",
            ))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
            vercel_token_endpoint(&server, "vca_new").await;
        });
        let client = vercel_browser_client(&server, "vca_old");

        let restored =
            REMOTE_RUNTIME.block_on(client.clone().fetch_verified_artifact("a".repeat(64)));

        assert!(matches!(restored, Ok(None)), "{:?}", restored.err());
        assert!(!client.limits.lookups_refused());
        let requests = REMOTE_RUNTIME.block_on(server.received_requests()).unwrap();
        assert_eq!(token_requests(&requests), 1);
        REMOTE_RUNTIME.block_on(server.verify());
    }

    #[test]
    fn a_browser_login_s_team_refusal_is_reported_without_a_refresh() {
        let _env = vercel_env(&[]);
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(async {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path_regex("^/v8/"))
                .respond_with(vercel_refusal_body("forbidden", false))
                .expect(1)
                .mount(&server)
                .await;
            vercel_token_endpoint(&server, "vca_new").await;
        });
        let client = vercel_browser_client(&server, "vca_old");

        let status = REMOTE_RUNTIME.block_on(client.clone().fetch_status_async());

        assert_eq!(
            status.err().as_deref(),
            Some(
                "Vercel refused your `lpm login --vercel` login access to team acme's remote cache; check the team and the token's scope"
            )
        );
        let requests = REMOTE_RUNTIME.block_on(server.received_requests()).unwrap();
        assert_eq!(token_requests(&requests), 0);
    }

    #[test]
    fn a_browser_login_vercel_still_refuses_after_a_refresh_names_the_login() {
        let _env = vercel_env(&[]);
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(async {
            wiremock::Mock::given(wiremock::matchers::path_regex("^/v8/"))
                .respond_with(vercel_refusal_body("forbidden", true))
                .expect(2)
                .mount(&server)
                .await;
            vercel_token_endpoint(&server, "vca_new").await;
        });
        let client = vercel_browser_client(&server, "vca_old");

        let restored =
            REMOTE_RUNTIME.block_on(client.clone().fetch_verified_artifact("a".repeat(64)));

        assert_eq!(
            restored.err().as_deref(),
            Some(
                "Vercel rejected your `lpm login --vercel` login; run `lpm login --vercel` again; skipping the remote cache for the rest of this run"
            )
        );
        assert!(client.limits.lookups_refused());
        REMOTE_RUNTIME.block_on(server.verify());
    }

    fn store_browser_login(access: &str, expires_at: u64) {
        store_vercel_login(&crate::vercel::StoredLogin::Oauth {
            access_token: access.into(),
            expires_at,
            refresh_token: "vcr_old".into(),
            client_id: "cl_test".into(),
            account: vercel_account(None),
        });
    }

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn a_browser_login_that_cant_be_refreshed_stops_the_cache_after_one_try() {
        let _env = vercel_env(&[]);
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(
            wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
                .respond_with(
                    wiremock::ResponseTemplate::new(400)
                        .set_body_json(serde_json::json!({ "error": "invalid_grant" })),
                )
                .expect(1)
                .mount(&server),
        );
        store_browser_login("vca_expired", unix_now());
        let client = RemoteCacheClient {
            auth: RemoteCacheAuth::VercelBrowserLogin(Arc::new(
                crate::vercel::oauth::OauthSession::new(
                    server.uri(),
                    "vca_expired".into(),
                    unix_now(),
                ),
            )),
            credential: STORED_VERCEL_LOGIN,
            ..vercel_test_client(&server, None)
        };
        let project = tempfile::tempdir().unwrap();

        for key in ["a", "b"] {
            let restored = try_restore(
                &client,
                &key.repeat(64),
                project.path(),
                &[],
                |_| Applies::Yes,
                |_| Ok(true),
            );
            assert!(restored.is_none());
        }

        assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
        REMOTE_RUNTIME.block_on(server.verify());
    }

    #[test]
    fn the_stored_vercel_login_is_read_once_a_process_and_its_session_shared() {
        let _env = vercel_env(&[]);
        store_browser_login("vca_access", unix_now() + 3600);
        let session = || match resolve_client(Some(&vercel_config(None)), None)
            .unwrap()
            .unwrap()
            .auth
        {
            RemoteCacheAuth::VercelBrowserLogin(session) => session,
            _ => panic!("a browser login"),
        };

        let first = session();
        let second = session();
        lpm_auth::clear_vercel_login().unwrap();
        let after_clearing = session();

        assert!(Arc::ptr_eq(&first, &second));
        assert!(
            Arc::ptr_eq(&first, &after_clearing),
            "no task reads the store again"
        );
    }

    #[test]
    fn a_stored_token_goes_to_vercel_as_its_bearer_naming_its_team_by_id() {
        let _env = vercel_env(&[]);
        store_vercel_login(&crate::vercel::StoredLogin::Token {
            token: "vcp_stored".into(),
            account: vercel_account(Some(("legacyOwner1", "acme"))),
        });
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::header(
                    "authorization",
                    "Bearer vcp_stored",
                ))
                .and(wiremock::matchers::query_param("teamId", "legacyOwner1"))
                .respond_with(wiremock::ResponseTemplate::new(404))
                .expect(1)
                .mount(&server),
        );
        let client = RemoteCacheClient {
            base_url: format!("{}/v8", server.uri()),
            ..resolve_client(Some(&vercel_config(None)), None)
                .unwrap()
                .unwrap()
        };

        let restored = REMOTE_RUNTIME.block_on(client.fetch_verified_artifact("a".repeat(64)));

        assert!(matches!(restored, Ok(None)), "{:?}", restored.err());
        REMOTE_RUNTIME.block_on(server.verify());
    }
}
