mod answers;
mod config;
mod env_policy;
mod github;
mod integrity;
mod redirect;
mod status;
mod upload;
mod vercel;

use answers::*;
use config::*;
pub use config::{
    remote_cache_requested, session_cache_account, session_task_cache_policy,
    session_task_cache_policy_from_snapshot,
};
use env_policy::*;
use github::*;
use integrity::*;
use redirect::*;
use status::*;
pub use status::{cache_status_json, print_cache_status_human, status_for_project};
pub use status::{fetch_lpm_account_status, forget_session_checks};
use upload::*;
use vercel::*;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use lpm_cli_ui::install_ui;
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

/// The largest artifact the LPM.dev Registry stores.
const REGISTRY_MAX_ARTIFACT_BYTES: u64 = 100 * 1024 * 1024;
/// The largest artifact uploaded to, or restored from, any other cache server.
const MAX_REMOTE_ARTIFACT_BYTES: u64 = 500 * 1024 * 1024;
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
    /// What the job may do with the GitHub Actions cache, for the `github`
    /// provider.
    github: Option<Arc<GithubCache>>,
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
    /// Downloads that stopped arriving midway this run.
    stalled_downloads: std::sync::atomic::AtomicU32,
    /// The cache's status, asked before the run's first upload where it can
    /// refuse uploads that the server would accept and drop.
    upload_status: tokio::sync::OnceCell<Option<FetchedRemoteStatus>>,
    uploads: UploadSlots,
}

/// The uploads a run sends a cache at once. A small artifact's upload is
/// mostly the cache storage's fixed write latency, so more of them overlap;
/// a larger one is mostly its bytes, so it takes two slots, and at most half
/// as many share the uplink and the temporary disk its artifact is built on.
struct UploadSlots {
    permits: tokio::sync::Semaphore,
    total: u32,
    halved: AtomicBool,
    /// What every upload under way may still hold queued in the operating
    /// system ([`upload::UploadProgress`]).
    queued_bytes: Arc<AtomicU64>,
}

impl Default for UploadSlots {
    fn default() -> Self {
        Self::new(UPLOAD_SLOTS)
    }
}

impl UploadSlots {
    fn new(total: u32) -> Self {
        Self {
            permits: tokio::sync::Semaphore::new(total as usize),
            total,
            halved: AtomicBool::new(false),
            queued_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Takes the slots an upload of an entry holding `stored_bytes` needs.
    async fn take(&self, stored_bytes: u64) -> tokio::sync::SemaphorePermit<'_> {
        let weight = if stored_bytes > LARGE_UPLOAD_BYTES {
            2
        } else {
            1
        };
        self.permits
            .acquire_many(weight)
            .await
            .expect("the upload slots are never closed")
    }
}

impl RequestLimits {
    fn for_cache(base_url: &str, team: Option<&str>, upload_slots: u32) -> Arc<Self> {
        REQUEST_LIMITS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((base_url.to_owned(), team.map(ToOwned::to_owned)))
            .or_insert_with(|| {
                Arc::new(Self {
                    uploads: UploadSlots::new(upload_slots),
                    ..Self::default()
                })
            })
            .clone()
    }

    /// Halves the run's uploads to this cache the first time it turns one
    /// away for uploads at once: that limit is the account's, which other
    /// runs share. The slots it takes back are those uploads give back.
    fn halve_uploads(limits: &Arc<Self>) {
        if limits.uploads.halved.swap(true, Ordering::Relaxed) {
            return;
        }
        let limits = Arc::clone(limits);
        REMOTE_RUNTIME.spawn(async move {
            let half = limits.uploads.total / 2;
            if let Ok(permits) = limits.uploads.permits.acquire_many(half).await {
                permits.forget();
            }
        });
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

pub fn client_from_config(
    lpm_config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Option<RemoteCacheClient> {
    match resolve_client(lpm_config, session) {
        Ok(client) => client,
        // A project that keeps its tasks in the GitHub Actions cache runs
        // anywhere else with the local cache alone; that isn't news each run.
        Err(reason) if reason == OUTSIDE_GITHUB_ACTIONS => None,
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
    match try_restore_inner(
        client,
        key,
        project_dir,
        None,
        output_globs,
        applies,
        validate,
    ) {
        lpm_task::cache::LocalRestore::Hit(hit) => Some(hit),
        _ => None,
    }
}

/// Restore the remote entry under `key`, enforcing per-task owned-output safety.
pub fn try_restore_for_task(
    client: &RemoteCacheClient,
    key: &str,
    project_dir: &Path,
    task_name: &str,
    output_globs: &[String],
    applies: impl FnOnce(&lpm_task::cache::CacheMeta) -> Applies,
    validate: impl FnOnce(&lpm_task::cache::CacheMeta) -> Result<bool, lpm_common::LpmError>,
) -> lpm_task::cache::LocalRestore {
    try_restore_inner(
        client,
        key,
        project_dir,
        Some(task_name),
        output_globs,
        applies,
        validate,
    )
}

fn try_restore_inner(
    client: &RemoteCacheClient,
    key: &str,
    project_dir: &Path,
    task_name: Option<&str>,
    output_globs: &[String],
    applies: impl FnOnce(&lpm_task::cache::CacheMeta) -> Applies,
    validate: impl FnOnce(&lpm_task::cache::CacheMeta) -> Result<bool, lpm_common::LpmError>,
) -> lpm_task::cache::LocalRestore {
    if client.limits.lookups_refused() || !client.github_lookups_allowed() {
        return lpm_task::cache::LocalRestore::Missing;
    }
    if client.limits.lookups_paused() {
        client.skipping_while_busy(LimitedRequest::Lookup);
        return lpm_task::cache::LocalRestore::Missing;
    }
    match client.restore_with_task(key, project_dir, task_name, output_globs, applies, validate) {
        Ok(outcome) => outcome,
        Err(reason) => {
            warn_once(&reason);
            lpm_task::cache::LocalRestore::Missing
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
    try_store_with_declared_secrets(
        client,
        published,
        stdout,
        stderr,
        duration_ms,
        env_vars,
        inherited_env,
        &std::collections::HashSet::new(),
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "remote cache upload policy checks env vars, inherited env, declared secrets, and logs"
)]
pub fn try_store_with_declared_secrets(
    client: &RemoteCacheClient,
    published: lpm_task::cache::PublishedCacheEntry,
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
    env_vars: &HashMap<String, String>,
    inherited_env: &HashMap<std::ffi::OsString, std::ffi::OsString>,
    declared_secrets: &std::collections::HashSet<String>,
) {
    if client.read_only || client.limits.uploads_refused() {
        return;
    }
    // A lookup's pause skips uploads too, so its notice alone wouldn't say so.
    if client.limits.uploads_paused() {
        client.skipping_while_busy(LimitedRequest::Upload);
        return;
    }

    if let Some(reason) = upload_block_reason_with_secrets(
        &client.env_policy,
        env_vars,
        inherited_env,
        declared_secrets,
        stdout,
        stderr,
    ) {
        warn_once(&reason);
        return;
    }

    client.upload_in_background(published, duration_ms);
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

    #[cfg(test)]
    fn restore(
        &self,
        key: &str,
        project_dir: &Path,
        output_globs: &[String],
        applies: impl FnOnce(&lpm_task::cache::CacheMeta) -> Applies,
        validate: impl FnOnce(&lpm_task::cache::CacheMeta) -> Result<bool, lpm_common::LpmError>,
    ) -> Result<Option<lpm_task::cache::CacheHit>, String> {
        match self.restore_with_task(key, project_dir, None, output_globs, applies, validate)? {
            lpm_task::cache::LocalRestore::Hit(hit) => Ok(Some(hit)),
            _ => Ok(None),
        }
    }

    fn restore_with_task(
        &self,
        key: &str,
        project_dir: &Path,
        task_name: Option<&str>,
        output_globs: &[String],
        applies: impl FnOnce(&lpm_task::cache::CacheMeta) -> Applies,
        validate: impl FnOnce(&lpm_task::cache::CacheMeta) -> Result<bool, lpm_common::LpmError>,
    ) -> Result<lpm_task::cache::LocalRestore, String> {
        let Some(artifact) = block_on_remote(self.clone().fetch_verified_artifact(key.to_owned()))?
        else {
            return Ok(lpm_task::cache::LocalRestore::Missing);
        };
        let file = artifact
            .as_file()
            .try_clone()
            .map_err(|e| format!("failed to retain verified remote cache artifact: {e}"))?;
        let mut keep = false;
        let outcome = if let Some(name) = task_name {
            lpm_task::cache::restore_remote_artifact_for_task_if(
                key,
                file,
                project_dir,
                name,
                output_globs,
                |meta| {
                    let applies = applies(meta);
                    keep = applies == Applies::NotNow;
                    applies == Applies::Yes
                },
                validate,
            )
            .map_err(|e| format!("remote cache artifact could not be restored: {e}"))?
        } else {
            match lpm_task::cache::restore_remote_artifact_from_file_if(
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
            .map_err(|e| format!("remote cache artifact could not be restored: {e}"))?
            {
                Some(hit) => lpm_task::cache::LocalRestore::Hit(hit),
                None => lpm_task::cache::LocalRestore::Declined,
            }
        };
        if matches!(outcome, lpm_task::cache::LocalRestore::Hit(_)) || keep {
            fill_local_cache_in_background(key.to_owned(), artifact);
        }
        Ok(outcome)
    }

    /// Looks the artifact up and downloads it to a private temporary file,
    /// which it returns only once the content hash, and the signature when a
    /// key is configured, pass.
    async fn fetch_verified_artifact(
        self,
        key: String,
    ) -> Result<Option<tempfile::NamedTempFile>, String> {
        let key = key.as_str();
        if self.provider == RemoteCacheProvider::Github {
            return self.fetch_github_artifact(key).await;
        }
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
        let response = match response.status() {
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
        self.verified_download(response, advertised_sha, tag).await
    }

    /// Downloads the artifact in `response` to a private temporary file,
    /// which it returns only once the content hash its upload recorded, and
    /// the signature when a key is configured, pass.
    async fn verified_download(
        &self,
        mut response: reqwest::Response,
        advertised_sha: Option<String>,
        tag: Option<String>,
    ) -> Result<Option<tempfile::NamedTempFile>, String> {
        if let Some(length) = response.content_length()
            && length > self.max_artifact_bytes
        {
            return Err(oversized_download(self.max_artifact_bytes));
        }

        let mut temp = tempfile::NamedTempFile::new()
            .map_err(|e| format!("failed to create remote cache temp file: {e}"))?;
        let digests = match copy_response_to_temp(
            &mut response,
            &mut temp,
            self.signature_key.as_deref(),
            self.max_artifact_bytes,
            self.idle_timeout,
        )
        .await
        {
            Ok(digests) => digests,
            // One artifact that stops arriving is a miss; a second means
            // storage would cost every later hit the same wait.
            Err(reason)
                if reason.starts_with(DOWNLOAD_STALLED)
                    && self
                        .limits
                        .stalled_downloads
                        .fetch_add(1, Ordering::Relaxed)
                        >= 1 =>
            {
                self.limits.stop_lookups();
                return Err(format!(
                    "{reason}; skipping remote cache lookups for the rest of this run"
                ));
            }
            Err(reason) => return Err(reason),
        };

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
            let limits = Arc::clone(&client.limits);
            let _slots = limits.uploads.take(published.stored_bytes()).await;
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
        // Uploads may have stopped or paused while the artifact was built.
        if self.limits.uploads_refused() {
            return Ok(());
        }
        if self.limits.uploads_paused() {
            self.skipping_while_busy(LimitedRequest::Upload);
            return Ok(());
        }
        if self.provider == RemoteCacheProvider::Github {
            return self
                .upload_github_artifact(&key, artifact.path(), artifact_len, &digests)
                .await;
        }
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
        let upload = ArtifactUpload {
            file: artifact,
            len: artifact_len,
            digests,
            duration_ms,
        };
        let mut retried = false;
        loop {
            let response = self
                .send_authenticated(Some(LimitedRequest::Upload), &refused, |bearer: String| {
                    let request = upload_request(
                        client,
                        &url,
                        bearer,
                        &upload,
                        &self.limits.uploads.queued_bytes,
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
                RequestLimits::halve_uploads(&self.limits);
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
            Some(status) if status.credential_read_only => {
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

const MISSING_CONTENT_HASH: &str =
    "remote cache artifact is missing a content hash; treating it as a miss";
const MISSING_SIGNATURE_TAG: &str =
    "remote cache artifact is missing a signature tag; treating it as a miss";

fn no_answer(context: &str, idle: Duration) -> RemoteCacheRequestError {
    RemoteCacheRequestError::Unreachable(format!("{context}: no answer for {}", format_wait(idle)))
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

/// Asks for an artifact as it was stored. It's already zstd-compressed, and a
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
    upload_client_settings(lpm_http::client_builder())
        .build()
        .map_err(|e| format!("failed to initialize remote cache HTTP client: {e}"))
}

/// The settings of the client that uploads artifacts and reads the cache's
/// status. HTTP/1.1 gives each upload running at once a connection of its
/// own: over one HTTP/2 connection they share a single TCP connection's
/// congestion window, and four 30 MiB uploads to lpm.dev took a fifth longer.
fn upload_client_settings(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .connect_timeout(REMOTE_CACHE_CONNECT_TIMEOUT)
        .http1_only()
}

fn lookup_client() -> Result<&'static Client, String> {
    LOOKUP_CLIENT.as_ref().map_err(Clone::clone)
}

fn http_client() -> Result<&'static Client, String> {
    HTTP_CLIENT.as_ref().map_err(Clone::clone)
}

/// How many small artifacts a run uploads to a cache at once
/// ([`UploadSlots`]). LPM.dev takes eight at once from an account with one
/// or two seats, which is why a refusal halves them.
const UPLOAD_SLOTS: u32 = 8;
/// Vercel limits an owner's artifact requests a minute, so more at once
/// only reaches that limit sooner.
const VERCEL_UPLOAD_SLOTS: u32 = 4;
/// An entry over this size uploads two slots' worth: eight artifacts this
/// size leave a 1.4 Mbit/s uplink within LPM.dev's transfer deadline.
const LARGE_UPLOAD_BYTES: u64 = 256 * 1024;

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
pub fn finish_background_work(json: bool) -> lpm_common::BoxFuture<'static, ()> {
    Box::pin(async move {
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
    })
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
mod tests;
