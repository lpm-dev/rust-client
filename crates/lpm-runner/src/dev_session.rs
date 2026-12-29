use crate::ports::{self, ProcessIdentity};
use lpm_common::{LocalTarget, LpmError, LpmRoot};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const MAX_SESSION_RECORDS: usize = 1024;
/// A record still moved aside after this long was left by a prune that
/// never finished, not one in progress.
const PRUNE_RECOVERY_AGE: std::time::Duration = std::time::Duration::from_secs(60);
/// Held across every prune of one folder, so two scans never interleave
/// their moves and put-backs of one record.
const PRUNE_LOCK_NAME: &str = ".prune.lock";
/// A running launch refreshes its record's modification time every 15
/// seconds. One from another machine or PID namespace left unrefreshed this
/// long ran in a container or on a machine that is gone; a live one that
/// was wrongly pruned is written again by its own launch.
const FOREIGN_RECORD_EXPIRY: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// How long a record an older CLI of another platform wrote stands here:
/// such a CLI never refreshes it, so its age is its launch's, and nothing
/// else would retire a dead one.
const OLDER_FOREIGN_RECORD_EXPIRY: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);
/// A staged record still unpublished after this long was left by a launch
/// that stopped between staging and publishing.
const STAGED_RECORD_EXPIRY: std::time::Duration = std::time::Duration::from_secs(10 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Live `lpm dev` endpoint record used by standalone tunnel discovery.
pub struct ActiveDevSession {
    /// LPM process that owns the session record.
    pub lpm_pid: u32,
    /// Child process that owns the listener when known.
    pub owner_pid: Option<u32>,
    /// Canonical project directory.
    pub project_dir: PathBuf,
    /// Primary service name for a multi-service session.
    pub service: Option<String>,
    /// Verified child endpoint.
    pub target: LocalTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", from = "RawPersistedDevSession")]
struct PersistedDevSession {
    #[serde(flatten)]
    session: ActiveDevSession,
    lpm_identity: Option<ProcessIdentity>,
    owner_identity: Option<ProcessIdentity>,
    https_active: bool,
    /// The machine and process namespace that published the record. Absent
    /// from records of older CLIs and where it can't be determined.
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    /// Absent from records of older CLIs. A newer CLI's launch details that
    /// this one can't read leave the endpoint itself readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    launch: Option<DevSessionLaunch>,
    /// Launch details were there but this CLI couldn't read them, so the
    /// record is a newer CLI's, never one from before launch details.
    #[serde(skip)]
    unreadable_launch: bool,
    /// Raw `launch.script` was present and non-null even if lenient
    /// deserialization could not decode it as a string.
    #[serde(skip)]
    has_non_null_script: bool,
    /// Raw `launch.noPrimary` was present and not `false`/`null` even if
    /// lenient deserialization could not decode it as a boolean.
    #[serde(skip)]
    has_non_false_no_primary: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPersistedDevSession {
    #[serde(flatten)]
    session: ActiveDevSession,
    #[serde(default)]
    lpm_identity: Option<ProcessIdentity>,
    #[serde(default)]
    owner_identity: Option<ProcessIdentity>,
    #[serde(default)]
    https_active: bool,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    launch: Option<serde_json::Value>,
}

impl From<RawPersistedDevSession> for PersistedDevSession {
    fn from(raw: RawPersistedDevSession) -> Self {
        let present = raw.launch.as_ref().is_some_and(|launch| !launch.is_null());
        let has_non_null_script = raw
            .launch
            .as_ref()
            .and_then(|launch| launch.get("script"))
            .is_some_and(|script| !script.is_null());
        let has_non_false_no_primary = raw
            .launch
            .as_ref()
            .and_then(|launch| launch.get("noPrimary"))
            .is_some_and(|v| !v.is_null() && v.as_bool() != Some(false));
        let launch = raw
            .launch
            .and_then(|launch| serde_json::from_value::<DevSessionLaunch>(launch).ok());
        Self {
            session: raw.session,
            lpm_identity: raw.lpm_identity,
            owner_identity: raw.owner_identity,
            https_active: raw.https_active,
            host: raw.host,
            unreadable_launch: present && launch.is_none(),
            has_non_null_script,
            has_non_false_no_primary,
            launch,
        }
    }
}

fn deserialize_lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

/// A tunnel in a shape this CLI can't read is still a tunnel, of unknown
/// domain and access: only `null` or no value means none, so a viewer
/// never hides that a session is reachable from outside.
fn deserialize_tunnel<'de, D>(deserializer: D) -> Result<Option<TunnelExposure>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_value(value).unwrap_or(
        TunnelExposure {
            domain: None,
            access: TunnelAccess::Unknown,
        },
    )))
}

fn deserialize_lenient_or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    Ok(deserialize_lenient(deserializer)?.unwrap_or_default())
}

/// Random identifier of one `lpm dev` launch, shared by every record it publishes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DevSessionId(String);

impl DevSessionId {
    const LEN: usize = 32;

    /// A fresh identifier from 128 random bits.
    pub fn generate() -> Self {
        Self(format!("{:032x}", rand::random::<u128>()))
    }

    /// The identifier as 32 lowercase hexadecimal digits.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for DevSessionId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() == Self::LEN
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            Ok(Self(value))
        } else {
            Err("a dev session ID is 32 lowercase hexadecimal digits".to_string())
        }
    }
}

impl From<DevSessionId> for String {
    fn from(id: DevSessionId) -> Self {
        id.0
    }
}

impl std::fmt::Display for DevSessionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What one `lpm dev` launch publishes about itself beside its endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevSessionLaunch {
    /// The launch this record belongs to.
    pub session_id: DevSessionId,
    /// Increases each time the launch publishes a new endpoint record, so a
    /// viewer can tell a republished endpoint from the one it showed.
    /// Service-only refreshes via [`DevSessionLease::with_services`] preserve
    /// the current generation.
    pub generation: u64,
    // Each detail below reads on its own: one that a newer CLI shaped
    // differently drops only itself, never the ID or the other details.
    /// When the launch started, in milliseconds since the Unix epoch.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub started_at_ms: Option<u64>,
    /// When the launch last confirmed the server ready, in milliseconds
    /// since the Unix epoch.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub ready_at_ms: Option<u64>,
    /// What the readiness confirmation was based on.
    #[serde(default, deserialize_with = "deserialize_lenient_or_default")]
    pub readiness: ReadinessEvidence,
    /// The browser-facing local URL, which differs from the endpoint when
    /// LPM terminates HTTPS or serves the network itself.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub preview: Option<PreviewUrl>,
    /// `*.localhost` names the LPM proxy routes to this endpoint.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_lenient_list"
    )]
    pub proxy_hosts: Vec<String>,
    /// Local network access LPM serves for the launch (`--network`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub network: Option<NetworkExposure>,
    /// The relay tunnel that forwards to the endpoint, once the relay
    /// confirmed it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_tunnel"
    )]
    pub tunnel: Option<TunnelExposure>,
    /// The environment the launch loaded, such as `development`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub environment: Option<String>,
    /// The checkout's task cache policy as the launch resolved it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub task_cache: Option<TaskCachePolicy>,
    /// The script or task name that started the server when published passively
    /// from `lpm run` or a script shortcut.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub script: Option<String>,
    /// All service endpoints published by a multi-service `lpm dev` launch.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_lenient_vec"
    )]
    pub services: Vec<DevServiceEndpoint>,
    /// True when a multi-service `lpm dev` launch has no primary service;
    /// excluded from standalone `lpm tunnel` auto-selection while remaining
    /// visible to `lpm sessions list` and `lpm sessions wait --service`.
    #[serde(
        default,
        skip_serializing_if = "is_false",
        deserialize_with = "deserialize_lenient_bool"
    )]
    pub no_primary: bool,
    /// Canonical worktree/checkout scope root captured at launch time so a
    /// deleted nested worktree never leaks into its enclosing repository if
    /// a tool later recreates a subfolder at the old path.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub worktree_root: Option<PathBuf>,
    /// Typed launch flags captured so detached menu relaunch reproduces the
    /// original security and runtime posture.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub relaunch_flags: Option<DevRelaunchFlags>,
    /// Validated basename of the detached relaunch log file under
    /// `<LPM_HOME>/sessions/logs/`, populated only for menu-bar-launched
    /// sessions.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub log_file: Option<String>,
}

pub use lpm_common::child_env::LPM_SESSION_LOG_FILE_ENV as SESSION_LOG_FILE_ENV;

/// Returns whether `name` is a safe single-component relaunch log basename
/// (`relaunch-<alnum|-|_>.log`, up to 64 ASCII bytes).
pub fn is_safe_session_log_filename(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("relaunch-")
        .and_then(|rest| rest.strip_suffix(".log"))
    else {
        return false;
    };
    !stem.is_empty()
        && name.len() <= 64
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn current_session_log_file() -> Option<String> {
    std::env::var(SESSION_LOG_FILE_ENV)
        .ok()
        .filter(|name| is_safe_session_log_filename(name))
}

fn deserialize_lenient_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(deserialize_lenient::<D, bool>(deserializer)?.unwrap_or(false))
}

#[inline]
const fn is_false(value: &bool) -> bool {
    !*value
}

const fn default_http_scheme() -> lpm_common::LocalScheme {
    lpm_common::LocalScheme::Http
}

fn default_localhost() -> String {
    "localhost".to_string()
}

fn default_base_path() -> String {
    "/".to_string()
}

/// One service endpoint published by a multi-service `lpm dev` launch.
///
/// Stores structured endpoint parts rather than a raw URL string so viewers
/// rebuild and validate URLs the same way as [`PreviewUrl`], plus process
/// ownership so observers verify live listener readiness independently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevServiceEndpoint {
    pub name: String,
    #[serde(default = "default_http_scheme")]
    pub scheme: lpm_common::LocalScheme,
    #[serde(default = "default_localhost")]
    pub host: String,
    pub port: u16,
    #[serde(default = "default_base_path")]
    pub base_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_identity: Option<ProcessIdentity>,
    pub ready: bool,
    pub primary: bool,
}

fn deserialize_lenient_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(deserialize_lenient(deserializer)?.unwrap_or_default())
}

fn deserialize_lenient_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let Some(items) = deserialize_lenient::<D, Vec<serde_json::Value>>(deserializer)? else {
        return Ok(Vec::new());
    };
    Ok(items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<T>(item).ok())
        .collect())
}

/// What a launch's readiness confirmation was based on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessEvidence {
    /// The server's own process opened its listener.
    Listener,
    /// A configured `readyUrl` or `readyPort` check passed.
    ReadinessCheck,
    /// Evidence a newer CLI recorded that this one doesn't know.
    #[default]
    #[serde(other)]
    Unknown,
}

/// A browser-facing local URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewUrl {
    pub scheme: lpm_common::LocalScheme,
    /// The host the launch shows, `localhost` unless `--host` named another.
    pub host: String,
    pub port: u16,
    #[serde(default = "root_base_path")]
    pub base_path: String,
    /// The loopback address the frontend listens on, which tells its
    /// listener from another process's on the same port in the other family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<std::net::IpAddr>,
    /// Whether the frontend may listen on either loopback family.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_loopback_family: bool,
}

fn root_base_path() -> String {
    "/".to_string()
}

/// Local network access a launch serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkExposure {
    pub scheme: lpm_common::LocalScheme,
    pub port: u16,
}

/// A relay tunnel that forwards to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelExposure {
    /// The public domain, without scheme or credentials. `None` when a
    /// newer CLI recorded one this CLI can't read: the tunnel still forwards.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub domain: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lenient_or_default")]
    pub access: TunnelAccess,
}

/// Who can reach a tunnel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelAccess {
    /// Requests must carry the tunnel's access token.
    Protected,
    /// Anyone with the URL.
    Public,
    /// An access mode a newer CLI recorded. The tunnel still forwards, so
    /// viewers must keep showing it.
    #[default]
    #[serde(other)]
    Unknown,
}

/// A checkout's task cache policy, without credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskCachePolicy {
    /// Whether any `lpm.json` task caches its outputs.
    pub cacheable_tasks: bool,
    pub remote: RemoteTaskCachePolicy,
}

/// Whether and how `lpm run` would use a remote task cache in the checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RemoteTaskCachePolicy {
    /// No remote cache is configured.
    Off,
    /// Tasks read from and, unless `read_only`, write to a remote cache.
    Remote {
        provider: String,
        /// A digest of the cache server, team and credential source: the key
        /// `lpm cache status` files its check under. It holds no secret.
        account: String,
        read_only: bool,
    },
    /// A remote cache is configured, but the project's personal overrides
    /// keep its task output on this computer.
    LocalOnly { provider: String },
    /// The remote cache configuration could not be resolved.
    Invalid,
    /// A mode a newer CLI recorded that this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// One `lpm dev` launch: the identity every record it publishes carries.
#[derive(Debug)]
pub struct DevLaunchIdentity {
    id: DevSessionId,
    started_at_ms: u64,
    generation: std::sync::atomic::AtomicU64,
}

impl DevLaunchIdentity {
    /// Start identifying a new launch.
    pub fn new() -> Self {
        Self::new_with_start(unix_time_ms())
    }

    /// Start identifying a new launch whose child process began at `started_at_ms`.
    pub(crate) fn new_with_start(started_at_ms: u64) -> Self {
        Self {
            id: DevSessionId::generate(),
            started_at_ms,
            generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The launch's identifier.
    #[inline]
    pub fn id(&self) -> &DevSessionId {
        &self.id
    }

    /// When the launch started, in milliseconds since the Unix epoch.
    #[inline]
    pub fn started_at_ms(&self) -> u64 {
        self.started_at_ms
    }

    /// Launch details for the next publication, confirmed ready now.
    pub fn next(&self, details: DevLaunchDetails) -> DevSessionLaunch {
        let generation = self
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        DevSessionLaunch {
            session_id: self.id.clone(),
            generation,
            started_at_ms: Some(self.started_at_ms),
            ready_at_ms: Some(
                details
                    .ready_at
                    .map_or_else(unix_time_ms, |at| ms_since_epoch(at).min(unix_time_ms())),
            ),
            readiness: details.readiness,
            preview: details.preview,
            proxy_hosts: details.proxy_hosts,
            network: details.network,
            tunnel: details.tunnel,
            environment: details.environment,
            task_cache: details.task_cache,
            script: details.script,
            services: details.services,
            no_primary: details.no_primary,
            worktree_root: None,
            relaunch_flags: details.relaunch_flags,
            log_file: current_session_log_file(),
        }
    }
}

impl DevLaunchIdentity {
    /// `previous` with another tunnel, as the next publication. The server
    /// did not become ready again, so its readiness time stays.
    pub fn with_tunnel(
        &self,
        previous: &DevSessionLaunch,
        tunnel: Option<TunnelExposure>,
    ) -> DevSessionLaunch {
        let generation = self
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        DevSessionLaunch {
            generation,
            tunnel,
            ..previous.clone()
        }
    }

    /// `previous` with an updated service endpoint list, preserving
    /// `generation` so a secondary-service restart never invalidates tunnels
    /// or open handles pinned to the untouched primary endpoint.
    pub fn with_services(
        &self,
        previous: &DevSessionLaunch,
        services: Vec<DevServiceEndpoint>,
    ) -> DevSessionLaunch {
        DevSessionLaunch {
            services,
            ..previous.clone()
        }
    }
}

impl Default for DevLaunchIdentity {
    fn default() -> Self {
        Self::new()
    }
}

/// What a launch publishes beside its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevLaunchDetails {
    pub readiness: ReadinessEvidence,
    /// When readiness was confirmed, if earlier than the publication.
    pub ready_at: Option<std::time::SystemTime>,
    pub preview: Option<PreviewUrl>,
    pub proxy_hosts: Vec<String>,
    pub network: Option<NetworkExposure>,
    pub tunnel: Option<TunnelExposure>,
    pub environment: Option<String>,
    pub task_cache: Option<TaskCachePolicy>,
    pub script: Option<String>,
    pub services: Vec<DevServiceEndpoint>,
    pub no_primary: bool,
    pub relaunch_flags: Option<DevRelaunchFlags>,
}

impl DevLaunchDetails {
    /// Details with only the readiness evidence set.
    pub fn new(readiness: ReadinessEvidence) -> Self {
        Self {
            readiness,
            ready_at: None,
            preview: None,
            proxy_hosts: Vec::new(),
            network: None,
            tunnel: None,
            environment: None,
            task_cache: None,
            script: None,
            services: Vec::new(),
            no_primary: false,
            relaunch_flags: None,
        }
    }
}

/// Canonical checkout/worktree root that scopes `--worktree` session matching.
///
/// Prefers the nearest ancestor containing `.git` (stopping at both main
/// checkouts and linked worktrees, including worktrees nested inside a repo)
/// without crossing the user's home directory boundary; falls back to an
/// enclosing workspace root or nearest project root (`lpm.json`/`package.json`)
/// if non-git, or the canonicalized directory itself.
///
/// If `dir` no longer exists on disk (e.g. a deleted nested worktree), never
/// walks up into an enclosing repository.
pub fn worktree_scope_root(dir: &Path) -> PathBuf {
    const MAX_ANCESTORS: usize = 64;

    let canonical = match std::fs::canonicalize(dir) {
        Ok(path) => path,
        Err(_) => return dir.to_path_buf(),
    };
    let home = lpm_common::npm_home_dir().map(|h| std::fs::canonicalize(&h).unwrap_or(h));

    for ancestor in canonical.ancestors().take(MAX_ANCESTORS) {
        if let Some(ref home_dir) = home
            && ancestor == home_dir.as_path()
            && canonical != *home_dir
        {
            break;
        }
        if std::fs::symlink_metadata(ancestor.join(".git")).is_ok() {
            return ancestor.to_path_buf();
        }
    }

    if let Ok(Some(ws_root)) = lpm_workspace::find_workspace_root(&canonical) {
        let ws_canon = std::fs::canonicalize(&ws_root).unwrap_or(ws_root);
        let crosses_home = home.as_ref().is_some_and(|home_dir| {
            canonical.starts_with(home_dir)
                && canonical != *home_dir
                && (ws_canon == *home_dir || !ws_canon.starts_with(home_dir))
        });
        if !crosses_home && canonical.starts_with(&ws_canon) {
            return ws_canon;
        }
    }

    for ancestor in canonical.ancestors().take(MAX_ANCESTORS) {
        if let Some(ref home_dir) = home
            && ancestor == home_dir.as_path()
            && canonical != *home_dir
        {
            break;
        }
        if ancestor.join("lpm.json").is_file() || ancestor.join("package.json").is_file() {
            return ancestor.to_path_buf();
        }
    }

    canonical
}

/// The endpoint a session record publishes.
#[derive(Debug, Clone)]
pub struct DevSessionEndpoint<'a> {
    pub project_dir: &'a Path,
    pub target: LocalTarget,
    pub owner_pid: Option<u32>,
    pub owner_identity: Option<ProcessIdentity>,
    pub service: Option<String>,
    pub https_active: bool,
}

/// Where a record was published, as far as this process can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordOrigin {
    /// This machine and PID namespace, where its process IDs name processes.
    Here,
    /// Another machine or PID namespace sharing this LPM home, where its
    /// process IDs mean nothing: marked so, or written by another platform's
    /// CLI from before markers.
    Elsewhere,
    /// Marked, while this process can't read its own marker to compare.
    Unknown,
}

impl PersistedDevSession {
    fn is_passive_script(&self) -> bool {
        self.has_non_null_script
            || self
                .launch
                .as_ref()
                .and_then(|launch| launch.script.as_deref())
                .is_some()
    }

    fn is_no_primary(&self) -> bool {
        self.has_non_false_no_primary
            || self.launch.as_ref().is_some_and(|launch| launch.no_primary)
    }

    fn origin(&self) -> RecordOrigin {
        self.origin_seen_from(host_marker())
    }

    fn origin_seen_from(&self, ours: Option<&str>) -> RecordOrigin {
        match (self.host.as_deref(), ours) {
            (Some(host), Some(ours)) if host == ours => RecordOrigin::Here,
            (Some(_), Some(_)) => RecordOrigin::Elsewhere,
            (Some(_), None) => RecordOrigin::Unknown,
            (None, _)
                if [self.lpm_identity.as_ref(), self.owner_identity.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(ProcessIdentity::recorded_on_another_platform) =>
            {
                RecordOrigin::Elsewhere
            }
            (None, _) => RecordOrigin::Here,
        }
    }
}

/// How long stopped sessions remain visible in the Inactive sessions list (1 hour).
pub const RECENT_SESSION_RETENTION_MS: u64 = 60 * 60 * 1000;
const MAX_RECENT_SESSIONS: usize = 50;
const MAX_RECENT_FILE_BYTES: u64 = 256 * 1024;
const RECENT_SESSIONS_FILE: &str = ".recent.jsonl";
const RECENT_LOCK_NAME: &str = ".recent.lock";
const RECENT_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Typed launch flags preserved so detached menu relaunch reproduces the
/// original `lpm dev` security and runtime posture without opening unexpected
/// tunnels or running unfiltered services.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevRelaunchFlags {
    /// Resolved tunnel state when the session ran (config or explicit flag).
    #[serde(default, skip_serializing_if = "is_false")]
    pub tunnel: bool,
    /// True only when the user explicitly passed `--tunnel` or `--domain`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tunnel_explicit: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tunnel_auth: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub https: bool,
    /// True only when the user explicitly passed `--https`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub https_explicit: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_https: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub network: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub scrub_env: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_install: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_verify_deps: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_env_check: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_inspect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_domain: Option<String>,
    /// Explicitly requested `--env <mode>` value, distinct from resolved `"default"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_environment: Option<String>,
    /// True when the user passed custom script pass-through arguments after `--`
    /// that are not persisted on disk for safety.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_extra_args: bool,
    /// Non-minimal `PATH` from the original launch environment so detached
    /// relaunch uses the same toolchain (nvm, n, fnm, mise, Homebrew).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_services: Vec<String>,
}

const MAX_CAPTURED_LAUNCH_PATH_BYTES: usize = 4096;

/// Captures the current process's `PATH` when it carries user/toolchain entries
/// beyond the bare macOS launchd system path and contains no control characters.
pub fn capture_launch_path() -> Option<String> {
    let raw = std::env::var("PATH").ok()?;
    if raw.is_empty()
        || raw.len() > MAX_CAPTURED_LAUNCH_PATH_BYTES
        || raw.chars().any(char::is_control)
    {
        return None;
    }
    let minimal = raw
        .split(':')
        .filter(|s| !s.is_empty() && s.starts_with('/'))
        .all(|entry| matches!(entry, "/usr/bin" | "/bin" | "/usr/sbin" | "/sbin"));
    if minimal { None } else { Some(raw) }
}

impl DevRelaunchFlags {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Structured, validated intent for restarting a recently stopped session.
/// Never stores arbitrary shell commands.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelaunchSpec {
    Dev {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        services: Vec<String>,
        #[serde(default, skip_serializing_if = "DevRelaunchFlags::is_default")]
        flags: DevRelaunchFlags,
    },
    RunScript {
        script: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        scrub_env: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        no_env_check: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        no_verify_deps: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        has_extra_args: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        launch_path: Option<String>,
    },
}

impl RelaunchSpec {
    /// Stable deduplication key within a single `project_dir`.
    pub fn dedup_key(&self) -> (bool, Option<&str>) {
        match self {
            Self::Dev { .. } => (false, None),
            Self::RunScript { script, .. } => (true, Some(script.as_str())),
        }
    }

    pub fn script(&self) -> Option<&str> {
        match self {
            Self::Dev { .. } => None,
            Self::RunScript { script, .. } => Some(script.as_str()),
        }
    }

    pub fn environment(&self) -> Option<&str> {
        match self {
            Self::Dev { environment, .. } | Self::RunScript { environment, .. } => {
                environment.as_deref()
            }
        }
    }

    /// True when the original launch can be faithfully reproduced from the menu
    /// without dropping custom pass-through arguments.
    pub fn can_relaunch(&self) -> bool {
        match self {
            Self::Dev { flags, .. } => !flags.has_extra_args,
            Self::RunScript { has_extra_args, .. } => !has_extra_args,
        }
    }

    /// Captured `PATH` from the original launch environment, if recorded.
    pub fn launch_path(&self) -> Option<&str> {
        match self {
            Self::Dev { flags, .. } => flags.launch_path.as_deref(),
            Self::RunScript { launch_path, .. } => launch_path.as_deref(),
        }
    }
}

/// One recently stopped `lpm dev` or passive `lpm run` session persisted for
/// the Inactive sessions list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentDevSession {
    pub project_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<PathBuf>,
    pub relaunch: RelaunchSpec,
    pub stopped_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<String>,
}

/// RAII lease that removes its active-session record when dropped.
pub struct DevSessionLease {
    path: PathBuf,
    record: PersistedDevSession,
    record_bytes: Vec<u8>,
    exit_code: Option<i32>,
    record_recent: bool,
}

/// Prepared active-session record that is not discoverable until committed.
pub struct PreparedDevSession {
    path: PathBuf,
    staged_path: PathBuf,
    record: PersistedDevSession,
    record_bytes: Vec<u8>,
    previous_record_bytes: Option<Vec<u8>>,
}

/// Published session update that restores the previous record unless finalized.
pub struct PublishedDevSession {
    lease: Option<DevSessionLease>,
    previous_record_bytes: Option<Vec<u8>>,
    finalized: bool,
}

impl DevSessionLease {
    /// Persist an active endpoint under the current LPM data root.
    pub fn register(
        endpoint: DevSessionEndpoint<'_>,
        launch: Option<DevSessionLaunch>,
    ) -> Result<Self, LpmError> {
        PreparedDevSession::prepare(endpoint, launch)?.commit()
    }

    /// The launch details the record currently publishes.
    #[inline]
    pub fn launch(&self) -> Option<&DevSessionLaunch> {
        self.record.launch.as_ref()
    }

    /// Records the process exit code so dropping this lease persists it into
    /// recent inactive-session history.
    pub fn set_exit_code(&mut self, exit_code: Option<i32>) {
        self.exit_code = exit_code;
    }

    /// Prevents dropping this lease from recording a stopped-session entry
    /// (used when replacing a lease mid-session or rolling back).
    pub fn suppress_recent_history(&mut self) {
        self.record_recent = false;
    }

    /// Captures the directory and recent-history template for this lease so an
    /// observer withdrawing a live wrapper's listener can defer recording until
    /// the wrapper process actually exits.
    pub(crate) fn deferred_recent_snapshot(&self) -> Option<(PathBuf, RecentDevSession)> {
        let directory = self.path.parent()?.to_path_buf();
        let entry = recent_session_from_persisted(&self.record, 0, None)?;
        Some((directory, entry))
    }

    /// Keeps the record current: writes it again if it is gone or holds
    /// other bytes (an older CLI's discovery can delete a live record, and a
    /// prune that raced a republish can put back an earlier one), and
    /// otherwise refreshes its modification time, which tells scans on
    /// other hosts sharing this LPM home that the launch still runs.
    /// Returns whether it rewrote the record.
    pub fn refresh(&self) -> Result<bool, LpmError> {
        match read_record_bytes(&self.path) {
            Ok(current) if current == self.record_bytes => {
                touch(&self.path)?;
                Ok(false)
            }
            Err(lpm_common::BoundedReadError::Io { source, .. }) => Err(LpmError::Io(source)),
            Ok(_) | Err(_) => {
                restore_session_record(&self.path, Some(&self.record_bytes))?;
                Ok(true)
            }
        }
    }

    /// Atomically replace the record's launch details, keeping its endpoint.
    /// On failure the previously published record is in place again.
    pub fn republish(&mut self, launch: DevSessionLaunch) -> Result<(), LpmError> {
        self.republish_with_directory_sync(launch, sync_directory)
    }

    fn republish_with_directory_sync(
        &mut self,
        mut launch: DevSessionLaunch,
        sync_directory: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(), LpmError> {
        launch.log_file = launch
            .log_file
            .filter(|name| is_safe_session_log_filename(name))
            .or_else(|| {
                self.record
                    .launch
                    .as_ref()
                    .and_then(|prev| prev.log_file.clone())
                    .filter(|name| is_safe_session_log_filename(name))
            })
            .or_else(current_session_log_file);
        let mut record = self.record.clone();
        record.launch = Some(launch);
        let bytes = serde_json::to_vec(&record)?;
        let directory = self
            .path
            .parent()
            .ok_or_else(|| LpmError::Internal("dev session record has no directory".into()))?;
        write_private_record(&self.path, &bytes)?;
        if let Err(error) = sync_directory(directory) {
            return Err(
                match restore_session_record(&self.path, Some(&self.record_bytes)) {
                    Ok(()) => LpmError::Io(error),
                    Err(restore_error) => LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!(
                            "republish dev session: {error}; restoring the previous record also failed: {restore_error}"
                        ),
                    )),
                },
            );
        }
        self.record = record;
        self.record_bytes = bytes;
        Ok(())
    }
}

fn staged_record_path(directory: &Path, path: &Path) -> PathBuf {
    directory.join(format!(
        ".{}-{:032x}.next",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("session"),
        rand::random::<u128>()
    ))
}

/// The LPM home a launch publishes into for as long as it runs: the folder
/// `root` names now, so a link retargeted later never moves the launch's
/// records into another home. Windows would answer with a verbatim path,
/// and its homes are rarely reached through links.
pub fn resolved_home(root: &LpmRoot) -> LpmRoot {
    #[cfg(unix)]
    {
        LpmRoot::from_dir(root.identity())
    }
    #[cfg(not(unix))]
    {
        root.clone()
    }
}

impl PreparedDevSession {
    /// Serialize and durably stage a session record without publishing it.
    pub fn prepare(
        endpoint: DevSessionEndpoint<'_>,
        launch: Option<DevSessionLaunch>,
    ) -> Result<Self, LpmError> {
        let root = resolved_home(&LpmRoot::from_env()?);
        Self::prepare_in(&root, endpoint, launch)
    }

    /// Like [`prepare`](Self::prepare), in `root`, which a launch resolves
    /// once with [`resolved_home`] for all its publications.
    pub fn prepare_in(
        root: &LpmRoot,
        endpoint: DevSessionEndpoint<'_>,
        mut launch: Option<DevSessionLaunch>,
    ) -> Result<Self, LpmError> {
        if let Some(launch) = launch.as_mut() {
            launch.log_file = launch
                .log_file
                .take()
                .filter(|name| is_safe_session_log_filename(name))
                .or_else(current_session_log_file);
        }
        let DevSessionEndpoint {
            project_dir,
            target,
            owner_pid,
            owner_identity,
            service,
            https_active,
        } = endpoint;
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory)?;
        set_private_directory_permissions(&directory)?;
        let lpm_pid = std::process::id();
        let record = ActiveDevSession {
            lpm_pid,
            owner_pid,
            project_dir: project_dir
                .canonicalize()
                .unwrap_or_else(|_| project_dir.to_path_buf()),
            service,
            target,
        };
        let lpm_identity = ports::process_identity_for_pid(lpm_pid);
        let owner_identity = match (owner_pid, owner_identity) {
            (Some(owner_pid), Some(expected)) => {
                let current = ports::process_identity_for_pid(owner_pid).ok_or_else(|| {
                    LpmError::Dev(
                        "verified dev endpoint owner exited before session publication".to_string(),
                    )
                })?;
                if current != expected {
                    return Err(LpmError::Dev(
                        "verified dev endpoint owner changed before session publication"
                            .to_string(),
                    ));
                }
                Some(expected)
            }
            (Some(_), None) | (None, None) => None,
            (None, Some(_)) => {
                return Err(LpmError::Internal(
                    "dev endpoint identity is missing its owner PID".to_string(),
                ));
            }
        };
        let path = directory.join(format!(
            "{lpm_pid}-{}.json",
            session_key(
                &record.project_dir,
                record.service.as_deref(),
                launch.as_ref().and_then(|launch| launch.script.as_deref()),
                host_marker()
            )
        ));
        let has_non_null_script = launch
            .as_ref()
            .and_then(|launch| launch.script.as_deref())
            .is_some();
        let has_non_false_no_primary = launch.as_ref().is_some_and(|launch| launch.no_primary);
        let persisted = PersistedDevSession {
            session: record,
            lpm_identity,
            owner_identity,
            https_active,
            host: host_marker().map(str::to_owned),
            has_non_null_script,
            has_non_false_no_primary,
            launch,
            unreadable_launch: false,
        };
        let bytes = serde_json::to_vec(&persisted)?;
        let staged_path = staged_record_path(&directory, &path);
        write_private_record(&staged_path, &bytes)?;
        let previous_record_bytes = read_existing_record(&path)?;
        Ok(Self {
            path,
            staged_path,
            record: persisted,
            record_bytes: bytes,
            previous_record_bytes,
        })
    }

    /// Atomically publish the prepared record and return its cleanup lease.
    pub fn commit(self) -> Result<DevSessionLease, LpmError> {
        Ok(self.commit_reversible()?.finalize())
    }

    /// Publish the prepared record while retaining enough state to roll it back.
    pub fn commit_reversible(self) -> Result<PublishedDevSession, LpmError> {
        self.commit_reversible_with_directory_sync(sync_directory)
    }

    fn commit_reversible_with_directory_sync(
        self,
        sync_directory: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<PublishedDevSession, LpmError> {
        match std::fs::rename(&self.staged_path, &self.path) {
            // An older CLI's discovery deletes files it can't verify, a
            // staged record too: stage it again, once.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                write_private_record(&self.staged_path, &self.record_bytes)?;
                std::fs::rename(&self.staged_path, &self.path)?;
            }
            result => result?,
        }
        if let Some(directory) = self.path.parent()
            && let Err(error) = sync_directory(directory)
        {
            if let Err(rollback_error) =
                restore_session_record(&self.path, self.previous_record_bytes.as_deref())
            {
                return Err(LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "publish dev session: {error}; restoring the previous session also failed: {rollback_error}"
                    ),
                )));
            }
            return Err(LpmError::Io(error));
        }
        Ok(PublishedDevSession {
            lease: Some(DevSessionLease {
                path: self.path.clone(),
                record: self.record.clone(),
                record_bytes: self.record_bytes.clone(),
                exit_code: None,
                record_recent: true,
            }),
            previous_record_bytes: self.previous_record_bytes.clone(),
            finalized: false,
        })
    }
}

impl PublishedDevSession {
    /// Keep the published session and transfer its cleanup lease to the caller.
    pub fn finalize(mut self) -> DevSessionLease {
        self.finalized = true;
        self.lease
            .take()
            .expect("published session must retain its lease until finalization")
    }

    /// Restore the record that existed before this session was published.
    pub fn rollback(mut self) -> Result<(), LpmError> {
        let result = self.rollback_inner();
        self.finalized = true;
        result
    }

    fn rollback_inner(&mut self) -> Result<(), LpmError> {
        let mut lease = self
            .lease
            .take()
            .expect("published session rollback must retain its lease");
        lease.suppress_recent_history();
        let path = lease.path.clone();
        drop(lease);
        restore_session_record(&path, self.previous_record_bytes.as_deref())
    }
}

impl Drop for PublishedDevSession {
    fn drop(&mut self) {
        if !self.finalized
            && let Err(error) = self.rollback_inner()
        {
            tracing::error!(%error, "failed to roll back an unfinalized dev session");
        }
    }
}

impl Drop for PreparedDevSession {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.staged_path);
    }
}

impl Drop for DevSessionLease {
    fn drop(&mut self) {
        if read_record_bytes(&self.path).is_ok_and(|current| current == self.record_bytes) {
            let removed = std::fs::remove_file(&self.path).is_ok();
            if removed
                && self.record_recent
                && let Some(directory) = self.path.parent()
            {
                let now_ms = unix_time_ms();
                record_recent_from_persisted(directory, &self.record, now_ms, self.exit_code);
            }
        }
    }
}

fn recent_session_from_persisted(
    record: &PersistedDevSession,
    stopped_at_ms: u64,
    exit_code: Option<i32>,
) -> Option<RecentDevSession> {
    if record.unreadable_launch {
        return None;
    }
    let launch = record.launch.as_ref();
    let relaunch = if let Some(script) = launch.and_then(|l| l.script.as_ref()) {
        if script.trim().is_empty() {
            return None;
        }
        let flags = launch.and_then(|l| l.relaunch_flags.as_ref());
        RelaunchSpec::RunScript {
            script: script.clone(),
            environment: flags.and_then(|f| f.requested_environment.clone()),
            scrub_env: flags.is_some_and(|f| f.scrub_env),
            no_env_check: flags.is_some_and(|f| f.no_env_check),
            no_verify_deps: flags.is_some_and(|f| f.no_verify_deps),
            has_extra_args: flags.is_some_and(|f| f.has_extra_args),
            launch_path: flags.and_then(|f| f.launch_path.clone()),
        }
    } else if record.has_non_null_script {
        return None;
    } else if let Some(mut flags) = launch.and_then(|l| l.relaunch_flags.clone()) {
        let services = std::mem::take(&mut flags.selected_services);
        let environment = flags.requested_environment.take();
        RelaunchSpec::Dev {
            environment,
            services,
            flags,
        }
    } else {
        let mut services: Vec<String> = launch
            .map(|l| l.services.iter().map(|s| s.name.clone()).collect())
            .unwrap_or_default();
        if services.is_empty()
            && let Some(service) = record.session.service.as_ref()
        {
            services.push(service.clone());
        }
        RelaunchSpec::Dev {
            environment: None,
            services,
            flags: DevRelaunchFlags::default(),
        }
    };
    Some(RecentDevSession {
        project_dir: record.session.project_dir.clone(),
        worktree_root: launch.and_then(|l| l.worktree_root.clone()),
        relaunch,
        stopped_at_ms,
        exit_code,
        host: record
            .host
            .clone()
            .or_else(|| host_marker().map(str::to_owned)),
        log_file: launch
            .and_then(|l| l.log_file.as_deref())
            .filter(|name| is_safe_session_log_filename(name))
            .map(str::to_owned),
    })
}

fn record_recent_from_persisted(
    directory: &Path,
    record: &PersistedDevSession,
    stopped_at_ms: u64,
    exit_code: Option<i32>,
) {
    let Some(entry) = recent_session_from_persisted(record, stopped_at_ms, exit_code) else {
        return;
    };
    record_recent_session_in(directory, entry, unix_time_ms());
}

fn recent_matches_local_host(entry_host: Option<&str>, ours: Option<&str>) -> bool {
    match (entry_host, ours) {
        (Some(host), Some(local)) => host == local,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

fn recent_file_owned_by_current_user(path: &Path) -> Result<bool, std::io::Error> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: `geteuid` has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Ok(false);
        }
    }
    Ok(true)
}

fn parse_recent_sessions_bytes(
    bytes: &[u8],
    now_ms: u64,
    local_host_only: Option<Option<&str>>,
) -> Vec<RecentDevSession> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let max_future_ms = now_ms.saturating_add(60_000);
    let mut latest_by_key: HashMap<
        (Option<String>, PathBuf, bool, Option<String>),
        RecentDevSession,
    > = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(mut entry) = serde_json::from_str::<RecentDevSession>(trimmed) else {
            continue;
        };
        entry.log_file = entry
            .log_file
            .filter(|name| is_safe_session_log_filename(name));
        if entry.stopped_at_ms > max_future_ms
            || now_ms.saturating_sub(entry.stopped_at_ms) > RECENT_SESSION_RETENTION_MS
        {
            continue;
        }
        if let Some(ours) = local_host_only
            && !recent_matches_local_host(entry.host.as_deref(), ours)
        {
            continue;
        }
        let (is_script, script_name) = entry.relaunch.dedup_key();
        let host_key = if local_host_only.is_some() {
            None
        } else {
            entry.host.clone()
        };
        let key = (
            host_key,
            entry.project_dir.clone(),
            is_script,
            script_name.map(str::to_owned),
        );
        match latest_by_key.get(&key) {
            Some(existing) if existing.stopped_at_ms > entry.stopped_at_ms => {}
            _ => {
                latest_by_key.insert(key, entry);
            }
        }
    }
    let mut entries: Vec<RecentDevSession> = latest_by_key.into_values().collect();
    entries.sort_by(|a, b| {
        b.stopped_at_ms
            .cmp(&a.stopped_at_ms)
            .then_with(|| a.project_dir.cmp(&b.project_dir))
    });
    entries.truncate(MAX_RECENT_SESSIONS);
    entries
}

/// Appends and deduplicates a recently stopped session into `directory/.recent.jsonl`
/// under an exclusive flock, pruning entries older than [`RECENT_SESSION_RETENTION_MS`].
pub fn record_recent_session_in(directory: &Path, entry: RecentDevSession, now_ms: u64) {
    record_recent_sessions_batch_in(directory, vec![entry], now_ms);
}

/// Appends and deduplicates a batch of recently stopped sessions into
/// `directory/.recent.jsonl` under a single bounded exclusive flock acquisition.
pub(crate) fn record_recent_sessions_batch_in(
    directory: &Path,
    new_entries: Vec<RecentDevSession>,
    now_ms: u64,
) {
    if new_entries.is_empty() {
        return;
    }
    let Ok(lock_file) = lpm_common::open_lock_file_nofollow(&directory.join(RECENT_LOCK_NAME))
    else {
        return;
    };
    let Ok(Some(_guard)) = lpm_common::acquire_single_file_exclusive_lock_from_file_within(
        lock_file,
        RECENT_LOCK_TIMEOUT,
    ) else {
        return;
    };

    let path = directory.join(RECENT_SESSIONS_FILE);
    let mut entries = match recent_file_owned_by_current_user(&path) {
        Ok(true) => match lpm_common::read_file_capped_unlinked(&path, MAX_RECENT_FILE_BYTES) {
            Ok((bytes, _)) => parse_recent_sessions_bytes(&bytes, now_ms, None),
            Err(
                lpm_common::BoundedReadError::NotFound { .. }
                | lpm_common::BoundedReadError::TooLarge { .. }
                | lpm_common::BoundedReadError::InvalidUtf8 { .. },
            ) => Vec::new(),
            Err(lpm_common::BoundedReadError::Io { .. }) => return,
        },
        Ok(false) => return,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return,
    };

    let max_future_ms = now_ms.saturating_add(60_000);
    for entry in new_entries {
        if entry.stopped_at_ms <= max_future_ms
            && now_ms.saturating_sub(entry.stopped_at_ms) <= RECENT_SESSION_RETENTION_MS
        {
            entries.push(entry);
        }
    }

    let mut latest_by_key: HashMap<
        (Option<String>, PathBuf, bool, Option<String>),
        RecentDevSession,
    > = HashMap::new();
    for item in entries {
        let (is_script, script_name) = item.relaunch.dedup_key();
        let key = (
            item.host.clone(),
            item.project_dir.clone(),
            is_script,
            script_name.map(str::to_owned),
        );
        match latest_by_key.get(&key) {
            Some(existing) if existing.stopped_at_ms > item.stopped_at_ms => {}
            _ => {
                latest_by_key.insert(key, item);
            }
        }
    }
    let mut merged: Vec<RecentDevSession> = latest_by_key.into_values().collect();
    merged.sort_by(|a, b| {
        b.stopped_at_ms
            .cmp(&a.stopped_at_ms)
            .then_with(|| a.project_dir.cmp(&b.project_dir))
    });
    merged.truncate(MAX_RECENT_SESSIONS);

    let max_bytes = usize::try_from(MAX_RECENT_FILE_BYTES).unwrap_or(usize::MAX);
    let mut encoded = Vec::new();
    for item in &merged {
        if let Ok(line) = serde_json::to_string(item) {
            let needed = line.len().saturating_add(1);
            if encoded.len().saturating_add(needed) > max_bytes {
                break;
            }
            encoded.extend_from_slice(line.as_bytes());
            encoded.push(b'\n');
        }
    }

    let _ = lpm_common::atomic_write::write_file_atomic_with_options(
        &path,
        &encoded,
        lpm_common::atomic_write::AtomicWriteOptions::new().owner_only(),
    );
}

/// Reads recent inactive sessions within [`RECENT_SESSION_RETENTION_MS`] for `root`,
/// scoped to this host, deduplicated by `(project_dir, relaunch kind/script)`, and
/// sorted newest-first.
pub fn read_recent_sessions(root: &LpmRoot, now_ms: u64) -> Vec<RecentDevSession> {
    let path = root.dev_sessions_dir().join(RECENT_SESSIONS_FILE);
    if !recent_file_owned_by_current_user(&path).unwrap_or(false) {
        return Vec::new();
    }
    let Ok((bytes, _)) = lpm_common::read_file_capped_unlinked(&path, MAX_RECENT_FILE_BYTES) else {
        return Vec::new();
    };
    parse_recent_sessions_bytes(&bytes, now_ms, Some(host_marker()))
}

/// Sets the file's modification time to now.
#[cfg(unix)]
fn touch(path: &Path) -> Result<(), LpmError> {
    use std::os::unix::ffi::OsStrExt as _;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|error| LpmError::Io(std::io::Error::other(error)))?;
    // SAFETY: `path` is NUL-terminated and outlives the call; a null times
    // pointer sets both times to now.
    let touched = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            std::ptr::null(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if touched == 0 {
        Ok(())
    } else {
        Err(LpmError::Io(std::io::Error::last_os_error()))
    }
}

/// Sets the file's modification time to now, through a handle opened only
/// to write its attributes, never its contents.
#[cfg(windows)]
fn touch(path: &Path) -> Result<(), LpmError> {
    use std::os::windows::fs::OpenOptionsExt as _;

    // FILE_WRITE_ATTRIBUTES from the Windows SDK.
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .open(path)?
        .set_modified(std::time::SystemTime::now())?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which can fail"
)]
fn touch(_path: &Path) -> Result<(), LpmError> {
    Ok(())
}

/// Whether JSON `bytes` hold a `\uXXXX` escape, the only one that can
/// stand for a hexadecimal digit. Each escape is a backslash and the byte
/// after it, so `\\u` is an escaped backslash followed by a plain `u`.
fn has_unicode_escape(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    while let Some(at) = rest.iter().position(|&byte| byte == b'\\') {
        match rest.get(at + 1) {
            Some(b'u') => return true,
            Some(_) => rest = &rest[at + 2..],
            None => return false,
        }
    }
    false
}

fn read_existing_record(path: &Path) -> Result<Option<Vec<u8>>, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            Ok(Some(read_record_bytes(path)?))
        }
        Ok(_) => Err(LpmError::Dev(format!(
            "dev session path {} is not a regular file",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(LpmError::Dev(format!(
            "inspect previous dev session {}: {error}",
            path.display()
        ))),
    }
}

fn restore_session_record(path: &Path, previous: Option<&[u8]>) -> Result<(), LpmError> {
    match previous {
        Some(bytes) => {
            if let Some(directory) = path.parent() {
                recreate_records_directory(directory)?;
            }
            write_private_record(path, bytes)?;
        }
        None => match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(LpmError::Io(error)),
        },
    }
    if let Some(directory) = path.parent() {
        sync_directory(directory)?;
    }
    Ok(())
}

/// Creates the records folder again if it went away, owner-only as when the
/// launch registered, but never the LPM home around it: a home that was
/// moved or deleted stays so.
fn recreate_records_directory(directory: &Path) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(directory) {
                Ok(()) => set_private_directory_permissions(directory),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(error) => Err(LpmError::Io(error)),
            }
        }
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> std::io::Result<()> {
    std::fs::File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which syncs the directory"
)]
fn sync_directory(_directory: &Path) -> std::io::Result<()> {
    // Windows cannot open directories as files for fsync. The staged record
    // is already flushed by write_file_atomic, matching its directory policy.
    Ok(())
}

/// Names a record by checkout, service and host, so two containers sharing
/// an LPM home, each running `lpm dev` as the same PID in the same path,
/// never publish to one file.
fn session_key(
    project_dir: &Path,
    service: Option<&str>,
    script: Option<&str>,
    host: Option<&str>,
) -> String {
    use sha2::Digest as _;

    let mut digest = sha2::Sha256::new();
    digest.update(project_dir.as_os_str().as_encoded_bytes());
    digest.update([0]);
    if let Some(service) = service {
        digest.update(service.as_bytes());
    }
    digest.update([0]);
    if let Some(host) = host {
        digest.update(host.as_bytes());
    }
    if let Some(script) = script {
        digest.update([0]);
        digest.update(script.as_bytes());
    }
    hex::encode(&digest.finalize()[..12])
}

/// Active endpoints, and whether the scan could rule out any others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSessions {
    /// Verified, listener-backed sessions.
    pub sessions: Vec<ActiveDevSession>,
    /// False when a record or the listener table could not be read, or a
    /// running session could not be verified: more sessions may be active.
    pub complete: bool,
}

/// Discover active, listener-backed `lpm dev` sessions for the current user.
pub fn discover_active_sessions() -> Result<ActiveSessions, LpmError> {
    let root = LpmRoot::from_env()?;
    discover_active_sessions_with(&root, &LiveSystem)
}

/// Discover the `lpm dev` sessions whose LPM process may still serve local
/// HTTPS with the certificate it loaded, verified or not. Fails when the
/// scan could not read every record, since a missed session would then
/// keep serving an old certificate chain.
pub fn discover_local_tls_sessions() -> Result<Vec<ActiveDevSession>, LpmError> {
    let root = LpmRoot::from_env()?;
    discover_local_tls_sessions_with(&root, &LiveSystem)
}

/// Observes the `lpm dev` sessions under `root` and removes the records
/// of exited ones, looking again when that put a set-aside record back, so
/// a live session that was set aside is listed at once. Returns the
/// observation and how many stale records it still holds.
pub fn observe_and_prune_sessions(
    root: &LpmRoot,
) -> Result<(DevSessionObservation, usize), LpmError> {
    observe_and_prune_with(root, &LiveSystem)
}

fn observe_and_prune_with(
    root: &LpmRoot,
    system: &dyn SystemProbe,
) -> Result<(DevSessionObservation, usize), LpmError> {
    let observation = observe_sessions_with(root, system)?;
    let pruned = observation.prune_stale_records();
    if observation.skipped.contains(&SkippedRecordReason::SetAside) {
        let again = observe_sessions_with(root, system)?;
        let stale = again.stale_records();
        return Ok((again, stale));
    }
    let stale = observation.stale_records().saturating_sub(pruned);
    Ok((observation, stale))
}

fn discover_active_sessions_with(
    root: &LpmRoot,
    system: &dyn SystemProbe,
) -> Result<ActiveSessions, LpmError> {
    let (observation, _) = observe_and_prune_with(root, system)?;
    // Another host's session or a passive script session is never implicitly
    // auto-selected by `lpm tunnel`, so it never makes the choice uncertain.
    // An unreadable launch could be either native or passive, so fail closed:
    // never auto-select it and mark discovery incomplete while it is active or
    // unverified.
    let complete = observation.complete()
        && observation.sessions.iter().all(|observed| {
            if observed.record.origin() == RecordOrigin::Elsewhere
                || observed.record.is_passive_script()
                || observed.record.is_no_primary()
            {
                return true;
            }
            if observed.record.unreadable_launch
                && matches!(
                    observed.state,
                    DevSessionState::Active | DevSessionState::Unverified
                )
            {
                return false;
            }
            observed.state != DevSessionState::Unverified
        });
    Ok(ActiveSessions {
        sessions: observation
            .sessions
            .into_iter()
            .filter(|observed| {
                observed.state == DevSessionState::Active
                    && !observed.record.is_passive_script()
                    && !observed.record.is_no_primary()
                    && !observed.record.unreadable_launch
            })
            .map(|observed| observed.record.session)
            .collect(),
        complete,
    })
}

/// Whether another live LPM process already holds a session record for the
/// same verified listener owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerClaim {
    None,
    /// A native `lpm dev` record claims this owner (passive scripts must yield).
    Native,
    /// Another passive script record claims this owner.
    Passive {
        /// `true` when the claiming `lpm` process is a descendant of this one.
        from_descendant: bool,
    },
}

/// Read-only check of `root`'s session directory for another live LPM process
/// already claiming `(owner_pid, owner_identity)` (or a native `lpm dev` record
/// belonging to a descendant `lpm` process).
pub(crate) fn existing_claim_for_owner(
    root: &LpmRoot,
    my_lpm_pid: u32,
    descendant_pids: &HashSet<u32>,
    owner_pid: u32,
    owner_identity: &ProcessIdentity,
) -> OwnerClaim {
    let directory = root.dev_sessions_dir();
    let Ok(entries) = std::fs::read_dir(&directory) else {
        return OwnerClaim::None;
    };
    let mut passive_claim: Option<bool> = None;
    for entry in entries.flatten().take(MAX_SESSION_RECORDS) {
        let name = entry.file_name();
        if !is_published_record_name(&name) || record_name_lpm_pid(&name) == Some(my_lpm_pid) {
            continue;
        }
        let Ok(bytes) = read_record_bytes(&entry.path()) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<PersistedDevSession>(&bytes) else {
            continue;
        };
        if record.session.lpm_pid == my_lpm_pid || record.origin() != RecordOrigin::Here {
            continue;
        }
        let same_owner = record.session.owner_pid == Some(owner_pid)
            && record.owner_identity.as_ref() == Some(owner_identity);
        let native_descendant =
            !record.is_passive_script() && descendant_pids.contains(&record.session.lpm_pid);
        if !same_owner && !native_descendant {
            continue;
        }
        let lpm_live = match record.lpm_identity.as_ref() {
            Some(expected) => {
                ports::process_identity_for_pid(record.session.lpm_pid).as_ref() == Some(expected)
            }
            None => ports::process_is_running(record.session.lpm_pid),
        };
        if !lpm_live {
            continue;
        }
        if !record.is_passive_script() {
            return OwnerClaim::Native;
        }
        let from_descendant = descendant_pids.contains(&record.session.lpm_pid);
        passive_claim = Some(match passive_claim {
            // An ancestor/peer passive claim (`from_descendant == false`) takes
            // precedence so inner wrappers deterministically yield to outer ones.
            Some(existing) => existing && from_descendant,
            None => from_descendant,
        });
    }
    match passive_claim {
        Some(from_descendant) => OwnerClaim::Passive { from_descendant },
        None => OwnerClaim::None,
    }
}

fn record_name_lpm_pid(name: &std::ffi::OsStr) -> Option<u32> {
    let text = name.to_str()?;
    let (pid, _) = text.split_once('-')?;
    pid.parse::<u32>().ok()
}

fn discover_local_tls_sessions_with(
    root: &LpmRoot,
    system: &dyn SystemProbe,
) -> Result<Vec<ActiveDevSession>, LpmError> {
    let (observation, _) = observe_and_prune_with(root, system)?;
    if observation.truncated
        || observation.unreadable_entries > 0
        || !observation.skipped.is_empty()
    {
        let only_set_aside = !observation.truncated
            && observation.unreadable_entries == 0
            && observation
                .skipped
                .iter()
                .all(|reason| *reason == SkippedRecordReason::SetAside);
        return Err(LpmError::Dev(if only_set_aside {
            format!(
                "a session record in {} is set aside while LPM tidies the folder; try again in a minute. If this keeps happening, rename the newest file there that starts with a dot and ends in `.prune` back to the record name it starts with",
                root.dev_sessions_dir().display()
            )
        } else {
            format!(
                "could not read every `lpm dev` session record in {}; remove the files there that are not session records, but keep the ones whose names start with a dot, which belong to LPM",
                root.dev_sessions_dir().display()
            )
        }));
    }
    Ok(observation
        .sessions
        .into_iter()
        .filter(|observed| observed.record.https_active)
        .map(|observed| observed.record.session)
        .collect())
}

/// What a scan could verify about a session whose LPM process is still running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevSessionState {
    /// Both processes match their recorded identities and the server still
    /// owns the recorded loopback listener.
    Active,
    /// The server process exited or its listener is gone, while the LPM
    /// process that published the record is still running.
    NotListening,
    /// A process identity or the listener table could not be read, so the
    /// session is neither confirmed nor ruled out.
    Unverified,
}

/// Why a file in the sessions directory was not read as a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkippedRecordReason {
    /// A directory, symlink or other non-regular file.
    NotAFile,
    /// Larger than the configuration file size cap.
    Oversized,
    /// The file could not be opened or read.
    Unreadable,
    /// The contents are not a session record.
    Malformed,
    /// A record a prune moved aside and has neither put back nor deleted
    /// yet: its session may still run.
    SetAside,
    /// A scan for one session ID found a record whose launch details it
    /// couldn't read, so it can't tell whether that session has the ID.
    UnreadableLaunch,
}

/// A session record whose LPM process is still running.
#[derive(Debug, Clone)]
pub struct ObservedDevSession {
    record: PersistedDevSession,
    state: DevSessionState,
    listeners: SessionListeners,
}

/// What the listener table showed for an active session beyond its endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SessionListeners {
    /// The addresses on which the session's own processes hold the preview
    /// URL's port, an unspecified address standing for every one in its
    /// family.
    preview: Vec<std::net::IpAddr>,
    reachable_from_the_network: bool,
}

impl ObservedDevSession {
    /// The published endpoint.
    #[inline]
    pub fn session(&self) -> &ActiveDevSession {
        &self.record.session
    }

    /// What the scan verified about the session.
    #[inline]
    pub fn state(&self) -> DevSessionState {
        self.state
    }

    /// Whether LPM terminates HTTPS for the session.
    #[inline]
    pub fn https_active(&self) -> bool {
        self.record.https_active
    }

    /// The launch details, absent from records of older CLIs.
    #[inline]
    pub fn launch(&self) -> Option<&DevSessionLaunch> {
        self.record.launch.as_ref()
    }

    /// Whether this record was published passively by `lpm run` or a script
    /// shortcut rather than native `lpm dev`.
    #[inline]
    pub fn is_passive_script(&self) -> bool {
        self.record.is_passive_script()
    }

    /// Whether this record represents a multi-service `lpm dev` launch with no
    /// primary service.
    #[inline]
    pub fn is_no_primary(&self) -> bool {
        self.record.is_no_primary()
    }

    /// Whether this record originated on this host (not a shared home on another machine).
    #[inline]
    pub fn is_local(&self) -> bool {
        self.record.origin() == RecordOrigin::Here
    }

    /// The process identity the LPM owner had when it published the record.
    #[inline]
    pub fn lpm_identity(&self) -> Option<&ProcessIdentity> {
        self.record.lpm_identity.as_ref()
    }

    /// The process identity the server had when it was published.
    #[inline]
    pub fn owner_identity(&self) -> Option<&ProcessIdentity> {
        self.record.owner_identity.as_ref()
    }

    /// Whether one of the session's own processes holds the preview URL's
    /// port. Only set for an active session with a published preview.
    #[inline]
    pub fn preview_listening(&self) -> bool {
        !self.listeners.preview.is_empty()
    }

    /// The addresses on which the session's own processes hold the preview
    /// URL's port. An unspecified address stands for every address in its
    /// family.
    #[inline]
    pub fn preview_addresses(&self) -> &[std::net::IpAddr] {
        &self.listeners.preview
    }

    /// Whether the endpoint or preview listener accepts connections beyond
    /// this computer, on every interface or on a network address, so other
    /// devices on the network can reach it.
    #[inline]
    pub fn reachable_from_the_network(&self) -> bool {
        self.listeners.reachable_from_the_network
    }
}

/// A read-only snapshot of the sessions directory.
///
/// Observing never deletes anything. Records whose LPM process has exited
/// are kept aside and only removed by [`prune_stale_records`](Self::prune_stale_records).
#[derive(Debug, Default)]
pub struct DevSessionObservation {
    /// The folder scanned, when it exists.
    directory: Option<PathBuf>,
    sessions: Vec<ObservedDevSession>,
    stale: Vec<StaleRecord>,
    /// Each name an interrupted prune left without a record, with its copies
    /// newest first.
    left_aside: Vec<(PathBuf, Vec<PathBuf>)>,
    /// Copies an interrupted prune left of names published since.
    superseded: Vec<PathBuf>,
    /// Staged records no launch is going to publish.
    abandoned: Vec<PathBuf>,
    skipped: Vec<SkippedRecordReason>,
    truncated: bool,
    unreadable_entries: usize,
    listener_scan_complete: bool,
}

#[derive(Debug)]
struct StaleRecord {
    path: PathBuf,
    bytes: Vec<u8>,
    /// For another host's record, how long it has to stand unrefreshed to
    /// be stale: its launch may have refreshed it since the scan.
    expiry: Option<std::time::Duration>,
    /// Last modification timestamp captured before pruning, used to date
    /// tombstones for hard-killed local sessions.
    last_modified_ms: Option<u64>,
}

impl DevSessionObservation {
    /// Sessions whose LPM process is still running, ordered by project,
    /// service and port.
    #[inline]
    pub fn sessions(&self) -> &[ObservedDevSession] {
        &self.sessions
    }

    /// Files that could not be read as session records.
    #[inline]
    pub fn skipped(&self) -> &[SkippedRecordReason] {
        &self.skipped
    }

    /// Whether the directory held more records than one scan reads.
    #[inline]
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Directory entries that could not be listed.
    #[inline]
    pub fn unreadable_entries(&self) -> usize {
        self.unreadable_entries
    }

    /// Whether the listener table was read in full.
    #[inline]
    pub fn listener_scan_complete(&self) -> bool {
        self.listener_scan_complete
    }

    /// Whether the scan saw every record and could check every listener.
    pub fn complete(&self) -> bool {
        !self.truncated
            && self.unreadable_entries == 0
            && self.skipped.is_empty()
            && self.listener_scan_complete
    }

    /// Records left behind by LPM processes that have exited.
    #[inline]
    pub fn stale_records(&self) -> usize {
        self.stale.len()
    }

    /// Remove the records of exited LPM processes, leaving any record that
    /// changed since the scan read it. Returns how many were removed.
    pub fn prune_stale_records(&self) -> usize {
        let Some(directory) = self.directory.as_ref() else {
            return 0;
        };
        if self.stale.is_empty()
            && self.left_aside.is_empty()
            && self.superseded.is_empty()
            && self.abandoned.is_empty()
        {
            return 0;
        }
        // Opened without creating folders, so a home moved since the scan
        // stays moved, and skipped while another prune runs: the next scan
        // does what this one left.
        let Ok(lock_file) = lpm_common::open_lock_file_nofollow(&directory.join(PRUNE_LOCK_NAME))
        else {
            return 0;
        };
        let Ok(Some(_serialized)) =
            lpm_common::try_acquire_single_file_exclusive_lock_from_file(lock_file)
        else {
            return 0;
        };
        for copy in &self.superseded {
            let _ = std::fs::remove_file(copy);
        }
        if !self.left_aside.is_empty() {
            self.recover_left_aside(directory);
        }
        for staged in &self.abandoned {
            let _ = std::fs::remove_file(staged);
        }
        let mut pruned_count = 0usize;
        let now_ms = unix_time_ms();
        let mut tombstones = Vec::new();
        for stale in &self.stale {
            let removed = remove_record_if_unchanged_with(
                &stale.path,
                &stale.bytes,
                || {},
                |aside| {
                    stale
                        .expiry
                        .is_none_or(|expiry| unrefreshed_for(aside, expiry))
                },
                put_back,
            );
            if removed {
                pruned_count += 1;
                if stale.expiry.is_none()
                    && let Ok(record) = serde_json::from_slice::<PersistedDevSession>(&stale.bytes)
                    && record.origin() == RecordOrigin::Here
                {
                    let stopped_at_ms = stale
                        .last_modified_ms
                        .map_or(now_ms, |mtime| mtime.min(now_ms));
                    if now_ms.saturating_sub(stopped_at_ms) <= RECENT_SESSION_RETENTION_MS
                        && let Some(entry) =
                            recent_session_from_persisted(&record, stopped_at_ms, None)
                    {
                        tombstones.push(entry);
                    }
                }
            }
        }
        if !tombstones.is_empty() {
            record_recent_sessions_batch_in(directory, tombstones, now_ms);
        }
        pruned_count
    }
}

impl DevSessionObservation {
    /// Puts back what interrupted prunes left aside, but only names whose
    /// copies a listing made under the prune lock still shows exactly as the
    /// scan saw them, with no record published since: a copy added or gone
    /// in between means another prune handled the name, and the next scan
    /// decides from a listing of its own.
    fn recover_left_aside(&self, directory: &Path) {
        let Some(mut current) = tombstones_by_name(directory) else {
            return;
        };
        for (path, seen) in &self.left_aside {
            let Some(name) = path.file_name() else {
                continue;
            };
            let Some(copies) = current.remove(name) else {
                continue;
            };
            let unchanged =
                copies.len() == seen.len() && copies.iter().all(|(_, aside)| seen.contains(aside));
            if !unchanged || std::fs::symlink_metadata(path).is_ok() {
                continue;
            }
            // Only the newest copy is put back. Older ones give way to it, and
            // never take the name, even if its record is gone by then.
            let Some((newest, older)) = seen.split_first() else {
                continue;
            };
            if put_back(newest, path) {
                let _ = std::fs::remove_file(newest);
                for aside in older {
                    let _ = std::fs::remove_file(aside);
                }
            }
        }
    }
}

/// The copies prunes left in `directory`, by record name, or `None` when
/// the folder couldn't be listed in full.
fn tombstones_by_name(
    directory: &Path,
) -> Option<HashMap<std::ffi::OsString, Vec<(u64, PathBuf)>>> {
    let mut by_name: HashMap<std::ffi::OsString, Vec<(u64, PathBuf)>> = HashMap::new();
    for entry in std::fs::read_dir(directory).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if let Some((record_name, moved_at_ms)) = parse_tombstone_name(&name) {
            by_name
                .entry(std::ffi::OsString::from(record_name))
                .or_default()
                .push((moved_at_ms, entry.path()));
        }
    }
    Some(by_name)
}

/// Snapshot the `lpm dev` sessions under `root` without changing any file.
pub fn observe_sessions(root: &LpmRoot) -> Result<DevSessionObservation, LpmError> {
    observe_sessions_with(root, &LiveSystem)
}

/// Like [`observe_sessions`], but checks only the sessions whose launch ID
/// starts with `id_prefix`, so verifying one session costs no more than that
/// one. Looking up a whole ID, records without it aren't even parsed; a
/// shorter prefix parses every record, since one it couldn't read could
/// share the prefix.
pub fn observe_sessions_with_id(
    root: &LpmRoot,
    id_prefix: &str,
) -> Result<DevSessionObservation, LpmError> {
    let whole_id = DevSessionId::try_from(id_prefix.to_owned()).is_ok();
    let needle = whole_id.then_some(id_prefix.as_bytes());
    observe_sessions_filtered(root, &LiveSystem, needle, &|record| {
        record
            .launch
            .as_ref()
            .is_some_and(|launch| launch.session_id.as_str().starts_with(id_prefix))
    })
}

/// Target identity captured when a user initiates a stop action from a
/// rendered session list, so a replacement record written between render and
/// click cannot redirect `SIGTERM` to a different PID or process identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopSessionTarget {
    pub id: DevSessionId,
    pub generation: u64,
    pub expected_pid: u32,
    pub expected_identity: ProcessIdentity,
    /// Number of live sessions the user approved stopping for this controller
    /// (`1` for a normal single-session command, `>= 2` when the user saw
    /// `"Stop all N sessions from this command"`).
    pub expected_controller_sessions: usize,
}

/// Outcome of requesting a running `lpm dev` / `lpm run` session to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopSessionOutcome {
    /// The session process exited during the brief confirmation poll.
    Stopped,
    /// `SIGTERM` was delivered to the verified `lpm` process and it is still shutting down.
    Signaled,
    /// The session record or verified process had already exited before signaling.
    AlreadyStopped,
}

/// Returns the set of validated relaunch log basenames currently referenced by
/// active session record files under `root`, without running a listener scan.
///
/// Returns `None` if the directory scan is incomplete (I/O error, more than
/// `MAX_SESSION_RECORDS` published records, or an unreadable/corrupt record),
/// so log pruning skips deletion rather than risking removing a live log.
pub fn active_session_log_files(root: &LpmRoot) -> Option<HashSet<String>> {
    let directory = root.dev_sessions_dir();
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(HashSet::new()),
        Err(_) => return None,
    };
    let mut active = HashSet::new();
    let mut seen = 0usize;
    for entry in entries {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if !is_published_record_name(&name) {
            continue;
        }
        seen += 1;
        if seen > MAX_SESSION_RECORDS {
            return None;
        }
        let path = entry.path();
        let bytes = match read_session_file(&path) {
            Ok(bytes) => bytes,
            Err(_)
                if matches!(
                    std::fs::symlink_metadata(&path),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                ) =>
            {
                continue;
            }
            Err(_) => return None,
        };
        let record = serde_json::from_slice::<PersistedDevSession>(&bytes).ok()?;
        if record.unreadable_launch {
            return None;
        }
        if let Some(log_file) = record
            .launch
            .as_ref()
            .and_then(|launch| launch.log_file.as_deref())
            .filter(|name| is_safe_session_log_filename(name))
        {
            active.insert(log_file.to_string());
        }
    }
    Some(active)
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidOwnership {
    CurrentUser,
    OtherUser,
    NotFound,
}

#[cfg(target_os = "macos")]
fn pid_ownership(pid: u32) -> PidOwnership {
    let Ok(raw_pid) = libc::c_int::try_from(pid) else {
        return PidOwnership::OtherUser;
    };
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let Ok(expected) = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()) else {
        return PidOwnership::OtherUser;
    };
    // SAFETY: `info` points to writable memory of exactly `expected` bytes.
    let written = unsafe {
        libc::proc_pidinfo(
            raw_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            expected,
        )
    };
    if written != expected {
        let err = std::io::Error::last_os_error().raw_os_error();
        return match err {
            Some(libc::ESRCH) => PidOwnership::NotFound,
            Some(libc::EPERM) => PidOwnership::OtherUser,
            _ if ports::process_identity_for_pid(pid).is_none() => PidOwnership::NotFound,
            _ => PidOwnership::OtherUser,
        };
    }
    // SAFETY: `proc_pidinfo` initialized the full `proc_bsdinfo` struct.
    let info = unsafe { info.assume_init() };
    // SAFETY: `geteuid` has no preconditions.
    let current_uid = unsafe { libc::geteuid() };
    if info.pbi_uid == current_uid {
        PidOwnership::CurrentUser
    } else {
        PidOwnership::OtherUser
    }
}

#[cfg(target_os = "linux")]
fn pid_ownership(pid: u32) -> PidOwnership {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::metadata(format!("/proc/{pid}")) {
        Ok(meta) => {
            // SAFETY: `geteuid` has no preconditions.
            let current_uid = unsafe { libc::geteuid() };
            if meta.uid() == current_uid {
                PidOwnership::CurrentUser
            } else {
                PidOwnership::OtherUser
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => PidOwnership::NotFound,
        Err(_) => PidOwnership::OtherUser,
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn pid_ownership(_pid: u32) -> PidOwnership {
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        PidOwnership::OtherUser
    } else {
        PidOwnership::CurrentUser
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControllerCheck {
    Verified,
    NotLpm,
    NotFound,
}

#[cfg(unix)]
fn is_lpm_controller_executable_name(name: &str) -> bool {
    let normalized = name.strip_suffix(" (deleted)").unwrap_or(name);
    matches!(normalized, "lpm" | "lpm-rs")
}

#[cfg(unix)]
fn is_lpm_controller_executable_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_lpm_controller_executable_name)
}

#[cfg(target_os = "macos")]
fn proc_bsd_comm_is_lpm(pid: u32) -> ControllerCheck {
    let Ok(raw_pid) = libc::c_int::try_from(pid) else {
        return ControllerCheck::NotLpm;
    };
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let Ok(expected) = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()) else {
        return ControllerCheck::NotLpm;
    };
    // SAFETY: `info` points to writable memory of exactly `expected` bytes.
    let written = unsafe {
        libc::proc_pidinfo(
            raw_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            expected,
        )
    };
    if written != expected {
        let err = std::io::Error::last_os_error().raw_os_error();
        return match err {
            Some(libc::ESRCH) => ControllerCheck::NotFound,
            _ if ports::process_identity_for_pid(pid).is_none() => ControllerCheck::NotFound,
            _ => ControllerCheck::NotLpm,
        };
    }
    // SAFETY: `proc_pidinfo` initialized the full `proc_bsdinfo` struct.
    let info = unsafe { info.assume_init() };
    let extract_cstr = |buf: &[libc::c_char]| -> Option<&str> {
        // SAFETY: `c_char` and `u8` have identical size and alignment.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) };
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        std::str::from_utf8(&bytes[..len]).ok()
    };
    let name = extract_cstr(&info.pbi_name)
        .filter(|s| !s.is_empty())
        .or_else(|| extract_cstr(&info.pbi_comm));
    if name.is_some_and(is_lpm_controller_executable_name) {
        ControllerCheck::Verified
    } else {
        ControllerCheck::NotLpm
    }
}

#[cfg(target_os = "macos")]
fn verify_lpm_controller_executable(pid: u32) -> ControllerCheck {
    use std::os::unix::ffi::OsStrExt as _;

    let Ok(raw_pid) = libc::c_int::try_from(pid) else {
        return ControllerCheck::NotLpm;
    };
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let Ok(buf_len) = u32::try_from(buf.len()) else {
        return ControllerCheck::NotLpm;
    };
    // SAFETY: `buf` is writable for `buf_len` bytes.
    let written = unsafe { libc::proc_pidpath(raw_pid, buf.as_mut_ptr().cast(), buf_len) };
    if written <= 0 {
        let err = std::io::Error::last_os_error().raw_os_error();
        return match err {
            Some(libc::ESRCH) => ControllerCheck::NotFound,
            // When the running executable has been unlinked (for example after an
            // upgrade deletes the old install), `proc_pidpath` returns ENOENT while
            // the process is still alive; fall back to `proc_bsdinfo`.
            Some(libc::ENOENT) => proc_bsd_comm_is_lpm(pid),
            _ if ports::process_identity_for_pid(pid).is_none() => ControllerCheck::NotFound,
            _ => ControllerCheck::NotLpm,
        };
    }
    let path = Path::new(std::ffi::OsStr::from_bytes(&buf[..written as usize]));
    if is_lpm_controller_executable_path(path) {
        ControllerCheck::Verified
    } else {
        ControllerCheck::NotLpm
    }
}

#[cfg(target_os = "linux")]
fn verify_lpm_controller_executable(pid: u32) -> ControllerCheck {
    match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(path) if is_lpm_controller_executable_path(&path) => ControllerCheck::Verified,
        Ok(_) => ControllerCheck::NotLpm,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ControllerCheck::NotFound,
        Err(_) => ControllerCheck::NotLpm,
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn verify_lpm_controller_executable(_pid: u32) -> ControllerCheck {
    ControllerCheck::NotLpm
}

#[cfg(unix)]
fn verify_dev_sessions_dir_owned(directory: &Path) -> Result<bool, String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let meta = match std::fs::symlink_metadata(directory) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "Could not verify session records directory: {error}"
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Refusing to read session records through a non-directory path.".to_string());
    }
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err("Refusing to trust session records owned by another user.".to_string());
    }
    if (meta.permissions().mode() & 0o002) != 0 {
        return Err("Refusing to trust session records in a world-writable folder.".to_string());
    }
    Ok(true)
}

#[cfg(unix)]
enum ControllerRecordsCheck {
    Approved,
    TargetMissing,
}

#[cfg(unix)]
fn inspect_controller_records(
    root: &LpmRoot,
    target: &StopSessionTarget,
) -> Result<ControllerRecordsCheck, String> {
    let directory = root.dev_sessions_dir();
    let entries = std::fs::read_dir(&directory)
        .map_err(|error| format!("Could not read session records: {error}"))?;
    let mut seen_records = 0usize;
    let mut target_matches = 0usize;
    let mut controller_count = 0usize;
    for entry in entries {
        let Ok(entry) = entry else {
            return Err("Could not read all session records. Try again.".to_string());
        };
        let name = entry.file_name();
        if !is_published_record_name(&name) {
            continue;
        }
        seen_records += 1;
        if seen_records > MAX_SESSION_RECORDS {
            return Err("Could not verify all session records.".to_string());
        }
        let path = entry.path();
        let bytes = match read_session_file(&path) {
            Ok(bytes) => bytes,
            Err(_)
                if matches!(
                    std::fs::symlink_metadata(&path),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                ) =>
            {
                continue;
            }
            Err(_) => return Err("Could not verify all session records.".to_string()),
        };
        let record = serde_json::from_slice::<PersistedDevSession>(&bytes)
            .map_err(|_| "Could not verify all session records.".to_string())?;
        if record.origin() == RecordOrigin::Here && record.session.lpm_pid == target.expected_pid {
            match record.lpm_identity.as_ref() {
                None => {
                    return Err(
                        "Another session with an unverified identity shares this PID.".to_string(),
                    );
                }
                Some(identity) if identity == &target.expected_identity => {
                    controller_count = controller_count.saturating_add(1);
                    if record.launch.as_ref().is_some_and(|launch| {
                        launch.session_id == target.id && launch.generation == target.generation
                    }) {
                        target_matches += 1;
                    }
                }
                Some(_) => {}
            }
        }
    }
    if target_matches == 0 {
        return Ok(ControllerRecordsCheck::TargetMissing);
    }
    if target_matches > 1 {
        return Err("Multiple session records match this session.".to_string());
    }
    let approved = target.expected_controller_sessions.max(1);
    if controller_count > approved {
        return Err("Another session shares this command. Refresh and try again.".to_string());
    }
    Ok(ControllerRecordsCheck::Approved)
}

/// Gracefully stops a verified local `lpm dev` / `lpm run` session by sending
/// `SIGTERM` through an identity-bound kernel syscall (`proc_signal_with_audittoken`
/// on macOS, `pidfd_send_signal` on Linux) after re-verifying the sessions
/// directory owner, target record identity, owner UID, and `lpm` controller
/// executable.
#[cfg(unix)]
pub fn stop_dev_session(
    root: &LpmRoot,
    target: &StopSessionTarget,
) -> Result<StopSessionOutcome, String> {
    stop_dev_session_with(root, target, verify_lpm_controller_executable)
}

#[cfg(unix)]
fn stop_dev_session_with(
    root: &LpmRoot,
    target: &StopSessionTarget,
    verify_controller: impl FnOnce(u32) -> ControllerCheck,
) -> Result<StopSessionOutcome, String> {
    const STOP_CONFIRM_WAIT: std::time::Duration = std::time::Duration::from_millis(800);
    const STOP_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(25);

    if !verify_dev_sessions_dir_owned(&root.dev_sessions_dir())? {
        return Ok(StopSessionOutcome::AlreadyStopped);
    }

    let observation = observe_sessions_with_id(root, target.id.as_str())
        .map_err(|error| format!("Could not read session records: {error}"))?;
    let mut id_matches = observation.sessions().iter().filter(|observed| {
        observed
            .launch()
            .is_some_and(|launch| launch.session_id == target.id)
    });
    let Some(observed) = id_matches.next() else {
        if observation.truncated()
            || !observation.skipped().is_empty()
            || observation.unreadable_entries() > 0
        {
            return Err("Could not verify session records. Try again.".to_string());
        }
        return Ok(StopSessionOutcome::AlreadyStopped);
    };
    if id_matches.next().is_some() {
        return Err("Multiple session records match this session.".to_string());
    }
    if observed
        .launch()
        .is_none_or(|launch| launch.generation != target.generation)
    {
        return Err("The session changed. Try again.".to_string());
    }
    if !observed.is_local() {
        return Err("Cannot stop a session running on another host.".to_string());
    }
    if observed.session().lpm_pid != target.expected_pid
        || observed.lpm_identity() != Some(&target.expected_identity)
    {
        return Err("The session changed. Try again.".to_string());
    }

    let pid = target.expected_pid;
    if pid <= 1 || pid == std::process::id() {
        return Err("Refusing to stop this session process.".to_string());
    }
    match inspect_controller_records(root, target)? {
        ControllerRecordsCheck::Approved => {}
        ControllerRecordsCheck::TargetMissing => return Ok(StopSessionOutcome::AlreadyStopped),
    }

    match pid_ownership(pid) {
        PidOwnership::CurrentUser => {}
        PidOwnership::NotFound => return Ok(StopSessionOutcome::AlreadyStopped),
        PidOwnership::OtherUser => {
            return Err("Refusing to stop a session owned by another user.".to_string());
        }
    }
    match verify_controller(pid) {
        ControllerCheck::Verified => {}
        ControllerCheck::NotFound => return Ok(StopSessionOutcome::AlreadyStopped),
        ControllerCheck::NotLpm => {
            return Err(
                "Refusing to stop a process that is not an LPM session controller.".to_string(),
            );
        }
    }

    // Signal `lpm` directly through an identity-bound kernel handle (never `-pid`)
    // so PID reuse cannot hit an unrelated process and an interactive shell sharing
    // a process group is unaffected; `lpm` tears down its own server children.
    match ports::signal_unix_pid_with_identity(pid, &target.expected_identity, libc::SIGTERM)? {
        ports::IdentitySignalOutcome::Gone => return Ok(StopSessionOutcome::AlreadyStopped),
        ports::IdentitySignalOutcome::Signaled => {}
    }

    let deadline = std::time::Instant::now() + STOP_CONFIRM_WAIT;
    while std::time::Instant::now() < deadline {
        match ports::process_identity_for_pid(pid) {
            None => return Ok(StopSessionOutcome::Stopped),
            Some(current) if current != target.expected_identity => {
                return Ok(StopSessionOutcome::Stopped);
            }
            Some(_) => std::thread::sleep(STOP_POLL_INTERVAL),
        }
    }
    Ok(StopSessionOutcome::Signaled)
}

#[cfg(not(unix))]
pub fn stop_dev_session(
    _root: &LpmRoot,
    _target: &StopSessionTarget,
) -> Result<StopSessionOutcome, String> {
    Err("Stopping sessions from the menu is not supported on this platform.".to_string())
}

/// Process and listener facts a scan depends on.
trait SystemProbe {
    fn identities(&self, pids: &HashSet<u32>) -> HashMap<u32, ProcessIdentity>;
    /// `Some(false)` only when the process certainly no longer exists.
    fn liveness(&self, pid: u32) -> Option<bool>;
    /// Listeners owned by `pids`, or `None` when the table could not be read in time.
    fn listeners(&self, pids: &HashSet<u32>) -> Option<ports::PidListeners>;
    /// What a connection to the loopback target says, to tell a closed port
    /// from one a listener table query missed.
    fn connection(&self, target: &LocalTarget) -> ports::ConnectProbe;
    /// The ports anything on this system listens on, where a table of every
    /// user's listeners can say.
    fn ports_in_use(&self) -> Option<HashSet<u16>>;
}

struct LiveSystem;

const LISTENER_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(2_500);
/// A loopback connection is accepted or refused at once; only a dropped
/// packet waits this long.
const CONNECT_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);
/// How long one scan may spend on connect probes in all, so endpoints that
/// drop packets can't hold up the list. Endpoints left unprobed read as
/// unverified.
const CONNECT_PROBE_BUDGET: std::time::Duration = std::time::Duration::from_millis(400);

impl SystemProbe for LiveSystem {
    fn identities(&self, pids: &HashSet<u32>) -> HashMap<u32, ProcessIdentity> {
        ports::process_identities_for_pids(pids)
    }

    fn liveness(&self, pid: u32) -> Option<bool> {
        ports::process_liveness(pid)
    }

    fn listeners(&self, pids: &HashSet<u32>) -> Option<ports::PidListeners> {
        ports::list_listening_ports_for_pids_direct_until(
            pids,
            std::time::Instant::now() + LISTENER_SCAN_TIMEOUT,
        )
    }

    fn ports_in_use(&self) -> Option<HashSet<u16>> {
        ports::ports_in_use()
    }

    fn connection(&self, target: &LocalTarget) -> ports::ConnectProbe {
        ports::across_addresses(
            std::iter::once(target.clone())
                .chain(target.loopback_sibling())
                .filter(LocalTarget::is_loopback)
                .map(|target| {
                    ports::probe_connection(
                        std::net::SocketAddr::new(target.address, target.port),
                        CONNECT_PROBE_TIMEOUT,
                    )
                }),
        )
    }
}

struct ReadRecord {
    path: PathBuf,
    bytes: Vec<u8>,
    record: PersistedDevSession,
}

enum OwnerLiveness {
    Alive,
    Exited,
    /// Another host's record left unrefreshed for longer than this.
    Expired(std::time::Duration),
    Unknown,
}

fn observe_sessions_with(
    root: &LpmRoot,
    system: &dyn SystemProbe,
) -> Result<DevSessionObservation, LpmError> {
    observe_sessions_filtered(root, system, None, &|_| true)
}

fn observe_sessions_filtered(
    root: &LpmRoot,
    system: &dyn SystemProbe,
    needle: Option<&[u8]>,
    keep: &dyn Fn(&PersistedDevSession) -> bool,
) -> Result<DevSessionObservation, LpmError> {
    let directory = root.dev_sessions_dir();
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DevSessionObservation {
                listener_scan_complete: true,
                ..DevSessionObservation::default()
            });
        }
        Err(error) => return Err(LpmError::Io(error)),
    };
    let mut observation = DevSessionObservation {
        directory: Some(directory.clone()),
        ..DevSessionObservation::default()
    };
    let mut records = Vec::new();
    let mut examined = 0usize;
    let now_ms = unix_time_ms();
    let mut set_aside = Vec::new();
    let mut published = HashSet::new();
    for entry in entries {
        let Ok(entry) = entry else {
            observation.unreadable_entries += 1;
            continue;
        };
        let name = entry.file_name();
        if !is_published_record_name(&name) {
            if let Some((record_name, moved_at_ms)) = parse_tombstone_name(&name) {
                set_aside.push((
                    std::ffi::OsString::from(record_name),
                    moved_at_ms,
                    entry.path(),
                ));
            } else if is_staged_record_name(&name)
                && entry
                    .metadata()
                    .ok()
                    .and_then(|metadata| metadata.modified().ok())
                    .and_then(|modified| modified.elapsed().ok())
                    .is_some_and(|age| age >= STAGED_RECORD_EXPIRY)
            {
                observation.abandoned.push(entry.path());
            }
            continue;
        }
        published.insert(name);
        if examined == MAX_SESSION_RECORDS {
            observation.truncated = true;
            break;
        }
        examined += 1;
        let path = entry.path();
        let bytes = match read_session_file(&path) {
            Ok(bytes) => bytes,
            Err(reason) => {
                observation.skipped.push(reason);
                continue;
            }
        };
        // A record without the ID being looked for can't be its session,
        // unless JSON escapes spell the ID differently.
        if let Some(needle) = needle.filter(|needle| !needle.is_empty())
            && !has_unicode_escape(&bytes)
            && !bytes.windows(needle.len()).any(|window| window == needle)
        {
            continue;
        }
        match serde_json::from_slice::<PersistedDevSession>(&bytes) {
            Ok(record) if keep(&record) => records.push(ReadRecord {
                path,
                bytes,
                record,
            }),
            Ok(record) if record.unreadable_launch => {
                observation
                    .skipped
                    .push(SkippedRecordReason::UnreadableLaunch);
            }
            Ok(_) => {}
            Err(_) => observation.skipped.push(SkippedRecordReason::Malformed),
        }
    }

    // A record set aside without one published under its name is out of
    // sight until the prune that moved it finishes, or a later one restores
    // it: until then the scan can't rule its session out.
    let mut by_name: HashMap<std::ffi::OsString, Vec<(u64, PathBuf)>> =
        HashMap::with_capacity(set_aside.len());
    for (record_name, moved_at_ms, path) in set_aside {
        by_name
            .entry(record_name)
            .or_default()
            .push((moved_at_ms, path));
    }
    // A listing that stopped early may have missed a newer copy of a name.
    let listed_all = !observation.truncated && observation.unreadable_entries == 0;
    for (record_name, copies) in by_name {
        let is_published = published.contains(&record_name);
        if !is_published {
            observation.skipped.push(SkippedRecordReason::SetAside);
        }
        // A prune still running for this name finishes on its own.
        let recoverable = listed_all
            && copies.iter().all(|(moved_at_ms, _)| {
                now_ms.saturating_sub(*moved_at_ms) >= PRUNE_RECOVERY_AGE.as_millis() as u64
            });
        if !recoverable {
            continue;
        }
        if is_published {
            // The running launch keeps its own record current, so these are
            // never needed, and putting one back could take the path from a
            // record another prune is about to restore.
            observation
                .superseded
                .extend(copies.into_iter().map(|(_, aside)| aside));
        } else {
            observation
                .left_aside
                .push((directory.join(&record_name), newest_first(copies)));
        }
    }

    let mut pids = HashSet::with_capacity(records.len() * 2);
    // Another host's process IDs name nothing here.
    for read in records
        .iter()
        .filter(|read| read.record.origin() == RecordOrigin::Here)
    {
        pids.insert(read.record.session.lpm_pid);
        if let Some(owner_pid) = read.record.session.owner_pid {
            pids.insert(owner_pid);
        }
        if let Some(launch) = read.record.launch.as_ref() {
            for svc in &launch.services {
                if let Some(pid) = svc.owner_pid {
                    pids.insert(pid);
                }
            }
        }
    }
    let identities = system.identities(&pids);

    let mut live = Vec::with_capacity(records.len());
    for read in records {
        match lpm_process_liveness(&read.record, &read.path, &identities, system) {
            OwnerLiveness::Exited => {
                let last_modified_ms = std::fs::symlink_metadata(&read.path)
                    .ok()
                    .and_then(|meta| meta.modified().ok())
                    .and_then(|mtime| mtime.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                observation.stale.push(StaleRecord {
                    path: read.path,
                    bytes: read.bytes,
                    expiry: None,
                    last_modified_ms,
                });
            }
            OwnerLiveness::Expired(expiry) => observation.stale.push(StaleRecord {
                path: read.path,
                bytes: read.bytes,
                expiry: Some(expiry),
                last_modified_ms: None,
            }),
            OwnerLiveness::Alive => live.push((read.record, true)),
            OwnerLiveness::Unknown => live.push((read.record, false)),
        }
    }

    // Only a session whose owner is still the process its record names can
    // be active, and only an active session's sockets are read: a process
    // that reused one of its PIDs needn't be read at all.
    let mut listener_pids = HashSet::with_capacity(live.len() * 2);
    for (record, _) in live.iter().filter(|(_, verified)| *verified) {
        if let (Some(owner_pid), Some(owner)) =
            (record.session.owner_pid, record.owner_identity.as_ref())
            && record.session.target.is_loopback()
            && identities.get(&owner_pid) == Some(owner)
        {
            listener_pids.insert(record.session.lpm_pid);
            listener_pids.insert(owner_pid);
        }
        if let Some(launch) = record.launch.as_ref() {
            for svc in &launch.services {
                if let (Some(pid), Some(owner)) = (svc.owner_pid, svc.owner_identity.as_ref())
                    && identities.get(&pid) == Some(owner)
                {
                    listener_pids.insert(record.session.lpm_pid);
                    listener_pids.insert(pid);
                }
            }
        }
    }
    let listeners = system.listeners(&listener_pids).map(ListenersByPid::new);
    observation.listener_scan_complete = listeners.is_some();
    let ports_in_use = std::cell::OnceCell::new();
    let probes_until = std::time::Instant::now() + CONNECT_PROBE_BUDGET;
    observation.sessions = live
        .into_iter()
        .map(|(mut record, lpm_verified)| {
            let primary_state = if lpm_verified {
                endpoint_state(
                    &record,
                    listeners.as_ref(),
                    &identities,
                    system,
                    &ports_in_use,
                    probes_until,
                )
            } else {
                DevSessionState::Unverified
            };
            // Independently verify every multi-service endpoint against the
            // live process identities and listener table so crashed/stopped
            // services are never reported ready. Primary services fronted by
            // LPM (`--https`/`--network`) also require `primary_state == Active`
            // so a live LPM frontend cannot mask a stopped backend.
            let mut any_service_inconclusive = false;
            if let Some(launch) = record.launch.as_mut() {
                let lpm_pid = record.session.lpm_pid;
                for svc in &mut launch.services {
                    if !svc.ready || !lpm_verified || svc.port == 0 {
                        svc.ready = false;
                        continue;
                    }
                    let Some(listeners) = listeners.as_ref() else {
                        any_service_inconclusive = true;
                        svc.ready = false;
                        continue;
                    };
                    let owner_live = match (svc.owner_pid, svc.owner_identity.as_ref()) {
                        (Some(pid), Some(expected)) => match identities.get(&pid) {
                            Some(current) if current == expected => true,
                            Some(_) => false,
                            None if system.liveness(pid) == Some(false) => false,
                            None => {
                                any_service_inconclusive = true;
                                false
                            }
                        },
                        _ => {
                            any_service_inconclusive = true;
                            false
                        }
                    };
                    if !owner_live {
                        svc.ready = false;
                        continue;
                    }
                    let owner_pid = svc.owner_pid.expect("verified owner pid");
                    if !listeners.read_in_full(owner_pid)
                        || (svc.primary && !listeners.read_in_full(lpm_pid))
                    {
                        any_service_inconclusive = true;
                        svc.ready = false;
                        continue;
                    }
                    let owner_holds_port = listeners
                        .of(owner_pid)
                        .iter()
                        .any(|l| listener_matches_service(svc, l));
                    if svc.primary {
                        let lpm_holds_port = listeners
                            .of(lpm_pid)
                            .iter()
                            .any(|l| listener_matches_service(svc, l));
                        svc.ready = primary_state == DevSessionState::Active
                            && (owner_holds_port || lpm_holds_port);
                    } else {
                        svc.ready = owner_holds_port;
                    }
                }
            }
            let state = if record.is_no_primary() {
                if !lpm_verified || listeners.is_none() || record.unreadable_launch {
                    DevSessionState::Unverified
                } else if record
                    .launch
                    .as_ref()
                    .is_some_and(|l| l.services.iter().any(|svc| svc.ready))
                {
                    DevSessionState::Active
                } else if any_service_inconclusive {
                    DevSessionState::Unverified
                } else {
                    DevSessionState::NotListening
                }
            } else {
                primary_state
            };
            let session_listeners = match (state, listeners.as_ref()) {
                (DevSessionState::Active, Some(listeners)) => session_listeners(&record, listeners),
                _ => SessionListeners::default(),
            };
            ObservedDevSession {
                record,
                state,
                listeners: session_listeners,
            }
        })
        .collect();
    observation.sessions.sort_by(|left, right| {
        let (left, right) = (&left.record.session, &right.record.session);
        left.project_dir
            .cmp(&right.project_dir)
            .then_with(|| left.service.cmp(&right.service))
            .then_with(|| left.target.port.cmp(&right.target.port))
    });
    Ok(observation)
}

/// Staging and atomic-write temporaries start with a dot; published records
/// are visible `.json` files.
/// `.<record>-<random>.next`, a record staged before its publication.
fn is_staged_record_name(name: &std::ffi::OsStr) -> bool {
    let name = name.as_encoded_bytes();
    name.starts_with(b".") && name.ends_with(b".next")
}

fn is_published_record_name(name: &std::ffi::OsStr) -> bool {
    let name = name.as_encoded_bytes();
    !name.starts_with(b".") && name.ends_with(b".json")
}

fn expired_after(path: &Path, expiry: std::time::Duration) -> OwnerLiveness {
    if unrefreshed_for(path, expiry) {
        OwnerLiveness::Expired(expiry)
    } else {
        OwnerLiveness::Unknown
    }
}

fn lpm_process_liveness(
    record: &PersistedDevSession,
    path: &Path,
    identities: &HashMap<u32, ProcessIdentity>,
    system: &dyn SystemProbe,
) -> OwnerLiveness {
    let pid = record.session.lpm_pid;
    match record.origin() {
        RecordOrigin::Here => {}
        // Another machine, or another PID namespace sharing this LPM home:
        // its process IDs mean nothing here, only whether its launch still
        // refreshes the record.
        RecordOrigin::Elsewhere if record.host.is_some() => {
            return expired_after(path, FOREIGN_RECORD_EXPIRY);
        }
        // An older CLI on another platform never refreshes its record, so
        // only a long age retires a dead one.
        RecordOrigin::Elsewhere => {
            return expired_after(path, OLDER_FOREIGN_RECORD_EXPIRY);
        }
        // Without its own marker this process can't place a marked record.
        RecordOrigin::Unknown => return OwnerLiveness::Unknown,
    }
    match (record.lpm_identity.as_ref(), identities.get(&pid)) {
        (Some(recorded), Some(current)) if recorded == current => OwnerLiveness::Alive,
        (Some(_), Some(_)) => OwnerLiveness::Exited,
        // A record with no identity and no launch details comes from a CLI
        // from before process identities, which every CLI since prunes: its
        // PID may long since name an unrelated process.
        (None, _)
            if record.owner_identity.is_none()
                && record.launch.is_none()
                && !record.unreadable_launch =>
        {
            OwnerLiveness::Exited
        }
        _ if system.liveness(pid) == Some(false) => OwnerLiveness::Exited,
        _ => OwnerLiveness::Unknown,
    }
}

/// The scanned listeners, by owning process.
struct ListenersByPid {
    by_pid: HashMap<u32, Vec<crate::ports::ListeningPort>>,
    unread: HashSet<u32>,
}

impl ListenersByPid {
    fn new(scan: ports::PidListeners) -> Self {
        let mut by_pid: HashMap<u32, Vec<crate::ports::ListeningPort>> =
            HashMap::with_capacity(scan.rows.len());
        for listener in scan.rows {
            if let Some(pid) = listener.pid {
                by_pid.entry(pid).or_default().push(listener);
            }
        }
        Self {
            by_pid,
            unread: scan.unread,
        }
    }

    fn of(&self, pid: u32) -> &[crate::ports::ListeningPort] {
        self.by_pid.get(&pid).map_or(&[], Vec::as_slice)
    }

    /// Whether every socket of `pid` was read, so its listeners are all here.
    #[inline]
    fn read_in_full(&self, pid: u32) -> bool {
        !self.unread.contains(&pid)
    }
}

/// `ports_in_use` holds the ports a table of every user's listeners shows,
/// read at most once per scan.
fn endpoint_state(
    record: &PersistedDevSession,
    listeners: Option<&ListenersByPid>,
    identities: &HashMap<u32, ProcessIdentity>,
    system: &dyn SystemProbe,
    ports_in_use: &std::cell::OnceCell<Option<HashSet<u16>>>,
    probes_until: std::time::Instant,
) -> DevSessionState {
    let session = &record.session;
    let (Some(owner_pid), Some(owner_identity)) =
        (session.owner_pid, record.owner_identity.as_ref())
    else {
        return DevSessionState::Unverified;
    };
    if !session.target.is_loopback() {
        return DevSessionState::Unverified;
    }
    match identities.get(&owner_pid) {
        Some(current) if current == owner_identity => {}
        Some(_) => return DevSessionState::NotListening,
        None if system.liveness(owner_pid) == Some(false) => {
            return DevSessionState::NotListening;
        }
        None => return DevSessionState::Unverified,
    }
    let Some(listeners) = listeners else {
        return DevSessionState::Unverified;
    };
    if listeners
        .of(owner_pid)
        .iter()
        .any(|listener| listener_matches_session(session, listener))
    {
        // Sockets left unread could change what the session exposes.
        if listeners.read_in_full(owner_pid) && listeners.read_in_full(session.lpm_pid) {
            DevSessionState::Active
        } else {
            DevSessionState::Unverified
        }
    } else if let Some(listened) = ports_in_use
        .get_or_init(|| system.ports_in_use())
        .as_ref()
        .map(|ports| ports.contains(&session.target.port))
    {
        // A table of every user's listeners settles it with no connection,
        // which Windows would retry for seconds when refused.
        if listened {
            // Something else, or a socket the scan missed, holds the port.
            DevSessionState::Unverified
        } else {
            DevSessionState::NotListening
        }
    } else if record.is_passive_script()
        || record.unreadable_launch
        || std::time::Instant::now() >= probes_until
    {
        DevSessionState::Unverified
    } else {
        match system.connection(&session.target) {
            ports::ConnectProbe::Refused => DevSessionState::NotListening,
            // The table didn't list the owner's socket, yet the port answers,
            // holds the connection or can't be reached from here now: the
            // query missed it, another process took the port, or nothing
            // tells. None proves the session gone or confirms it.
            ports::ConnectProbe::Accepted
            | ports::ConnectProbe::NoAnswer
            | ports::ConnectProbe::Unreachable => DevSessionState::Unverified,
        }
    }
}

/// A record's bytes, read without blocking on a FIFO or device someone put
/// at the path.
fn read_record_bytes(path: &Path) -> Result<Vec<u8>, lpm_common::BoundedReadError> {
    lpm_common::read_regular_file_capped_with_metadata(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        .map(|(bytes, _)| bytes)
}

/// What identifies this machine and process namespace for as long as it
/// runs: the hardware UUID on macOS, a usable machine ID, the boot ID and
/// the PID namespace on Linux, and the machine GUID on Windows. `None`
/// where none can be read.
pub fn host_marker() -> Option<&'static str> {
    static MARKER: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    MARKER
        .get_or_init(|| {
            #[cfg(target_os = "macos")]
            {
                let mut uuid = [0u8; 16];
                let wait = libc::timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                };
                // SAFETY: `uuid` holds the 16 bytes gethostuuid writes and
                // `wait` is a valid timespec for the call.
                let status = unsafe { libc::gethostuuid(uuid.as_mut_ptr(), &wait) };
                (status == 0).then(|| format!("macos:{}", hex::encode(uuid)))
            }
            #[cfg(target_os = "linux")]
            {
                let read_id = |path: &str| {
                    lpm_common::read_text_file_capped(Path::new(path), 256)
                        .ok()
                        .map(|id| id.trim().to_owned())
                        .filter(|id| !id.is_empty())
                };
                let machine = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
                    .into_iter()
                    .find_map(|path| read_id(path).filter(|id| usable_machine_id(id)));
                let boot = read_id("/proc/sys/kernel/random/boot_id");
                let namespace = std::fs::read_link("/proc/self/ns/pid")
                    .ok()
                    .map(|link| link.to_string_lossy().into_owned());
                linux_host_marker(machine.as_deref(), boot.as_deref(), namespace.as_deref())
            }
            #[cfg(windows)]
            {
                windows_machine_guid().map(|guid| format!("windows:{guid}"))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
            {
                None
            }
        })
        .as_deref()
}

/// A Linux system's marker: its machine ID, its boot and its PID namespace,
/// each where it can be read. Every system's first PID namespace has the
/// same name, so a namespace alone is no marker. Machines cloned from one
/// image can share a machine ID, which the boot tells apart; one whose boot
/// can't be read is still marked by its machine ID, since an unmarked
/// record would be judged by process IDs that mean nothing elsewhere.
#[cfg(any(target_os = "linux", test))]
fn linux_host_marker(
    machine: Option<&str>,
    boot: Option<&str>,
    namespace: Option<&str>,
) -> Option<String> {
    let machine = machine.filter(|id| usable_machine_id(id));
    (machine.is_some() || boot.is_some()).then(|| {
        format!(
            "linux:{}:{}:{}",
            machine.unwrap_or_default(),
            boot.unwrap_or_default(),
            namespace.unwrap_or_default()
        )
    })
}

/// A machine ID as systemd writes it: 32 hex digits, not all zero, unlike
/// the `uninitialized` placeholder of an image not yet booted.
#[cfg(any(target_os = "linux", test))]
fn usable_machine_id(id: &str) -> bool {
    id.len() == 32
        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && id.bytes().any(|byte| byte != b'0')
}

/// The `MachineGuid` Windows keeps for this installation.
#[cfg(windows)]
fn windows_machine_guid() -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    };

    let wide = |text: &str| text.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = wide(r"SOFTWARE\Microsoft\Cryptography");
    let value = wide("MachineGuid");
    let mut guid = [0u16; 64];
    let mut bytes = u32::try_from(std::mem::size_of_val(&guid)).ok()?;
    // SAFETY: the key and value names are NUL-terminated UTF-16, `guid` has
    // room for `bytes` bytes and `bytes` is passed as its in/out size.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            guid.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let units = (bytes as usize / 2).min(guid.len());
    let guid = String::from_utf16(&guid[..units]).ok()?;
    let guid = guid.trim_end_matches('\0').trim();
    (!guid.is_empty()).then(|| guid.to_owned())
}

fn session_listeners(record: &PersistedDevSession, listeners: &ListenersByPid) -> SessionListeners {
    let session = &record.session;
    let owner = session
        .owner_pid
        .filter(|owner_pid| *owner_pid != session.lpm_pid)
        .map_or(&[][..], |owner_pid| listeners.of(owner_pid));
    let preview = record
        .launch
        .as_ref()
        .and_then(|launch| launch.preview.as_ref());
    let mut found = SessionListeners::default();
    for listener in listeners.of(session.lpm_pid).iter().chain(owner) {
        let family = preview.and_then(|preview| preview_family(preview, listener));
        if let Some(family) = family {
            let address = match listener.address.as_deref() {
                None => Some(match family {
                    crate::ports::ListeningAddressFamily::Ipv4 => {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                    }
                    crate::ports::ListeningAddressFamily::Ipv6 => {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                    }
                }),
                Some(address) => address.parse().ok(),
            };
            if let Some(address) = address
                && !found.preview.contains(&address)
            {
                found.preview.push(address);
            }
        }
        let serves_endpoint = listener.port == session.target.port;
        let beyond_loopback = listener.listens_on_all_interfaces()
            || listener
                .address
                .as_deref()
                .and_then(|address| address.parse::<std::net::IpAddr>().ok())
                .is_some_and(|address| !address.is_loopback());
        found.reachable_from_the_network |=
            (family.is_some() || serves_endpoint) && beyond_loopback;
    }
    if let Some(launch) = record.launch.as_ref() {
        for svc in launch
            .services
            .iter()
            .filter(|svc| svc.ready && svc.port != 0)
        {
            if let Some(pid) = svc.owner_pid {
                for listener in listeners.of(pid) {
                    if listener_matches_service(svc, listener) {
                        let beyond_loopback = listener.listens_on_all_interfaces()
                            || listener
                                .address
                                .as_deref()
                                .and_then(|address| address.parse::<std::net::IpAddr>().ok())
                                .is_some_and(|address| !address.is_loopback());
                        found.reachable_from_the_network |= beyond_loopback;
                    }
                }
            }
        }
    }
    found
}

fn listener_matches_service(
    svc: &DevServiceEndpoint,
    listener: &crate::ports::ListeningPort,
) -> bool {
    use std::net::IpAddr;

    if listener.port != svc.port {
        return false;
    }
    if listener.listens_on_all_interfaces() {
        return true;
    }
    let Some(listener_addr) = listener
        .address
        .as_deref()
        .and_then(|addr| addr.parse::<IpAddr>().ok())
    else {
        return true;
    };
    let raw_host = svc
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    match raw_host.parse::<IpAddr>() {
        Ok(expected) if !expected.is_unspecified() => listener_addr == expected,
        _ => listener_addr.is_loopback() || listener_addr.is_unspecified(),
    }
}

/// The family in which `listener` serves the preview, if it does: on the
/// published address (or its sibling family when either may serve), or on
/// any loopback or wildcard address for a record without one.
fn preview_family(
    preview: &PreviewUrl,
    listener: &crate::ports::ListeningPort,
) -> Option<crate::ports::ListeningAddressFamily> {
    use crate::ports::ListeningAddressFamily;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    if listener.port != preview.port {
        return None;
    }
    let family_of = |address: IpAddr| match address {
        IpAddr::V4(_) => ListeningAddressFamily::Ipv4,
        IpAddr::V6(_) => ListeningAddressFamily::Ipv6,
    };
    match preview.address {
        Some(address) => {
            if listener.listens_on(address, preview.port) {
                return Some(family_of(address));
            }
            let sibling = match address {
                IpAddr::V4(Ipv4Addr::LOCALHOST) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                _ => return None,
            };
            (preview.any_loopback_family && listener.listens_on(sibling, preview.port))
                .then(|| family_of(sibling))
        }
        None => {
            let loopback = listener
                .address
                .as_deref()
                .and_then(|address| address.parse::<IpAddr>().ok())
                .is_some_and(|address| address.is_loopback());
            if !(loopback || listener.listens_on_all_interfaces()) {
                return None;
            }
            listener.address_family.or_else(|| {
                listener
                    .address
                    .as_deref()
                    .and_then(|address| address.parse::<IpAddr>().ok())
                    .map(family_of)
            })
        }
    }
}

#[cfg(test)]
fn remove_record_if_unchanged(path: &Path, expected: &[u8]) -> bool {
    remove_record_if_unchanged_with(path, expected, || {}, |_| true, put_back)
}

/// Whether the file at `path` went unmodified for at least `age`.
fn unrefreshed_for(path: &Path, age: std::time::Duration) -> bool {
    std::fs::symlink_metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|elapsed| elapsed >= age)
}

/// Moves the record aside atomically before comparing it, so a record
/// published at the same path at any moment either lands after the move and
/// stays, or was moved aside and is put back. A record that can't be put
/// back stays aside, where a later prune restores it, instead of being
/// deleted.
fn remove_record_if_unchanged_with(
    path: &Path,
    expected: &[u8],
    racing: impl FnOnce(),
    still_stale: impl FnOnce(&Path) -> bool,
    restore: impl FnOnce(&Path, &Path) -> bool,
) -> bool {
    let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
        return false;
    };
    let aside = directory.join(tombstone_name(&name.to_string_lossy(), unix_time_ms()));
    if std::fs::rename(path, &aside).is_err() {
        return false;
    }
    racing();
    let unchanged =
        read_record_bytes(&aside).is_ok_and(|moved| moved == expected) && still_stale(&aside);
    if unchanged || restore(&aside, path) {
        let _ = std::fs::remove_file(&aside);
    }
    unchanged
}

/// The copies a prune left of one name, newest first: the copy moved aside
/// last was at the name last, so it is put back first and older copies give
/// way to it.
fn newest_first(mut copies: Vec<(u64, PathBuf)>) -> Vec<PathBuf> {
    copies.sort_unstable_by_key(|copy| std::cmp::Reverse(copy.0));
    copies.into_iter().map(|(_, aside)| aside).collect()
}

/// `.<record>-<ms>-<random>.prune`: hidden from discovery, and carrying the
/// time it was moved aside, which tells an interrupted prune from a running
/// one.
fn tombstone_name(record_name: &str, moved_at_ms: u64) -> String {
    format!(
        ".{record_name}-{moved_at_ms:x}-{:032x}.prune",
        rand::random::<u128>()
    )
}

fn parse_tombstone_name(name: &std::ffi::OsStr) -> Option<(&str, u64)> {
    let inner = name.to_str()?.strip_prefix('.')?.strip_suffix(".prune")?;
    let mut parts = inner.rsplitn(3, '-');
    let _random = parts.next()?;
    let moved_at_ms = u64::from_str_radix(parts.next()?, 16).ok()?;
    let record_name = parts.next()?;
    is_published_record_name(std::ffi::OsStr::new(record_name))
        .then_some((record_name, moved_at_ms))
}

/// Restores a record moved aside. `true` once `path` holds it or a newer
/// record, so the copy aside can go.
fn put_back(aside: &Path, path: &Path) -> bool {
    put_back_with(aside, path, |from, to| std::fs::hard_link(from, to))
}

fn put_back_with(
    aside: &Path,
    path: &Path,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> bool {
    match link(aside, path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => true,
        // Without hard links, only a rename that refuses to replace can put
        // it back without overwriting a record published meanwhile.
        Err(_) => match lpm_common::rename_without_replacing(aside, path) {
            Ok(moved) => moved,
            Err(error) => error.kind() == std::io::ErrorKind::AlreadyExists,
        },
    }
}

pub(crate) fn unix_time_ms() -> u64 {
    ms_since_epoch(std::time::SystemTime::now())
}

fn ms_since_epoch(at: std::time::SystemTime) -> u64 {
    at.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn listener_matches_session(
    record: &ActiveDevSession,
    listener: &crate::ports::ListeningPort,
) -> bool {
    listener.listens_on(record.target.address, record.target.port)
        && record
            .owner_pid
            .is_none_or(|owner_pid| listener.pid == Some(owner_pid))
}

#[cfg(test)]
fn read_session_record(path: &Path) -> Result<(Vec<u8>, PersistedDevSession), SkippedRecordReason> {
    let bytes = read_session_file(path)?;
    let record = serde_json::from_slice(&bytes).map_err(|_| SkippedRecordReason::Malformed)?;
    Ok((bytes, record))
}

fn read_session_file(path: &Path) -> Result<Vec<u8>, SkippedRecordReason> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| SkippedRecordReason::Unreadable)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(SkippedRecordReason::NotAFile);
    }
    read_record_bytes(path).map_err(|error| match error {
        lpm_common::BoundedReadError::TooLarge { .. } => SkippedRecordReason::Oversized,
        _ => SkippedRecordReason::Unreadable,
    })
}

#[cfg(unix)]
fn set_private_directory_permissions(path: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the directory mode"
)]
fn set_private_directory_permissions(_path: &Path) -> Result<(), LpmError> {
    Ok(())
}

/// Replaces `path` with a record only its owner can open from the moment
/// the file exists.
fn write_private_record(path: &Path, bytes: &[u8]) -> Result<(), LpmError> {
    lpm_common::write_file_atomic_with_options(
        path,
        bytes,
        lpm_common::AtomicWriteOptions::new().owner_only(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_common::LocalScheme;

    fn process_identity(value: &str) -> ProcessIdentity {
        serde_json::from_value(serde_json::Value::String(value.to_string())).unwrap()
    }

    fn persisted_session() -> PersistedDevSession {
        PersistedDevSession {
            session: ActiveDevSession {
                lpm_pid: 10,
                owner_pid: Some(20),
                project_dir: PathBuf::from("project"),
                service: Some("web".to_string()),
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
            },
            lpm_identity: Some(process_identity("lpm-10")),
            owner_identity: Some(process_identity("owner-20")),
            https_active: true,
            host: None,
            launch: None,
            unreadable_launch: false,
            has_non_null_script: false,
            has_non_false_no_primary: false,
        }
    }

    fn sample_launch() -> DevSessionLaunch {
        let identity = DevLaunchIdentity::new();
        identity.next(DevLaunchDetails {
            preview: Some(PreviewUrl {
                scheme: LocalScheme::Https,
                host: "localhost".to_string(),
                port: 9443,
                base_path: "/".to_string(),
                address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                any_loopback_family: false,
            }),
            proxy_hosts: vec!["shop.localhost".to_string()],
            network: Some(NetworkExposure {
                scheme: LocalScheme::Https,
                port: 9443,
            }),
            tunnel: Some(TunnelExposure {
                domain: Some("shop.lpm.fyi".to_string()),
                access: TunnelAccess::Protected,
            }),
            environment: Some("development".to_string()),
            task_cache: Some(TaskCachePolicy {
                cacheable_tasks: true,
                remote: RemoteTaskCachePolicy::Remote {
                    provider: "lpm".to_string(),
                    account: "0123456789abcdef0123456789abcdef".to_string(),
                    read_only: false,
                },
            }),
            ..DevLaunchDetails::new(ReadinessEvidence::ReadinessCheck)
        })
    }

    #[test]
    fn launch_details_round_trip_with_the_record() {
        let mut record = persisted_session();
        record.launch = Some(sample_launch());

        let decoded: PersistedDevSession =
            serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();

        assert_eq!(decoded, record);
    }

    #[test]
    fn a_record_without_launch_details_reads_as_an_older_cli_wrote_it() {
        let mut value = serde_json::to_value(persisted_session()).unwrap();
        assert!(value.get("launch").is_none());
        value.as_object_mut().unwrap().remove("launch");

        let decoded: PersistedDevSession = serde_json::from_value(value).unwrap();

        assert_eq!(decoded.launch, None);
    }

    #[test]
    fn launch_details_without_a_readable_id_leave_the_endpoint_readable() {
        let mut record = persisted_session();
        record.launch = Some(sample_launch());
        let mut value = serde_json::to_value(&record).unwrap();
        value["launch"]["sessionId"] = serde_json::json!("not-a-session-id");

        let decoded: PersistedDevSession = serde_json::from_value(value).unwrap();

        assert_eq!(decoded.launch, None);
        assert_eq!(decoded.session, record.session);
    }

    #[test]
    fn one_detail_a_newer_cli_shaped_differently_drops_only_itself() {
        let mut record = persisted_session();
        record.launch = Some(sample_launch());
        let mut value = serde_json::to_value(&record).unwrap();
        value["launch"]["readiness"] = serde_json::json!("probe_from_the_future");
        value["launch"]["tunnel"]["access"] = serde_json::json!("expiring");
        value["launch"]["network"] = serde_json::json!({"interfaces": ["en0"]});
        value["launch"]["taskCache"]["remote"] = serde_json::json!({"mode": "tiered"});

        let decoded: PersistedDevSession = serde_json::from_value(value).unwrap();
        let launch = decoded.launch.expect("the launch was dropped whole");
        let expected = sample_launch();

        assert_eq!(launch.readiness, ReadinessEvidence::Unknown);
        assert_eq!(launch.tunnel.unwrap().access, TunnelAccess::Unknown);
        assert_eq!(launch.network, None);
        assert_eq!(
            launch.task_cache.unwrap().remote,
            RemoteTaskCachePolicy::Unknown
        );
        assert_eq!(launch.preview, expected.preview);
        assert_eq!(launch.environment, expected.environment);
    }

    #[test]
    fn readiness_and_times_a_newer_cli_shaped_differently_drop_only_themselves() {
        let mut record = persisted_session();
        let written = sample_launch();
        record.launch = Some(written.clone());
        let mut value = serde_json::to_value(&record).unwrap();
        value["launch"]["readiness"] = serde_json::json!({"kind": "listener", "port": 5173});
        value["launch"]["startedAtMs"] = serde_json::json!("2026-12-15T10:00:00Z");
        value["launch"].as_object_mut().unwrap().remove("readyAtMs");

        let decoded: PersistedDevSession = serde_json::from_value(value).unwrap();
        let launch = decoded.launch.expect("the launch was dropped whole");

        assert_eq!(launch.session_id, written.session_id);
        assert_eq!(launch.readiness, ReadinessEvidence::Unknown);
        assert_eq!(launch.started_at_ms, None);
        assert_eq!(
            launch.ready_at_ms, None,
            "a missing readiness time read as the start of the epoch"
        );
    }

    #[test]
    fn a_tunnel_whose_domain_or_access_this_cli_cannot_read_is_still_a_tunnel() {
        let mut record = persisted_session();
        record.launch = Some(sample_launch());
        let mut value = serde_json::to_value(&record).unwrap();
        value["launch"]["tunnel"] = serde_json::json!({"domain": null, "access": "public"});

        let decoded: PersistedDevSession = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            decoded.launch.unwrap().tunnel,
            Some(TunnelExposure {
                domain: None,
                access: TunnelAccess::Public,
            })
        );

        value["launch"]["tunnel"] =
            serde_json::json!({"domain": "docs.lpm.fyi", "access": {"mode": "sso"}});
        let decoded: PersistedDevSession = serde_json::from_value(value).unwrap();
        assert_eq!(
            decoded.launch.unwrap().tunnel,
            Some(TunnelExposure {
                domain: Some("docs.lpm.fyi".to_string()),
                access: TunnelAccess::Unknown,
            })
        );
    }

    #[test]
    fn a_tunnel_a_newer_cli_wrote_in_another_shape_is_still_a_tunnel() {
        let mut record = persisted_session();
        record.launch = Some(sample_launch());
        let mut value = serde_json::to_value(&record).unwrap();
        let unknown = Some(TunnelExposure {
            domain: None,
            access: TunnelAccess::Unknown,
        });

        for tunnel in [
            serde_json::json!([{"domain": "docs.lpm.fyi"}, {"domain": "api.lpm.fyi"}]),
            serde_json::json!("docs.lpm.fyi"),
            serde_json::json!(true),
        ] {
            value["launch"]["tunnel"] = tunnel.clone();
            let decoded: PersistedDevSession = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(decoded.launch.unwrap().tunnel, unknown, "{tunnel}");
        }

        value["launch"]["tunnel"] = serde_json::Value::Null;
        let decoded: PersistedDevSession = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.launch.unwrap().tunnel, None);
    }

    #[test]
    fn a_lease_restores_its_record_after_an_older_copy_took_its_place() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let mut lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap()
        .commit()
        .unwrap();
        let older = std::fs::read(&lease.path).unwrap();
        let mut next = sample_launch();
        next.generation += 1;
        lease.republish(next).unwrap();
        let current = std::fs::read(&lease.path).unwrap();
        std::fs::write(&lease.path, &older).unwrap();

        assert!(lease.refresh().unwrap());

        assert_eq!(std::fs::read(&lease.path).unwrap(), current);
    }

    #[test]
    fn a_lease_restores_its_record_after_another_cli_deleted_it() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap()
        .commit()
        .unwrap();
        let published = std::fs::read(&lease.path).unwrap();

        assert!(!lease.refresh().unwrap());
        std::fs::remove_file(&lease.path).unwrap();
        assert!(lease.refresh().unwrap());

        assert_eq!(std::fs::read(&lease.path).unwrap(), published);
        let path = lease.path.clone();
        drop(lease);
        assert!(!path.exists());
    }

    #[test]
    fn an_older_cli_reads_the_endpoint_of_a_record_with_launch_details() {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct OlderPersistedDevSession {
            #[serde(flatten)]
            session: ActiveDevSession,
            #[serde(default)]
            https_active: bool,
        }
        let mut record = persisted_session();
        record.launch = Some(sample_launch());

        let older: OlderPersistedDevSession =
            serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();

        assert_eq!(older.session, record.session);
        assert!(older.https_active);
    }

    #[test]
    fn a_launch_is_ready_from_when_readiness_was_seen_not_when_it_was_published() {
        let identity = DevLaunchIdentity::new();
        let seen = std::time::SystemTime::now() - std::time::Duration::from_secs(90);
        let launch = identity.next(DevLaunchDetails {
            ready_at: Some(seen),
            ..DevLaunchDetails::new(ReadinessEvidence::Listener)
        });
        let seen_ms = seen
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert_eq!(launch.ready_at_ms, Some(seen_ms));

        let later = identity.next(DevLaunchDetails {
            ready_at: Some(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)),
            ..DevLaunchDetails::new(ReadinessEvidence::Listener)
        });
        assert!(
            later
                .ready_at_ms
                .is_some_and(|ready| ready <= unix_time_ms()),
            "a readiness time in the future was published"
        );
    }

    #[test]
    fn launch_generations_increase_under_one_session_id() {
        let identity = DevLaunchIdentity::new();

        let first = identity.next(DevLaunchDetails::new(ReadinessEvidence::Listener));
        let second = identity.next(DevLaunchDetails::new(ReadinessEvidence::Listener));

        assert_eq!(first.session_id, second.session_id);
        assert_eq!((first.generation, second.generation), (1, 2));
        assert_eq!(first.started_at_ms, second.started_at_ms);
        assert_ne!(DevLaunchIdentity::new().id(), identity.id());
    }

    #[test]
    fn a_tunnel_update_keeps_when_the_server_became_ready() {
        let identity = DevLaunchIdentity::new();
        let ready = identity.next(DevLaunchDetails::new(ReadinessEvidence::Listener));
        let tunnel = TunnelExposure {
            domain: Some("demo.lpm.fyi".to_string()),
            access: TunnelAccess::Public,
        };

        let updated = identity.with_tunnel(&ready, Some(tunnel.clone()));

        assert_eq!(updated.ready_at_ms, ready.ready_at_ms);
        assert_eq!(updated.generation, ready.generation + 1);
        assert_eq!(updated.tunnel, Some(tunnel));
        assert_eq!(updated.preview, ready.preview);
    }

    #[test]
    fn a_republish_whose_directory_sync_fails_restores_the_previous_record() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let identity = DevLaunchIdentity::new();
        let first = identity.next(DevLaunchDetails::new(ReadinessEvidence::Listener));
        let mut lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(first.clone()),
        )
        .unwrap()
        .commit()
        .unwrap();
        let before = std::fs::read(&lease.path).unwrap();
        let tunnel = TunnelExposure {
            domain: Some("demo.lpm.fyi".to_string()),
            access: TunnelAccess::Public,
        };

        let result = lease
            .republish_with_directory_sync(identity.with_tunnel(&first, Some(tunnel)), |_| {
                Err(std::io::Error::other("injected sync failure"))
            });

        assert!(result.is_err());
        assert_eq!(std::fs::read(&lease.path).unwrap(), before);
        assert_eq!(lease.launch(), Some(&first));
        let path = lease.path.clone();
        drop(lease);
        assert!(
            !path.exists(),
            "the lease lost track of its record after a failed republish"
        );
    }

    #[test]
    fn a_session_id_is_32_lowercase_hex_digits() {
        let id = DevSessionId::generate();
        assert_eq!(id.as_str().len(), 32);
        assert!(DevSessionId::try_from(id.as_str().to_string()).is_ok());
        assert!(DevSessionId::try_from("ABCDEF0123456789abcdef0123456789".to_string()).is_err());
        assert!(DevSessionId::try_from("../../etc/passwd".to_string()).is_err());
        assert!(DevSessionId::try_from(String::new()).is_err());
    }

    #[test]
    fn republishing_replaces_the_launch_details_and_keeps_the_endpoint() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let identity = DevLaunchIdentity::new();
        let mut lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(identity.next(DevLaunchDetails::new(ReadinessEvidence::Listener))),
        )
        .unwrap()
        .commit()
        .unwrap();
        let mut details = DevLaunchDetails::new(ReadinessEvidence::Listener);
        details.tunnel = Some(TunnelExposure {
            domain: Some("demo.lpm.fyi".to_string()),
            access: TunnelAccess::Public,
        });

        lease.republish(identity.next(details)).unwrap();

        let (_, record) = read_session_record(&lease.path).unwrap();
        let launch = record.launch.unwrap();
        assert_eq!(launch.generation, 2);
        assert_eq!(launch.tunnel.unwrap().access, TunnelAccess::Public);
        assert_eq!(record.session.target.port, 5173);
        let staged: Vec<_> = std::fs::read_dir(root.dev_sessions_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| !is_published_record_name(&entry.file_name()))
            .collect();
        assert!(staged.is_empty(), "republishing left a staged file behind");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&lease.path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "a republished record is not its owner's alone"
            );
        }
        let path = lease.path.clone();
        drop(lease);
        assert!(
            !path.exists(),
            "the lease kept a republished record on drop"
        );
    }

    fn persisted_session_listener() -> crate::ports::ListeningPort {
        crate::ports::ListeningPort {
            port: 5173,
            address: Some("127.0.0.1".to_string()),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv4),
            pid: Some(20),
            process: None,
            command: None,
            cwd: None,
            project_dir: None,
            project: None,
            framework: None,
            uptime: None,
        }
    }

    #[test]
    fn a_record_from_before_process_identities_is_pruned() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = None;
        record.owner_identity = None;
        let path = write_record(&root, "10-a.json", &record);

        let active = discover_active_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert!(active.sessions.is_empty());
        assert!(
            !path.exists(),
            "a record no CLI since process identities keeps was kept"
        );
    }

    #[test]
    fn an_older_cli_s_record_that_names_only_its_server_is_kept_while_it_runs() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = None;
        let path = write_record(&root, "10-a.json", &record);

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        observation.prune_stale_records();

        assert_eq!(observation.stale_records(), 0);
        assert!(
            path.is_file(),
            "a live session whose CLI couldn't read its own identity was taken for one from before identities"
        );
    }

    #[test]
    fn a_current_record_whose_identity_could_not_be_read_is_unverified_and_kept() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = None;
        record.launch = Some(sample_launch());
        let path = write_record(&root, "10-a.json", &record);

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert!(path.is_file());
    }

    #[test]
    fn a_record_with_launch_details_this_cli_cannot_read_is_never_taken_for_a_legacy_one() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = None;
        record.launch = Some(sample_launch());
        let mut value = serde_json::to_value(&record).unwrap();
        value["launch"]["sessionId"] = serde_json::json!({"v2": "a-future-id"});
        let path = root.dev_sessions_dir().join("10-a.json");
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        observation.prune_stale_records();

        assert_eq!(observation.stale_records(), 0);
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert!(path.is_file(), "a live newer session's record was pruned");
    }

    #[test]
    fn persisted_session_process_identities_round_trip() {
        let record = persisted_session();
        let bytes = serde_json::to_vec(&record).unwrap();

        let decoded: PersistedDevSession = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(decoded, record);
    }

    #[test]
    fn persisted_session_without_https_marker_defaults_to_plain_http() {
        let record = persisted_session();
        let mut value = serde_json::to_value(record).unwrap();
        value.as_object_mut().unwrap().remove("httpsActive");

        let decoded: PersistedDevSession = serde_json::from_value(value).unwrap();

        assert!(!decoded.https_active);
    }

    #[test]
    fn session_listener_match_rejects_a_different_loopback_address_family() {
        let record = ActiveDevSession {
            lpm_pid: 10,
            owner_pid: Some(20),
            project_dir: PathBuf::from("project"),
            service: Some("web".to_string()),
            target: LocalTarget::loopback(LocalScheme::Http, 5173),
        };
        let listener = crate::ports::ListeningPort {
            port: 5173,
            address: Some("::1".to_string()),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv6),
            pid: Some(20),
            process: None,
            command: None,
            cwd: None,
            project_dir: None,
            project: None,
            framework: None,
            uptime: None,
        };

        assert!(!listener_matches_session(&record, &listener));
    }

    #[test]
    fn session_lease_removes_its_record_on_drop() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();

        let lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            None,
        )
        .unwrap()
        .commit()
        .unwrap();
        let path = lease.path.clone();
        assert!(path.is_file());

        drop(lease);

        assert!(!path.exists());
    }

    #[test]
    fn replacement_session_is_atomic_and_survives_the_previous_lease_drop() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let old = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: Some("web".into()),
                https_active: false,
            },
            None,
        )
        .unwrap()
        .commit()
        .unwrap();

        let new = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 6173),
                owner_pid: Some(43),
                owner_identity: None,
                service: Some("web".into()),
                https_active: false,
            },
            None,
        )
        .unwrap()
        .commit()
        .unwrap();

        let records: Vec<_> = std::fs::read_dir(root.dev_sessions_dir())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(records.len(), 1);
        let record: ActiveDevSession = serde_json::from_slice(
            &lpm_common::read_file_capped(
                &records[0].path(),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(record.target.port, 6173);

        drop(old);
        assert!(new.path.exists());
        drop(new);
    }

    fn live_listener_session(
        root: &LpmRoot,
        project: &Path,
        https_active: bool,
    ) -> (std::net::TcpListener, PreparedDevSession) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pid = std::process::id();
        let prepared = PreparedDevSession::prepare_in(
            root,
            DevSessionEndpoint {
                project_dir: project,
                target: LocalTarget::loopback(LocalScheme::Http, port),
                owner_pid: Some(pid),
                owner_identity: ports::process_identity_for_pid(pid),
                service: None,
                https_active,
            },
            None,
        )
        .unwrap();
        (listener, prepared)
    }

    #[test]
    fn https_only_discovery_keeps_an_active_plain_http_session() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let (_listener, prepared) = live_listener_session(&root, &project, false);
        let lease = prepared.commit().unwrap();

        let tls_sessions = discover_local_tls_sessions_with(&root, &LiveSystem).unwrap();

        assert!(tls_sessions.is_empty());
        assert!(
            lease.path.is_file(),
            "HTTPS-only discovery deleted a live HTTP session"
        );
        assert_eq!(
            discover_active_sessions_with(&root, &LiveSystem)
                .unwrap()
                .sessions
                .len(),
            1
        );
    }

    #[test]
    fn discovery_ignores_and_keeps_a_staged_session_record() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let (_listener, prepared) = live_listener_session(&root, &project, false);

        let sessions = discover_active_sessions_with(&root, &LiveSystem).unwrap();

        assert!(
            sessions.sessions.is_empty(),
            "a staged record was listed as a session"
        );
        assert!(prepared.staged_path.is_file());
        let lease = prepared.commit().unwrap();
        assert_eq!(
            discover_active_sessions_with(&root, &LiveSystem)
                .unwrap()
                .sessions
                .len(),
            1
        );
        drop(lease);
    }

    #[cfg(unix)]
    #[test]
    fn a_launch_keeps_its_record_in_the_home_a_link_named_when_it_started() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let link = temp.path().join("lpm");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let home = resolved_home(&LpmRoot::from_dir(&link));
        let (_listener, prepared) = live_listener_session(&home, &project, false);
        let lease = prepared.commit().unwrap();

        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        // A restart publishes the launch's next record.
        let (_restarted, prepared) = live_listener_session(&home, &project, false);
        let restarted = prepared.commit().unwrap();

        for lease in [&lease, &restarted] {
            assert!(
                lease
                    .path
                    .starts_with(std::fs::canonicalize(&first).unwrap()),
                "the record follows the link to another home: {}",
                lease.path.display()
            );
        }
        assert_eq!(std::fs::read_dir(&second).unwrap().count(), 0);
        drop((lease, restarted));

        // A home not made yet under a linked folder resolves through it too.
        let unmade = resolved_home(&LpmRoot::from_dir(link.join(".lpm")));
        assert_eq!(
            unmade.root(),
            std::fs::canonicalize(&second).unwrap().join(".lpm")
        );
    }

    #[test]
    fn a_staged_record_an_older_cli_deleted_is_staged_again_on_commit() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let (_listener, prepared) = live_listener_session(&root, &project, false);
        // An older CLI's discovery deletes files it can't verify, staged
        // ones too.
        std::fs::remove_file(&prepared.staged_path).unwrap();

        let lease = prepared.commit().expect("the launch failed to publish");

        assert_eq!(
            discover_active_sessions_with(&root, &LiveSystem)
                .unwrap()
                .sessions
                .len(),
            1
        );
        drop(lease);
    }

    struct FakeSystem {
        identities: HashMap<u32, ProcessIdentity>,
        running: HashSet<u32>,
        /// Processes whose liveness the system can't tell.
        uncertain: HashSet<u32>,
        listeners: Option<Vec<crate::ports::ListeningPort>>,
        /// Processes whose sockets the listener query could not read in full.
        unread: HashSet<u32>,
        /// Whether a connection to a session's endpoint succeeds.
        connection: ports::ConnectProbe,
        /// The ports a table of every user's listeners shows, where one exists.
        ports_in_use: Option<HashSet<u16>>,
        /// How many times that table was read.
        port_tables_read: std::cell::Cell<usize>,
        /// How many connections were tried.
        probed: std::cell::Cell<usize>,
        /// The PIDs each listener query asked about.
        asked: std::cell::RefCell<Vec<HashSet<u32>>>,
        /// How long each connection attempt takes.
        probe_delay: std::time::Duration,
    }

    impl FakeSystem {
        fn healthy() -> Self {
            Self {
                identities: HashMap::from([
                    (10, process_identity("lpm-10")),
                    (20, process_identity("owner-20")),
                ]),
                running: HashSet::from([10, 20]),
                uncertain: HashSet::new(),
                listeners: Some(vec![persisted_session_listener()]),
                unread: HashSet::new(),
                connection: ports::ConnectProbe::Refused,
                ports_in_use: None,
                port_tables_read: std::cell::Cell::new(0),
                probed: std::cell::Cell::new(0),
                asked: std::cell::RefCell::default(),
                probe_delay: std::time::Duration::ZERO,
            }
        }
    }

    impl SystemProbe for FakeSystem {
        fn identities(&self, pids: &HashSet<u32>) -> HashMap<u32, ProcessIdentity> {
            self.identities
                .iter()
                .filter(|(pid, _)| pids.contains(pid))
                .map(|(pid, identity)| (*pid, identity.clone()))
                .collect()
        }

        fn liveness(&self, pid: u32) -> Option<bool> {
            if self.uncertain.contains(&pid) {
                None
            } else {
                Some(self.running.contains(&pid))
            }
        }

        fn listeners(&self, pids: &HashSet<u32>) -> Option<ports::PidListeners> {
            self.asked.borrow_mut().push(pids.clone());
            self.listeners.clone().map(|rows| ports::PidListeners {
                rows,
                unread: self.unread.clone(),
            })
        }

        fn connection(&self, _target: &LocalTarget) -> ports::ConnectProbe {
            self.probed.set(self.probed.get() + 1);
            std::thread::sleep(self.probe_delay);
            self.connection
        }

        fn ports_in_use(&self) -> Option<HashSet<u16>> {
            self.port_tables_read.set(self.port_tables_read.get() + 1);
            self.ports_in_use.clone()
        }
    }

    fn write_record(root: &LpmRoot, name: &str, record: &PersistedDevSession) -> PathBuf {
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(name);
        std::fs::write(&path, serde_json::to_vec(record).unwrap()).unwrap();
        path
    }

    fn temp_root() -> (tempfile::TempDir, LpmRoot) {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        (temp, root)
    }

    #[test]
    fn a_verified_session_with_its_listener_is_active() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(observation.sessions().len(), 1);
        assert_eq!(observation.sessions()[0].state(), DevSessionState::Active);
        assert!(observation.complete());
    }

    fn listener(pid: u32, port: u16, address: Option<&str>) -> crate::ports::ListeningPort {
        crate::ports::ListeningPort {
            port,
            address: address.map(str::to_string),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv4),
            pid: Some(pid),
            ..persisted_session_listener()
        }
    }

    fn session_with_preview(port: u16) -> PersistedDevSession {
        let mut record = persisted_session();
        let mut launch = sample_launch();
        launch.preview.as_mut().unwrap().port = port;
        record.launch = Some(launch);
        record
    }

    fn observed_with(listeners: Vec<crate::ports::ListeningPort>) -> ObservedDevSession {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &session_with_preview(9443));
        let system = FakeSystem {
            listeners: Some(listeners),
            ..FakeSystem::healthy()
        };
        let mut observation = observe_sessions_with(&root, &system).unwrap();
        observation.sessions.remove(0)
    }

    #[test]
    fn the_preview_listens_only_when_a_session_process_holds_its_port() {
        let by_lpm = observed_with(vec![
            persisted_session_listener(),
            listener(10, 9443, Some("127.0.0.1")),
        ]);
        let by_stranger = observed_with(vec![
            persisted_session_listener(),
            listener(30, 9443, Some("127.0.0.1")),
        ]);

        assert!(by_lpm.preview_listening());
        assert!(!by_lpm.reachable_from_the_network());
        assert!(!by_stranger.preview_listening());
    }

    #[test]
    fn the_preview_counts_only_the_family_of_its_published_address() {
        let ipv6 = |pid, port| crate::ports::ListeningPort {
            port,
            address: Some("::1".to_string()),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv6),
            pid: Some(pid),
            ..persisted_session_listener()
        };
        let ipv4_only = observed_with(vec![
            persisted_session_listener(),
            listener(10, 9443, Some("127.0.0.1")),
        ]);
        let wrong_family = observed_with(vec![persisted_session_listener(), ipv6(10, 9443)]);

        assert_eq!(
            ipv4_only.preview_addresses(),
            [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]
        );
        assert!(
            !wrong_family.preview_listening(),
            "a listener in another family than the published address counted as the preview"
        );
    }

    #[test]
    fn a_wildcard_listener_of_the_session_is_reachable_from_the_network() {
        let lpm_frontend =
            observed_with(vec![persisted_session_listener(), listener(10, 9443, None)]);
        let server_itself = observed_with(vec![listener(20, 5173, Some("0.0.0.0"))]);
        let stranger = observed_with(vec![persisted_session_listener(), listener(30, 5173, None)]);

        assert!(lpm_frontend.preview_listening());
        assert!(lpm_frontend.reachable_from_the_network());
        assert_eq!(server_itself.state(), DevSessionState::Active);
        assert!(server_itself.reachable_from_the_network());
        assert!(!stranger.reachable_from_the_network());
    }

    #[test]
    fn a_listener_of_the_session_on_a_network_address_is_reachable_from_the_network() {
        let on_lan_address = observed_with(vec![
            persisted_session_listener(),
            listener(20, 5173, Some("192.168.1.20")),
        ]);
        let loopback_only = observed_with(vec![
            persisted_session_listener(),
            listener(20, 5173, Some("::1")),
        ]);

        assert_eq!(on_lan_address.state(), DevSessionState::Active);
        assert!(on_lan_address.reachable_from_the_network());
        assert!(!loopback_only.reachable_from_the_network());
    }

    #[test]
    fn an_observation_by_id_checks_only_the_matching_sessions() {
        let (_temp, root) = temp_root();
        let mut wanted = persisted_session();
        wanted.launch = Some(sample_launch());
        let wanted_id = wanted.launch.as_ref().unwrap().session_id.clone();
        let mut other = persisted_session();
        other.launch = Some(sample_launch());
        write_record(&root, "10-a.json", &wanted);
        write_record(&root, "10-b.json", &other);

        let observation =
            observe_sessions_filtered(&root, &FakeSystem::healthy(), None, &|record| {
                record
                    .launch
                    .as_ref()
                    .is_some_and(|launch| launch.session_id == wanted_id)
            })
            .unwrap();

        assert_eq!(observation.sessions().len(), 1);
        assert_eq!(
            observation.sessions()[0].launch().unwrap().session_id,
            wanted_id
        );
    }

    #[test]
    fn a_failed_listener_scan_keeps_every_record() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            listeners: None,
            ..FakeSystem::healthy()
        };

        let active = discover_active_sessions_with(&root, &system)
            .unwrap()
            .sessions;
        let observation = observe_sessions_with(&root, &system).unwrap();

        assert!(active.is_empty());
        assert!(
            path.is_file(),
            "an incomplete listener scan deleted a record"
        );
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert!(!observation.listener_scan_complete());
        assert!(!observation.complete());
    }

    #[test]
    fn a_running_lpm_process_whose_identity_cannot_be_read_keeps_its_record() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            identities: HashMap::new(),
            ..FakeSystem::healthy()
        };

        let active = discover_active_sessions_with(&root, &system)
            .unwrap()
            .sessions;
        let observation = observe_sessions_with(&root, &system).unwrap();

        assert!(active.is_empty());
        assert!(path.is_file());
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert_eq!(observation.stale_records(), 0);
    }

    #[test]
    fn a_record_whose_lpm_process_can_not_be_queried_is_never_pruned() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            uncertain: HashSet::from([10, 20]),
            ..FakeSystem::healthy()
        };

        let active = discover_active_sessions_with(&root, &system)
            .unwrap()
            .sessions;
        let observation = observe_sessions_with(&root, &system).unwrap();

        assert!(active.is_empty());
        assert!(
            path.is_file(),
            "a record was pruned on an unanswered process query"
        );
        assert_eq!(observation.stale_records(), 0);
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
    }

    #[test]
    fn an_unverified_session_makes_active_discovery_incomplete() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let mut other = persisted_session();
        other.session.lpm_pid = 11;
        other.session.target.port = 6173;
        other.lpm_identity = Some(process_identity("lpm-11"));
        write_record(&root, "11-b.json", &other);
        let mut system = FakeSystem::healthy();
        system.running.insert(11);

        let discovered = discover_active_sessions_with(&root, &system).unwrap();

        assert_eq!(discovered.sessions.len(), 1);
        assert!(
            !discovered.complete,
            "a live session the scan could not verify must not count as absent"
        );
    }

    #[test]
    fn active_discovery_is_complete_when_every_session_is_verified() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());

        let discovered = discover_active_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(discovered.sessions.len(), 1);
        assert!(discovered.complete);
    }

    #[test]
    fn tls_discovery_counts_a_live_https_session_the_scan_could_not_verify() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            listeners: None,
            ..FakeSystem::healthy()
        };

        let consumers = discover_local_tls_sessions_with(&root, &system).unwrap();

        assert_eq!(
            consumers.len(),
            1,
            "an unverified HTTPS session was not counted"
        );
    }

    #[test]
    fn tls_discovery_refuses_a_directory_it_could_not_read_in_full() {
        let (_temp, root) = temp_root();
        for index in 0..=MAX_SESSION_RECORDS {
            write_record(&root, &format!("{index}-a.json"), &persisted_session());
        }

        let error = discover_local_tls_sessions_with(&root, &FakeSystem::healthy()).unwrap_err();

        assert!(
            error.to_string().contains("could not read every"),
            "{error}"
        );
    }

    #[test]
    fn tls_discovery_asks_to_try_again_while_a_prune_is_running() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let running = directory.join(tombstone_name("10-a.json", unix_time_ms()));
        std::fs::write(&running, serde_json::to_vec(&persisted_session()).unwrap()).unwrap();

        let error = discover_local_tls_sessions_with(&root, &FakeSystem::healthy()).unwrap_err();

        assert!(error.to_string().contains("try again"), "{error}");
        assert!(running.exists(), "the copy a prune holds was touched");
    }

    #[test]
    fn tls_discovery_includes_a_record_its_own_prune_put_back() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        std::fs::write(
            directory.join(tombstone_name("10-a.json", long_ago)),
            serde_json::to_vec(&persisted_session()).unwrap(),
        )
        .unwrap();

        let sessions = discover_local_tls_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(sessions.len(), 1, "the record put back was left out");
    }

    #[test]
    fn the_first_look_lists_a_session_its_own_prune_put_back() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        std::fs::write(
            directory.join(tombstone_name("10-a.json", long_ago)),
            serde_json::to_vec(&persisted_session()).unwrap(),
        )
        .unwrap();

        let (observation, stale) = observe_and_prune_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(
            observation.sessions().len(),
            1,
            "the record put back was left out"
        );
        assert!(observation.complete(), "{:?}", observation.skipped());
        assert_eq!(stale, 0);
    }

    #[test]
    fn tunnel_discovery_includes_a_record_its_own_prune_put_back() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        std::fs::write(
            directory.join(tombstone_name("10-a.json", long_ago)),
            serde_json::to_vec(&persisted_session()).unwrap(),
        )
        .unwrap();

        let active = discover_active_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert!(
            active.complete,
            "the record put back still counted as missing"
        );
        assert_eq!(active.sessions.len(), 1);
    }

    #[test]
    fn a_listener_the_scan_missed_but_that_answers_is_unverified_not_absent() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            listeners: Some(Vec::new()),
            connection: ports::ConnectProbe::Accepted,
            ..FakeSystem::healthy()
        };

        let observation = observe_sessions_with(&root, &system).unwrap();
        let discovered = discover_active_sessions_with(&root, &system).unwrap();

        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert!(!discovered.complete);
    }

    #[test]
    fn a_session_whose_processes_were_not_read_in_full_is_never_ready() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        for unread in [10, 20] {
            let system = FakeSystem {
                unread: HashSet::from([unread]),
                ..FakeSystem::healthy()
            };

            let observation = observe_sessions_with(&root, &system).unwrap();

            assert_eq!(
                observation.sessions()[0].state(),
                DevSessionState::Unverified,
                "process {unread}"
            );
        }
    }

    #[test]
    fn one_server_whose_sockets_cant_be_read_leaves_the_other_sessions_ready() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let mut other = persisted_session();
        other.session.lpm_pid = 30;
        other.session.owner_pid = Some(40);
        other.session.project_dir = PathBuf::from("other");
        other.session.target = LocalTarget::loopback(LocalScheme::Http, 5174);
        other.lpm_identity = Some(process_identity("lpm-30"));
        other.owner_identity = Some(process_identity("owner-40"));
        write_record(&root, "30-b.json", &other);
        let mut system = FakeSystem {
            unread: HashSet::from([40]),
            connection: ports::ConnectProbe::Accepted,
            ..FakeSystem::healthy()
        };
        system.identities.insert(30, process_identity("lpm-30"));
        system.identities.insert(40, process_identity("owner-40"));
        system.running.extend([30, 40]);

        let observation = observe_sessions_with(&root, &system).unwrap();

        let states: Vec<_> = observation
            .sessions()
            .iter()
            .map(|observed| (observed.record.session.lpm_pid, observed.state()))
            .collect();
        assert_eq!(
            states,
            [
                (30, DevSessionState::Unverified),
                (10, DevSessionState::Active)
            ]
        );
        assert!(observation.listener_scan_complete());
    }

    #[test]
    fn a_table_of_every_listener_decides_without_a_connection_attempt() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        for (listened, expected) in [
            (false, DevSessionState::NotListening),
            (true, DevSessionState::Unverified),
        ] {
            // A refused connection is retried for seconds on Windows, so a
            // probe there answers nothing for a closed port.
            let system = FakeSystem {
                listeners: Some(Vec::new()),
                connection: ports::ConnectProbe::NoAnswer,
                ports_in_use: Some(if listened {
                    HashSet::from([5173])
                } else {
                    HashSet::new()
                }),
                ..FakeSystem::healthy()
            };

            let observation = observe_sessions_with(&root, &system).unwrap();

            assert_eq!(observation.sessions()[0].state(), expected, "{listened}");
            assert_eq!(system.probed.get(), 0, "a connection was tried anyway");
        }
    }

    #[test]
    fn a_scan_reads_the_table_of_every_listener_once() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let mut other = persisted_session();
        other.session.lpm_pid = 30;
        other.session.owner_pid = Some(40);
        other.session.project_dir = PathBuf::from("other");
        other.session.target = LocalTarget::loopback(LocalScheme::Http, 5174);
        other.lpm_identity = Some(process_identity("lpm-30"));
        other.owner_identity = Some(process_identity("owner-40"));
        write_record(&root, "30-b.json", &other);
        let mut system = FakeSystem {
            listeners: Some(Vec::new()),
            ports_in_use: Some(HashSet::new()),
            ..FakeSystem::healthy()
        };
        system.identities.insert(30, process_identity("lpm-30"));
        system.identities.insert(40, process_identity("owner-40"));
        system.running.extend([30, 40]);

        let observation = observe_sessions_with(&root, &system).unwrap();

        assert!(
            observation
                .sessions()
                .iter()
                .all(|observed| observed.state() == DevSessionState::NotListening)
        );
        assert_eq!(
            system.port_tables_read.get(),
            1,
            "the table was read per session"
        );
    }

    #[test]
    fn a_port_that_cannot_be_reached_from_here_is_unverified_not_stopped() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            listeners: Some(Vec::new()),
            connection: ports::ConnectProbe::Unreachable,
            ..FakeSystem::healthy()
        };

        let observation = observe_sessions_with(&root, &system).unwrap();

        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
    }

    #[test]
    fn a_port_that_gives_no_answer_is_unverified_not_stopped() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            listeners: Some(Vec::new()),
            connection: ports::ConnectProbe::NoAnswer,
            ..FakeSystem::healthy()
        };

        let observation = observe_sessions_with(&root, &system).unwrap();
        let discovered = discover_active_sessions_with(&root, &system).unwrap();

        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert!(!discovered.complete);
    }

    #[test]
    fn a_listener_that_refuses_connections_is_not_listening() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            listeners: Some(Vec::new()),
            ..FakeSystem::healthy()
        };

        let observation = observe_sessions_with(&root, &system).unwrap();

        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::NotListening
        );
    }

    #[test]
    fn a_record_another_machine_keeps_refreshing_is_never_pruned_here() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.host = Some("macos:another-machine".to_string());
        let path = write_record(&root, "10-a.json", &record);
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            ..FakeSystem::healthy()
        };

        let observation = observe_sessions_with(&root, &system).unwrap();
        discover_active_sessions_with(&root, &system).unwrap();

        assert_eq!(observation.stale_records(), 0);
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert!(path.is_file(), "a record from another machine was pruned");
    }

    fn set_age(path: &Path, age: std::time::Duration) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - age)
            .unwrap();
    }

    #[test]
    fn a_record_another_host_stopped_refreshing_long_ago_is_pruned() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.host = Some("linux:machine:pid:[4026532999]".to_string());
        let path = write_record(&root, "10-a.json", &record);
        set_age(
            &path,
            FOREIGN_RECORD_EXPIRY + std::time::Duration::from_secs(60),
        );
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            ..FakeSystem::healthy()
        };

        let discovered = discover_active_sessions_with(&root, &system).unwrap();

        assert!(
            discovered.complete,
            "a container gone for good kept discovery incomplete"
        );
        assert!(
            !path.exists(),
            "the record of a container gone for good stayed"
        );
    }

    #[test]
    fn another_host_s_record_refreshed_after_the_scan_is_not_pruned() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.host = Some("linux:machine:pid:[4026532999]".to_string());
        let path = write_record(&root, "10-a.json", &record);
        set_age(
            &path,
            FOREIGN_RECORD_EXPIRY + std::time::Duration::from_secs(60),
        );
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            ..FakeSystem::healthy()
        };
        let observation = observe_sessions_with(&root, &system).unwrap();
        assert_eq!(observation.stale_records(), 1);

        set_age(&path, std::time::Duration::ZERO);

        assert_eq!(observation.prune_stale_records(), 0);
        assert!(
            path.is_file(),
            "a record its launch had just refreshed was pruned"
        );
    }

    #[test]
    fn refreshing_puts_the_record_back_in_a_records_folder_that_went_away() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap()
        .commit()
        .unwrap();
        let published = std::fs::read(&lease.path).unwrap();
        std::fs::rename(root.dev_sessions_dir(), temp.path().join("moved")).unwrap();

        assert!(lease.refresh().unwrap());

        assert_eq!(std::fs::read(&lease.path).unwrap(), published);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(root.dev_sessions_dir())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn refreshing_never_recreates_an_lpm_home_that_went_away() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap()
        .commit()
        .unwrap();
        let home = root.dev_sessions_dir().parent().unwrap().to_path_buf();
        std::fs::rename(&home, temp.path().join("moved-home")).unwrap();

        assert!(lease.refresh().is_err());

        assert!(!home.exists(), "a refresh rebuilt part of a moved LPM home");
    }

    #[test]
    fn refreshing_an_unchanged_record_renews_its_time_without_rewriting_it() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap()
        .commit()
        .unwrap();
        set_age(&lease.path, std::time::Duration::from_secs(3600));

        assert!(!lease.refresh().unwrap());

        let age = std::fs::metadata(&lease.path)
            .unwrap()
            .modified()
            .unwrap()
            .elapsed()
            .unwrap_or_default();
        assert!(age < std::time::Duration::from_secs(60), "{age:?}");
    }

    #[test]
    fn a_record_staged_long_ago_and_never_published_is_swept() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let abandoned = directory.join(".10-a.json-1.next");
        let in_flight = directory.join(".11-b.json-2.next");
        std::fs::write(&abandoned, b"{}").unwrap();
        std::fs::write(&in_flight, b"{}").unwrap();
        set_age(
            &abandoned,
            STAGED_RECORD_EXPIRY + std::time::Duration::from_secs(60),
        );

        observe_sessions_with(&root, &FakeSystem::healthy())
            .unwrap()
            .prune_stale_records();

        assert!(!abandoned.exists());
        assert!(
            in_flight.exists(),
            "a record still being published was swept"
        );
    }

    /// An identity only another platform's CLI writes.
    fn another_platform_identity() -> ProcessIdentity {
        process_identity(if cfg!(target_os = "linux") {
            "macos:7:1"
        } else {
            "linux:6f1c0d2e-boot:42"
        })
    }

    #[test]
    fn a_record_an_older_cli_wrote_on_another_platform_is_kept_for_a_day() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = Some(another_platform_identity());
        record.owner_identity = Some(another_platform_identity());
        let path = write_record(&root, "10-a.json", &record);
        // An older CLI never refreshes its record.
        set_age(
            &path,
            FOREIGN_RECORD_EXPIRY + std::time::Duration::from_secs(60),
        );
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            ..FakeSystem::healthy()
        };

        let observation = observe_sessions_with(&root, &system).unwrap();
        let discovered = discover_active_sessions_with(&root, &system).unwrap();

        assert_eq!(observation.stale_records(), 0);
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
        assert!(path.is_file(), "another platform's live record was pruned");
        assert!(
            discovered.complete,
            "another platform's session made the choice here uncertain"
        );

        // It never refreshes its record, so after a day a dead one can't
        // keep blocking `lpm cert` here.
        set_age(
            &path,
            OLDER_FOREIGN_RECORD_EXPIRY + std::time::Duration::from_secs(60),
        );
        discover_active_sessions_with(&root, &system).unwrap();
        assert!(
            !path.exists(),
            "a day-old record no system refreshes stayed"
        );
    }

    #[test]
    fn a_day_old_record_written_again_before_the_prune_is_judged_by_its_own_expiry() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = Some(another_platform_identity());
        let path = write_record(&root, "10-a.json", &record);
        set_age(
            &path,
            OLDER_FOREIGN_RECORD_EXPIRY + std::time::Duration::from_secs(60),
        );
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            ..FakeSystem::healthy()
        };
        let observation = observe_sessions_with(&root, &system).unwrap();
        assert_eq!(observation.stale_records(), 1);

        // Younger than a day, though older than another host's refresh
        // window: the record still stands.
        set_age(&path, std::time::Duration::from_secs(60 * 60));

        assert_eq!(observation.prune_stale_records(), 0);
        assert!(
            path.is_file(),
            "a record younger than its expiry was pruned by a shorter one"
        );
    }

    #[test]
    fn a_marked_record_is_of_unknown_origin_while_this_host_cannot_name_itself() {
        let mut record = persisted_session();
        record.host = Some("macos:one-machine".to_string());

        assert_eq!(record.origin_seen_from(None), RecordOrigin::Unknown);
        assert_eq!(
            record.origin_seen_from(Some("macos:one-machine")),
            RecordOrigin::Here
        );
        assert_eq!(
            record.origin_seen_from(Some("macos:another-machine")),
            RecordOrigin::Elsewhere
        );
        record.host = None;
        assert_eq!(record.origin_seen_from(None), RecordOrigin::Here);
        record.lpm_identity = Some(another_platform_identity());
        assert_eq!(record.origin_seen_from(None), RecordOrigin::Elsewhere);
        // An older CLI that couldn't read its own identity still named its
        // server's.
        record.lpm_identity = None;
        record.owner_identity = Some(another_platform_identity());
        assert_eq!(
            record.origin_seen_from(None),
            RecordOrigin::Elsewhere,
            "a record only its server's identity places elsewhere was taken for this host's"
        );
    }

    #[test]
    fn another_host_s_session_never_blocks_choosing_this_host_s_one_to_share() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let mut foreign = persisted_session();
        foreign.host = Some("linux:container:pid:[4026532999]".to_string());
        foreign.session.lpm_pid = 30;
        write_record(&root, "30-b.json", &foreign);

        let discovered = discover_active_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(discovered.sessions.len(), 1);
        assert!(
            discovered.complete,
            "a container's session made the local one uncertain to share"
        );
    }

    #[test]
    fn records_carry_this_machine_s_marker() {
        let (temp, root) = temp_root();
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: None,
                https_active: false,
            },
            None,
        )
        .unwrap()
        .commit()
        .unwrap();

        let (_, record) = read_session_record(&lease.path).unwrap();

        assert_eq!(record.host.as_deref(), host_marker());
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(record.host.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn reading_a_fifo_as_a_record_fails_without_blocking() {
        let (_temp, root) = temp_root();
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        let fifo = root.dev_sessions_dir().join("10-a.json");
        let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

        assert!(read_record_bytes(&fifo).is_err());
        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        assert_eq!(observation.skipped(), &[SkippedRecordReason::NotAFile]);
    }

    #[test]
    fn a_session_whose_server_restarted_is_not_listening_and_kept() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let mut system = FakeSystem::healthy();
        system
            .identities
            .insert(20, process_identity("restarted-owner-20"));

        let active = discover_active_sessions_with(&root, &system)
            .unwrap()
            .sessions;
        let observation = observe_sessions_with(&root, &system).unwrap();

        assert!(active.is_empty());
        assert!(path.is_file());
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::NotListening
        );
    }

    #[test]
    fn an_exited_lpm_process_leaves_a_stale_record_that_discovery_prunes() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            ..FakeSystem::healthy()
        };

        let observation = observe_sessions_with(&root, &system).unwrap();
        assert!(observation.sessions().is_empty());
        assert_eq!(observation.stale_records(), 1);
        assert!(path.is_file(), "observing removed a record");

        assert!(
            discover_active_sessions_with(&root, &system)
                .unwrap()
                .sessions
                .is_empty()
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_reused_lpm_process_id_leaves_a_stale_record() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let mut system = FakeSystem::healthy();
        system.identities.insert(10, process_identity("other-10"));

        let observation = observe_sessions_with(&root, &system).unwrap();

        assert!(observation.sessions().is_empty());
        assert_eq!(observation.stale_records(), 1);
    }

    #[test]
    fn pruning_keeps_a_record_replaced_after_the_scan_read_it() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            identities: HashMap::new(),
            running: HashSet::new(),
            ..FakeSystem::healthy()
        };
        let observation = observe_sessions_with(&root, &system).unwrap();
        let mut replacement = persisted_session();
        replacement.session.target.port = 6173;
        std::fs::write(&path, serde_json::to_vec(&replacement).unwrap()).unwrap();

        assert_eq!(observation.prune_stale_records(), 0);

        assert!(path.is_file(), "pruning deleted a concurrent replacement");
    }

    #[test]
    fn pruning_keeps_a_record_published_while_the_stale_one_is_removed() {
        let (_temp, root) = temp_root();
        let stale = persisted_session();
        let path = write_record(&root, "10-a.json", &stale);
        let stale_bytes = std::fs::read(&path).unwrap();
        let mut replacement = persisted_session();
        replacement.session.target.port = 6173;
        let replacement_bytes = serde_json::to_vec(&replacement).unwrap();

        let removed = remove_record_if_unchanged_with(
            &path,
            &stale_bytes,
            || std::fs::write(&path, &replacement_bytes).unwrap(),
            |_| true,
            put_back,
        );

        assert!(removed, "the stale record was not removed");
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(replacement_bytes),
            "pruning deleted a record published while it ran"
        );
    }

    #[test]
    fn pruning_puts_back_a_record_replaced_before_it_was_moved_aside() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let stale_bytes = std::fs::read(&path).unwrap();
        let mut replacement = persisted_session();
        replacement.session.target.port = 6173;
        let replacement_bytes = serde_json::to_vec(&replacement).unwrap();
        std::fs::write(&path, &replacement_bytes).unwrap();

        assert!(!remove_record_if_unchanged(&path, &stale_bytes));

        assert_eq!(std::fs::read(&path).ok(), Some(replacement_bytes));
        let leftovers: Vec<_> = std::fs::read_dir(root.dev_sessions_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path() != path)
            .collect();
        assert!(
            leftovers.is_empty(),
            "pruning left a file behind: {leftovers:?}"
        );
    }

    #[test]
    fn a_malformed_record_beside_a_verified_session_leaves_tunnel_discovery_incomplete() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        std::fs::write(root.dev_sessions_dir().join("11-b.json"), b"{not json").unwrap();

        let discovered = discover_active_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(discovered.sessions.len(), 1);
        assert!(
            !discovered.complete,
            "the unreadable record may belong to the session meant to be shared"
        );
    }

    #[test]
    fn tls_discovery_fails_when_a_record_cannot_be_read() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        std::fs::write(root.dev_sessions_dir().join("11-b.json"), b"{not json").unwrap();

        let error = discover_local_tls_sessions_with(&root, &FakeSystem::healthy()).unwrap_err();

        assert!(
            error.to_string().contains("could not read every"),
            "{error}"
        );
    }

    #[test]
    fn a_record_set_aside_by_an_unfinished_prune_leaves_discovery_incomplete() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let bytes = serde_json::to_vec(&persisted_session()).unwrap();
        let aside = root
            .dev_sessions_dir()
            .join(tombstone_name("11-b.json", unix_time_ms()));
        std::fs::write(&aside, &bytes).unwrap();

        let discovered = discover_active_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(discovered.sessions.len(), 1);
        assert!(
            !discovered.complete,
            "a session whose record was set aside was ruled out"
        );
        assert!(discover_local_tls_sessions_with(&root, &FakeSystem::healthy()).is_err());
    }

    #[test]
    fn a_record_set_aside_while_a_newer_one_is_published_hides_no_session() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let aside = root
            .dev_sessions_dir()
            .join(tombstone_name("10-a.json", unix_time_ms()));
        std::fs::write(&aside, b"older").unwrap();

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert!(observation.complete());
    }

    #[test]
    fn a_record_that_cannot_be_put_back_stays_aside_instead_of_being_deleted() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let stale_bytes = std::fs::read(&path).unwrap();
        let mut replacement = persisted_session();
        replacement.session.target.port = 6173;
        let replacement_bytes = serde_json::to_vec(&replacement).unwrap();
        std::fs::write(&path, &replacement_bytes).unwrap();

        let removed =
            remove_record_if_unchanged_with(&path, &stale_bytes, || {}, |_| true, |_, _| false);

        assert!(!removed);
        let aside: Vec<_> = std::fs::read_dir(root.dev_sessions_dir())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(
            std::fs::read(&aside[0]).unwrap(),
            replacement_bytes,
            "the only copy of a replacement was deleted"
        );
    }

    #[test]
    fn putting_back_without_hard_links_never_replaces_a_newer_record() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let aside = directory.join(".10-a.json-0-0.prune");
        let path = directory.join("10-a.json");
        std::fs::write(&aside, b"moved aside").unwrap();
        std::fs::write(&path, b"newer").unwrap();
        let no_links =
            |_: &Path, _: &Path| Err(std::io::Error::from(std::io::ErrorKind::Unsupported));

        assert!(put_back_with(&aside, &path, no_links));
        assert_eq!(std::fs::read(&path).unwrap(), b"newer");

        std::fs::remove_file(&path).unwrap();
        assert!(put_back_with(&aside, &path, no_links));
        assert_eq!(std::fs::read(&path).unwrap(), b"moved aside");
    }

    #[test]
    fn pruning_puts_back_a_record_an_interrupted_prune_left_aside() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let bytes = serde_json::to_vec(&persisted_session()).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 1_000;
        let interrupted = directory.join(tombstone_name("10-a.json", long_ago));
        let in_flight = directory.join(tombstone_name("11-b.json", unix_time_ms()));
        std::fs::write(&interrupted, &bytes).unwrap();
        std::fs::write(&in_flight, &bytes).unwrap();

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        assert!(observation.sessions().is_empty());
        observation.prune_stale_records();

        assert_eq!(std::fs::read(directory.join("10-a.json")).unwrap(), bytes);
        assert!(!interrupted.exists());
        assert!(
            in_flight.exists() && !directory.join("11-b.json").exists(),
            "a prune still running elsewhere was undone"
        );
    }

    #[test]
    fn of_two_copies_an_interrupted_prune_left_the_one_moved_aside_last_is_put_back() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        for _ in 0..2 {
            let older = directory.join(tombstone_name("10-a.json", long_ago));
            let newer = directory.join(tombstone_name("10-a.json", long_ago + 1_000));
            std::fs::write(&older, b"older").unwrap();
            std::fs::write(&newer, b"newer").unwrap();

            observe_sessions_with(&root, &FakeSystem::healthy())
                .unwrap()
                .prune_stale_records();

            assert_eq!(
                std::fs::read(directory.join("10-a.json")).unwrap(),
                b"newer"
            );
            assert!(!older.exists() && !newer.exists());
            std::fs::remove_file(directory.join("10-a.json")).unwrap();
        }
    }

    #[test]
    fn copies_of_one_record_are_put_back_newest_first_whatever_order_they_are_listed_in() {
        let older = (1_000, PathBuf::from("older"));
        let newer = (2_000, PathBuf::from("newer"));
        for listed in [vec![older.clone(), newer.clone()], vec![newer, older]] {
            assert_eq!(
                newest_first(listed),
                vec![PathBuf::from("newer"), PathBuf::from("older")]
            );
        }
    }

    #[test]
    fn an_older_copy_is_not_put_back_once_the_newest_one_is_gone() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        let older = directory.join(tombstone_name("10-a.json", long_ago));
        let newer = directory.join(tombstone_name("10-a.json", long_ago + 1_000));
        std::fs::write(&older, b"older").unwrap();
        std::fs::write(&newer, b"newer").unwrap();
        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        // Another prune put the newest copy back, and its launch has since
        // ended and removed it.
        std::fs::remove_file(&newer).unwrap();

        observation.prune_stale_records();

        assert!(
            !directory.join("10-a.json").exists(),
            "an older copy took the name its newer copy had"
        );
    }

    #[test]
    fn a_scan_that_listed_only_part_of_the_folder_recovers_nothing() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        for index in 0..=MAX_SESSION_RECORDS {
            write_record(&root, &format!("{index}-a.json"), &persisted_session());
        }
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        for index in 0..50 {
            let copy = directory.join(tombstone_name(&format!("{index}-gone.json"), long_ago));
            std::fs::write(copy, b"older").unwrap();
        }

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert!(observation.truncated());
        assert!(
            observation.left_aside.is_empty() && observation.superseded.is_empty(),
            "copies were recovered from a listing that may have missed newer ones"
        );
    }

    #[test]
    fn a_prune_skips_while_another_prune_holds_the_folder() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.session.lpm_pid = 99;
        let path = write_record(&root, "10-a.json", &record);
        let held = lpm_common::try_acquire_single_file_exclusive_lock_from_file(
            lpm_common::open_lock_file_nofollow(&root.dev_sessions_dir().join(PRUNE_LOCK_NAME))
                .unwrap(),
        )
        .unwrap()
        .unwrap();

        let started = std::time::Instant::now();
        let pruned = observe_sessions_with(&root, &FakeSystem::healthy())
            .unwrap()
            .prune_stale_records();

        assert_eq!(pruned, 0);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(
            path.exists(),
            "a prune ran while another one held the folder"
        );
        drop(held);
        assert_eq!(
            observe_sessions_with(&root, &FakeSystem::healthy())
                .unwrap()
                .prune_stale_records(),
            1
        );
    }

    #[test]
    fn pruning_never_recreates_an_lpm_home_that_was_moved() {
        let (temp, root) = temp_root();
        let mut record = persisted_session();
        record.session.lpm_pid = 99;
        write_record(&root, "10-a.json", &record);
        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        let home = root.dev_sessions_dir().parent().unwrap().to_path_buf();
        std::fs::rename(&home, temp.path().join("moved-home")).unwrap();

        assert_eq!(observation.prune_stale_records(), 0);

        assert!(!home.exists(), "a prune rebuilt part of a moved LPM home");
    }

    #[test]
    fn a_copy_moved_aside_since_the_scan_stops_recovery_of_its_name() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        let older = directory.join(tombstone_name("10-a.json", long_ago));
        std::fs::write(&older, b"older").unwrap();
        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        // A newer record was published and another prune moved it aside,
        // then stopped before putting it back.
        let newer = directory.join(tombstone_name("10-a.json", unix_time_ms()));
        std::fs::write(&newer, b"newer").unwrap();

        observation.prune_stale_records();

        assert!(
            !directory.join("10-a.json").exists(),
            "an older copy was put back while a newer one waited aside"
        );
        assert!(older.exists() && newer.exists());
    }

    #[test]
    fn the_listener_scan_asks_only_about_owners_whose_identity_matches() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let system = FakeSystem {
            identities: HashMap::from([
                (10, process_identity("lpm-10")),
                (20, process_identity("someone-else")),
            ]),
            ..FakeSystem::healthy()
        };

        observe_sessions_with(&root, &system).unwrap();

        assert!(
            system.asked.borrow().iter().all(|pids| !pids.contains(&20)),
            "the scan read the sockets of a process that reused the owner's PID"
        );
    }

    #[test]
    fn copies_of_a_record_wait_while_a_prune_for_its_name_is_still_running() {
        let (_temp, root) = temp_root();
        let directory = root.dev_sessions_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 60_000;
        let interrupted = directory.join(tombstone_name("10-a.json", long_ago));
        let running = directory.join(tombstone_name("10-a.json", unix_time_ms()));
        std::fs::write(&interrupted, b"older").unwrap();
        std::fs::write(&running, b"newer").unwrap();

        observe_sessions_with(&root, &FakeSystem::healthy())
            .unwrap()
            .prune_stale_records();

        assert!(!directory.join("10-a.json").exists());
        assert!(interrupted.exists() && running.exists());
    }

    #[test]
    fn a_leftover_prune_file_gives_way_to_a_record_published_since() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let published = std::fs::read(&path).unwrap();
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 1_000;
        let leftover = root
            .dev_sessions_dir()
            .join(tombstone_name("10-a.json", long_ago));
        std::fs::write(&leftover, b"older").unwrap();

        observe_sessions_with(&root, &FakeSystem::healthy())
            .unwrap()
            .prune_stale_records();

        assert_eq!(std::fs::read(&path).unwrap(), published);
        assert!(!leftover.exists());
    }

    #[test]
    fn an_old_copy_of_a_name_published_at_scan_time_never_takes_its_path() {
        let (_temp, root) = temp_root();
        let path = write_record(&root, "10-a.json", &persisted_session());
        let long_ago = unix_time_ms() - PRUNE_RECOVERY_AGE.as_millis() as u64 - 1_000;
        let leftover = root
            .dev_sessions_dir()
            .join(tombstone_name("10-a.json", long_ago));
        std::fs::write(&leftover, b"older").unwrap();
        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        // Another prune holds the published record aside, about to put it
        // back.
        std::fs::remove_file(&path).unwrap();

        observation.prune_stale_records();

        assert!(
            !path.exists(),
            "an old copy took the path of the record another prune is restoring"
        );
        assert!(!leftover.exists());
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn every_supported_platform_marks_its_records_with_its_host() {
        let marker = host_marker().expect("this host's records carry no marker");

        #[cfg(windows)]
        assert!(marker.starts_with("windows:") && marker.len() > "windows:".len());
        #[cfg(target_os = "linux")]
        assert!(marker.starts_with("linux:"));
        #[cfg(target_os = "macos")]
        assert!(marker.starts_with("macos:"));
    }

    #[test]
    fn linux_markers_tell_cloned_machines_and_their_boots_apart() {
        let machine = "4c4c4544004a4b1080354ac04f4d4a32";
        let namespace = "pid:[4026531836]";
        let one = linux_host_marker(Some(machine), Some("6f1c0d2e-boot-a"), Some(namespace));
        let clone = linux_host_marker(Some(machine), Some("6f1c0d2e-boot-b"), Some(namespace));

        assert!(one.is_some());
        assert_ne!(
            one, clone,
            "two machines cloned from one image share a marker"
        );
        assert_eq!(
            linux_host_marker(Some("uninitialized"), Some("boot"), Some(namespace)),
            linux_host_marker(None, Some("boot"), Some(namespace)),
            "a placeholder machine ID named a machine"
        );
        assert_eq!(
            linux_host_marker(Some(&"0".repeat(32)), None, Some(namespace)),
            None
        );
        assert_eq!(
            linux_host_marker(None, None, Some(namespace)),
            None,
            "a PID namespace alone named a machine"
        );
        assert_eq!(
            linux_host_marker(Some(machine), None, Some(namespace)).as_deref(),
            Some("linux:4c4c4544004a4b1080354ac04f4d4a32::pid:[4026531836]"),
            "a machine whose boot can't be read went unmarked"
        );
    }

    #[test]
    fn observation_reports_malformed_records_without_removing_them() {
        let (_temp, root) = temp_root();
        write_record(&root, "10-a.json", &persisted_session());
        let malformed = root.dev_sessions_dir().join("11-b.json");
        std::fs::write(&malformed, b"{not json").unwrap();

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert_eq!(observation.sessions().len(), 1);
        assert_eq!(observation.skipped(), &[SkippedRecordReason::Malformed]);
        assert!(!observation.complete());
        assert!(malformed.is_file());
    }

    #[test]
    fn endpoints_that_drop_connection_attempts_cannot_hold_up_a_scan_past_its_budget() {
        let (_temp, root) = temp_root();
        for index in 0..20 {
            write_record(&root, &format!("{index}-a.json"), &persisted_session());
        }
        let system = FakeSystem {
            listeners: Some(Vec::new()),
            probe_delay: std::time::Duration::from_millis(100),
            ..FakeSystem::healthy()
        };

        let started = std::time::Instant::now();
        let observation = observe_sessions_with(&root, &system).unwrap();

        assert!(
            started.elapsed() < CONNECT_PROBE_BUDGET + std::time::Duration::from_millis(600),
            "the scan took {:?}",
            started.elapsed()
        );
        let unprobed = observation
            .sessions()
            .iter()
            .filter(|session| session.state() == DevSessionState::Unverified)
            .count();
        assert!(
            unprobed >= 10,
            "only {unprobed} endpoints were left unprobed"
        );
    }

    #[test]
    fn a_short_prefix_scan_counts_records_it_could_not_read() {
        let (_temp, root) = temp_root();
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        std::fs::write(root.dev_sessions_dir().join("11-b.json"), b"{not json").unwrap();

        let observation = observe_sessions_with_id(&root, "abcd").unwrap();

        assert_eq!(observation.skipped(), &[SkippedRecordReason::Malformed]);
    }

    #[test]
    fn a_whole_id_scan_finds_an_id_spelled_with_json_escapes() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        // Starts with a letter: a digit's escape, `\u0030` to `\u0039`, ends
        // in the digit itself and would leave the ID readable as is.
        let id = "abcdef0123456789abcdef0123456789";
        let mut launch = sample_launch();
        launch.session_id = DevSessionId::try_from(id.to_owned()).unwrap();
        record.launch = Some(launch);
        let json = serde_json::to_string(&record).unwrap().replacen(
            id,
            &format!("\\u0061{}", &id[1..]),
            1,
        );
        assert!(!json.contains(id), "{json}");
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        std::fs::write(root.dev_sessions_dir().join("10-a.json"), json).unwrap();

        let observation = observe_sessions_filtered(
            &root,
            &FakeSystem::healthy(),
            Some(id.as_bytes()),
            &|record| {
                record
                    .launch
                    .as_ref()
                    .is_some_and(|launch| launch.session_id.as_str() == id)
            },
        )
        .unwrap();

        assert_eq!(observation.sessions().len(), 1, "the escaped ID was missed");
    }

    #[test]
    fn a_scan_for_one_id_counts_a_record_whose_launch_it_could_not_read() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.launch = Some(sample_launch());
        let mut value = serde_json::to_value(&record).unwrap();
        value["launch"]["sessionId"] = serde_json::json!({"v2": "a-future-id"});
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        std::fs::write(
            root.dev_sessions_dir().join("10-a.json"),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();

        let observation = observe_sessions_with_id(&root, "abcd").unwrap();

        assert_eq!(
            observation.skipped(),
            &[SkippedRecordReason::UnreadableLaunch]
        );
    }

    #[test]
    fn a_scan_for_one_id_parses_only_records_that_contain_it() {
        let (_temp, root) = temp_root();
        let mut wanted = persisted_session();
        wanted.launch = Some(sample_launch());
        let id = wanted
            .launch
            .as_ref()
            .unwrap()
            .session_id
            .as_str()
            .to_owned();
        write_record(&root, "10-a.json", &wanted);
        std::fs::write(root.dev_sessions_dir().join("11-b.json"), b"{not json").unwrap();

        let all =
            observe_sessions_filtered(&root, &FakeSystem::healthy(), None, &|_| true).unwrap();
        let one =
            observe_sessions_filtered(&root, &FakeSystem::healthy(), Some(id.as_bytes()), &|_| {
                true
            })
            .unwrap();

        assert_eq!(all.skipped(), &[SkippedRecordReason::Malformed]);
        assert!(
            one.skipped().is_empty(),
            "a record without the ID was parsed"
        );
        assert_eq!(one.sessions().len(), 1);
    }

    #[test]
    fn a_scan_for_one_id_skips_a_record_with_windows_paths_that_lacks_it() {
        let (_temp, root) = temp_root();
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        std::fs::write(
            root.dev_sessions_dir().join("11-b.json"),
            br#"{"projectDir":"C:\\code\\shop","#,
        )
        .unwrap();
        std::fs::write(
            root.dev_sessions_dir().join("12-c.json"),
            br#"{"projectDir":"D:\\code\\utils","#,
        )
        .unwrap();

        let one = observe_sessions_filtered(
            &root,
            &FakeSystem::healthy(),
            Some(b"abcdef0123456789abcdef0123456789"),
            &|_| true,
        )
        .unwrap();

        assert!(
            one.skipped().is_empty(),
            "a record whose only escapes are path separators was parsed"
        );
    }

    #[test]
    fn a_scan_for_one_id_still_reads_no_more_records_than_the_limit() {
        let (_temp, root) = temp_root();
        for index in 0..=MAX_SESSION_RECORDS {
            write_record(&root, &format!("{index}-a.json"), &persisted_session());
        }

        let observation =
            observe_sessions_filtered(&root, &FakeSystem::healthy(), None, &|_| false).unwrap();

        assert!(
            observation.truncated(),
            "records the filter skipped did not count toward the limit"
        );
        assert!(observation.sessions().is_empty());
    }

    #[test]
    fn observation_reports_a_directory_with_more_records_than_one_scan_reads() {
        let (_temp, root) = temp_root();
        for index in 0..=MAX_SESSION_RECORDS {
            write_record(&root, &format!("{index}-a.json"), &persisted_session());
        }

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert!(observation.truncated());
        assert_eq!(observation.sessions().len(), MAX_SESSION_RECORDS);
        assert!(!observation.complete());
    }

    #[test]
    fn a_missing_sessions_directory_is_a_complete_empty_observation() {
        let (_temp, root) = temp_root();

        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert!(observation.sessions().is_empty());
        assert!(observation.complete());
    }

    #[test]
    fn prepared_session_is_not_discoverable_until_commit() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let prepared = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: Some("web".into()),
                https_active: false,
            },
            None,
        )
        .unwrap();

        assert!(!prepared.path.exists());
        assert!(prepared.staged_path.exists());

        let lease = prepared.commit().unwrap();
        assert!(lease.path.exists());
    }

    #[test]
    fn failed_session_directory_sync_restores_the_previous_record() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let old = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: Some("web".into()),
                https_active: false,
            },
            None,
        )
        .unwrap()
        .commit()
        .unwrap();
        let old_bytes = old.record_bytes.clone();
        let new = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 6173),
                owner_pid: Some(43),
                owner_identity: None,
                service: Some("web".into()),
                https_active: false,
            },
            None,
        )
        .unwrap();

        let error = match new.commit_reversible_with_directory_sync(|_| {
            Err(std::io::Error::other("injected sync failure"))
        }) {
            Ok(_) => panic!("session publication unexpectedly succeeded"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("injected sync failure"));
        assert_eq!(std::fs::read(&old.path).unwrap(), old_bytes);
    }

    #[test]
    fn unfinalized_session_publication_restores_the_previous_record() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let old = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(42),
                owner_identity: None,
                service: Some("web".into()),
                https_active: false,
            },
            None,
        )
        .unwrap()
        .commit()
        .unwrap();
        let old_bytes = old.record_bytes.clone();
        let new = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 6173),
                owner_pid: Some(43),
                owner_identity: None,
                service: Some("web".into()),
                https_active: false,
            },
            None,
        )
        .unwrap();

        let publication = new.commit_reversible().unwrap();
        assert_ne!(std::fs::read(&old.path).unwrap(), old_bytes);
        publication.rollback().unwrap();

        assert_eq!(std::fs::read(&old.path).unwrap(), old_bytes);
    }

    #[test]
    fn script_session_key_keeps_dev_records_unchanged_and_separates_parallel_scripts() {
        let project = Path::new("/code/shop");
        let dev_key = session_key(project, None, None, Some("host-a"));
        let start_key = session_key(project, None, Some("start"), Some("host-a"));
        let preview_key = session_key(project, None, Some("preview"), Some("host-a"));

        assert_ne!(dev_key, start_key);
        assert_ne!(start_key, preview_key);
        assert_eq!(dev_key.len(), 24);
    }

    #[test]
    fn launch_details_round_trip_script_name_and_drop_malformed_script_leniently() {
        let identity = DevLaunchIdentity::new();
        let launch = identity.next(DevLaunchDetails {
            script: Some("start".to_string()),
            ..DevLaunchDetails::new(ReadinessEvidence::Listener)
        });
        let encoded = serde_json::to_value(&launch).unwrap();
        assert_eq!(encoded["script"], "start");

        let decoded: DevSessionLaunch = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded.script.as_deref(), Some("start"));

        let mut malformed = encoded;
        malformed["script"] = serde_json::json!(12345);
        let decoded_malformed: DevSessionLaunch = serde_json::from_value(malformed).unwrap();
        assert_eq!(decoded_malformed.script, None);
        assert_eq!(decoded_malformed.session_id, launch.session_id);
    }

    #[test]
    fn discover_active_sessions_excludes_passive_script_sessions_from_implicit_tunnel_selection() {
        let temp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(temp.path().join("lpm"));
        let project_dev = temp.path().join("web");
        let project_script = temp.path().join("storybook");
        std::fs::create_dir_all(&project_dev).unwrap();
        std::fs::create_dir_all(&project_script).unwrap();

        let dev_id = DevLaunchIdentity::new();
        let _dev_lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project_dev,
                target: LocalTarget::loopback(LocalScheme::Http, 5173),
                owner_pid: Some(std::process::id()),
                owner_identity: ports::process_identity_for_pid(std::process::id()),
                service: None,
                https_active: false,
            },
            Some(dev_id.next(DevLaunchDetails::new(ReadinessEvidence::Listener))),
        )
        .unwrap()
        .commit()
        .unwrap();

        let script_id = DevLaunchIdentity::new();
        let _script_lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project_script,
                target: LocalTarget::loopback(LocalScheme::Http, 6006),
                owner_pid: Some(std::process::id()),
                owner_identity: ports::process_identity_for_pid(std::process::id()),
                service: None,
                https_active: false,
            },
            Some(script_id.next(DevLaunchDetails {
                script: Some("storybook".to_string()),
                ..DevLaunchDetails::new(ReadinessEvidence::Listener)
            })),
        )
        .unwrap()
        .commit()
        .unwrap();

        let my_pid = std::process::id();
        let my_identity = ports::process_identity_for_pid(my_pid).unwrap();
        let mut system = FakeSystem::healthy();
        system.identities = HashMap::from([(my_pid, my_identity)]);
        system.running = HashSet::from([my_pid]);
        system.listeners = Some(vec![
            ports::ListeningPort {
                port: 5173,
                address: Some("127.0.0.1".to_string()),
                address_family: Some(ports::ListeningAddressFamily::Ipv4),
                pid: Some(my_pid),
                process: None,
                command: None,
                cwd: None,
                project_dir: None,
                project: None,
                framework: None,
                uptime: None,
            },
            ports::ListeningPort {
                port: 6006,
                address: Some("127.0.0.1".to_string()),
                address_family: Some(ports::ListeningAddressFamily::Ipv4),
                pid: Some(my_pid),
                process: None,
                command: None,
                cwd: None,
                project_dir: None,
                project: None,
                framework: None,
                uptime: None,
            },
        ]);

        // `observe_sessions_with` sees BOTH sessions for `lpm sessions`.
        let observed = observe_sessions_with(&root, &system).unwrap();
        assert_eq!(observed.sessions().len(), 2);

        // `discover_active_sessions_with` returns ONLY the native `lpm dev` session
        // so bare `lpm tunnel` never auto-selects or conflicts with passive scripts.
        let active = discover_active_sessions_with(&root, &system).unwrap();
        assert!(active.complete);
        assert_eq!(active.sessions.len(), 1);
        assert_eq!(active.sessions[0].target.port, 5173);
    }

    #[test]
    fn malformed_script_and_unreadable_launch_records_never_auto_select_for_tunnel() {
        let (_temp, root) = temp_root();
        let mut malformed_script = persisted_session();
        malformed_script.launch = Some(sample_launch());
        let mut malformed_value = serde_json::to_value(&malformed_script).unwrap();
        malformed_value["launch"]["script"] = serde_json::json!(123);
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        std::fs::write(
            root.dev_sessions_dir().join("10-malformed-script.json"),
            serde_json::to_vec(&malformed_value).unwrap(),
        )
        .unwrap();

        let active = discover_active_sessions_with(&root, &FakeSystem::healthy()).unwrap();
        assert!(
            active.sessions.is_empty(),
            "a record with a non-null malformed script must be treated as passive"
        );
        assert!(active.complete);

        let (_temp2, root2) = temp_root();
        let mut future_launch = persisted_session();
        future_launch.launch = Some(sample_launch());
        let mut future_value = serde_json::to_value(&future_launch).unwrap();
        future_value["launch"]["sessionId"] = serde_json::json!({"v2": "future"});
        std::fs::create_dir_all(root2.dev_sessions_dir()).unwrap();
        std::fs::write(
            root2.dev_sessions_dir().join("10-future.json"),
            serde_json::to_vec(&future_value).unwrap(),
        )
        .unwrap();

        let active_future = discover_active_sessions_with(&root2, &FakeSystem::healthy()).unwrap();
        assert!(
            active_future.sessions.is_empty(),
            "a record with an unreadable launch must not auto-select for tunnel"
        );
        assert!(
            !active_future.complete,
            "an active unreadable-launch record must leave tunnel discovery incomplete"
        );
    }

    #[test]
    fn observe_sessions_never_probes_passive_script_targets_with_tcp_connections() {
        let (_temp, root) = temp_root();
        let mut passive = persisted_session();
        let mut launch = sample_launch();
        launch.script = Some("start".to_string());
        passive.launch = Some(launch);
        passive.has_non_null_script = true;
        write_record(&root, "10-passive.json", &passive);

        let mut system = FakeSystem::healthy();
        system.listeners = Some(Vec::new());
        system.ports_in_use = None;

        let observation = observe_sessions_with(&root, &system).unwrap();
        assert_eq!(observation.sessions().len(), 1);
        assert_eq!(observation.sessions()[0].state, DevSessionState::Unverified);
        assert_eq!(
            system.probed.get(),
            0,
            "passive script observation must never open unsolicited TCP connections"
        );
    }

    #[test]
    fn worktree_scope_root_isolates_main_checkout_and_nested_linked_worktree() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let app = repo.join("apps/web");
        let nested_wt = repo.join(".worktrees/agent-1");
        let nested_wt_app = nested_wt.join("apps/web");
        let sibling_wt = temp.path().join("repo-wt-2");

        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&nested_wt_app).unwrap();
        std::fs::write(
            nested_wt.join(".git"),
            "gitdir: ../../.git/worktrees/agent-1\n",
        )
        .unwrap();
        std::fs::create_dir_all(&sibling_wt).unwrap();
        std::fs::write(
            sibling_wt.join(".git"),
            "gitdir: ../repo/.git/worktrees/wt-2\n",
        )
        .unwrap();

        let repo_root = worktree_scope_root(&repo);
        assert_eq!(worktree_scope_root(&app), repo_root);

        let nested_root = worktree_scope_root(&nested_wt);
        assert_eq!(worktree_scope_root(&nested_wt_app), nested_root);
        assert_ne!(
            nested_root, repo_root,
            "nested linked worktree must not collapse into parent repo"
        );

        let sibling_root = worktree_scope_root(&sibling_wt);
        assert_ne!(sibling_root, repo_root);
        assert_ne!(sibling_root, nested_root);

        // Removing the nested worktree must not cause its old path to resolve to `repo_root`.
        std::fs::remove_dir_all(&nested_wt).unwrap();
        assert_ne!(
            worktree_scope_root(&nested_wt),
            repo_root,
            "removed nested worktree path must not leak into parent repo scope"
        );

        // Non-git project subdirectory resolves to its package root.
        let nongit = temp.path().join("nongit");
        let nongit_src = nongit.join("src");
        std::fs::create_dir_all(&nongit_src).unwrap();
        std::fs::write(nongit.join("package.json"), r#"{"name":"nongit"}"#).unwrap();
        assert_eq!(
            worktree_scope_root(&nongit_src),
            worktree_scope_root(&nongit)
        );
    }

    #[test]
    fn dev_session_launch_deserializes_services_leniently() {
        let raw = serde_json::json!({
            "sessionId": "0123456789abcdef0123456789abcdef",
            "generation": 1,
            "services": [
                {"name": "web", "scheme": "http", "host": "localhost", "port": 3000, "basePath": "/", "ready": true, "primary": true},
                {"malformed": true},
                {"name": "api", "scheme": "http", "host": "::1", "port": 4000, "basePath": "/v1", "ready": true, "primary": false}
            ]
        });
        let launch: DevSessionLaunch = serde_json::from_value(raw).unwrap();
        assert_eq!(launch.services.len(), 2);
        assert_eq!(launch.services[0].name, "web");
        assert!(launch.services[0].primary);
        assert_eq!(launch.services[1].name, "api");
        assert_eq!(launch.services[1].host, "::1");
        assert!(!launch.services[1].primary);
    }

    #[test]
    fn listener_matches_service_respects_wildcard_and_specific_addresses() {
        let wildcard_svc = DevServiceEndpoint {
            name: "api".to_owned(),
            scheme: LocalScheme::Http,
            host: "0.0.0.0".to_owned(),
            port: 4000,
            base_path: "/".to_owned(),
            ready: true,
            primary: false,
            owner_pid: Some(42),
            owner_identity: None,
        };
        let lan_listener = crate::ports::ListeningPort {
            pid: Some(42),
            port: 4000,
            address: Some("0.0.0.0".to_owned()),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv4),
            ..persisted_session_listener()
        };
        let loopback_listener = crate::ports::ListeningPort {
            pid: Some(42),
            port: 4000,
            address: Some("127.0.0.1".to_owned()),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv4),
            ..persisted_session_listener()
        };
        let foreign_listener = crate::ports::ListeningPort {
            pid: Some(42),
            port: 4000,
            address: Some("10.0.0.5".to_owned()),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv4),
            ..persisted_session_listener()
        };
        assert!(listener_matches_service(&wildcard_svc, &lan_listener));
        assert!(listener_matches_service(&wildcard_svc, &loopback_listener));
        assert!(!listener_matches_service(&wildcard_svc, &foreign_listener));

        let v6_svc = DevServiceEndpoint {
            host: "::1".to_owned(),
            ..wildcard_svc
        };
        assert!(!listener_matches_service(&v6_svc, &loopback_listener));
        let v6_listener = crate::ports::ListeningPort {
            pid: Some(42),
            port: 4000,
            address: Some("::1".to_owned()),
            address_family: Some(crate::ports::ListeningAddressFamily::Ipv6),
            ..persisted_session_listener()
        };
        assert!(listener_matches_service(&v6_svc, &v6_listener));
    }

    #[test]
    fn dropping_session_lease_records_recent_history_and_respects_suppression_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        let project = dir.path().join("storefront");
        std::fs::create_dir_all(&project).unwrap();
        let canonical_project = project.canonicalize().unwrap();

        let target = LocalTarget {
            scheme: lpm_common::LocalScheme::Http,
            address: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 3000,
            base_path: String::new(),
            any_loopback_family: false,
        };

        // 1. Rolled-back publication must not record an inactive session.
        let prepared = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: target.clone(),
                owner_pid: None,
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap();
        let published = prepared.commit_reversible().unwrap();
        published.rollback().unwrap();
        assert!(read_recent_sessions(&root, unix_time_ms()).is_empty());

        // 2. Suppressed lease drop must not record an inactive session.
        let mut suppressed = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: target.clone(),
                owner_pid: None,
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap()
        .commit()
        .unwrap();
        suppressed.suppress_recent_history();
        drop(suppressed);
        assert!(read_recent_sessions(&root, unix_time_ms()).is_empty());

        // 3. Normal lease drop with exit code 1 records a recent session entry.
        let mut lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target,
                owner_pid: None,
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(sample_launch()),
        )
        .unwrap()
        .commit()
        .unwrap();
        lease.set_exit_code(Some(1));
        drop(lease);

        let recent = read_recent_sessions(&root, unix_time_ms());
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].project_dir, canonical_project);
        assert_eq!(recent[0].exit_code, Some(1));
        assert!(matches!(recent[0].relaunch, RelaunchSpec::Dev { .. }));
    }

    #[test]
    fn recent_sessions_deduplicate_per_project_and_expire_after_one_hour() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        let project = dir.path().join("app");
        let now_ms = 10_000_000_u64;
        let local_host = host_marker().map(str::to_owned);

        // Expired entry (older than 1 hour) must be pruned.
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: dir.path().join("old"),
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - RECENT_SESSION_RETENTION_MS - 1_000,
                exit_code: Some(0),
                host: local_host.clone(),
                log_file: None,
            },
            now_ms,
        );
        // Far-future timestamp (>60s ahead) must be dropped on write too.
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: dir.path().join("future"),
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms + 120_000,
                exit_code: Some(0),
                host: local_host.clone(),
                log_file: None,
            },
            now_ms,
        );
        // Foreign host record must be filtered out on read.
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: dir.path().join("other-machine"),
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 10_000,
                exit_code: Some(0),
                host: Some("foreign-host-never-matches".to_string()),
                log_file: None,
            },
            now_ms,
        );
        // Two stops for the same (project, Dev) deduplicate to the latest.
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: project.clone(),
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: Some("development".to_string()),
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 600_000,
                exit_code: Some(0),
                host: local_host.clone(),
                log_file: None,
            },
            now_ms,
        );
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: project.clone(),
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: Some("staging".to_string()),
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 120_000,
                exit_code: Some(1),
                host: local_host.clone(),
                log_file: None,
            },
            now_ms,
        );
        // A RunScript in the same project stays distinct from Dev.
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: project,
                worktree_root: None,
                relaunch: RelaunchSpec::RunScript {
                    script: "storybook".to_string(),
                    environment: None,
                    scrub_env: false,
                    no_env_check: false,
                    no_verify_deps: false,
                    has_extra_args: false,
                    launch_path: None,
                },
                stopped_at_ms: now_ms - 300_000,
                exit_code: Some(0),
                host: local_host,
                log_file: None,
            },
            now_ms,
        );

        let recent = read_recent_sessions(&root, now_ms);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].exit_code, Some(1));
        assert_eq!(recent[0].relaunch.environment(), Some("staging"));
        assert_eq!(recent[1].relaunch.script(), Some("storybook"));
    }

    #[test]
    fn recent_sessions_reject_symlink_and_oversized_files_safely() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        let recent_path = root.dev_sessions_dir().join(RECENT_SESSIONS_FILE);

        #[cfg(unix)]
        {
            let target = dir.path().join("outside.txt");
            std::fs::write(&target, "secret").unwrap();
            std::os::unix::fs::symlink(&target, &recent_path).unwrap();
            record_recent_session_in(
                &root.dev_sessions_dir(),
                RecentDevSession {
                    project_dir: dir.path().join("app"),
                    worktree_root: None,
                    relaunch: RelaunchSpec::Dev {
                        environment: None,
                        services: Vec::new(),
                        flags: DevRelaunchFlags::default(),
                    },
                    stopped_at_ms: 10_000_000,
                    exit_code: Some(0),
                    host: host_marker().map(str::to_owned),
                    log_file: None,
                },
                10_000_000,
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "secret");
            assert!(read_recent_sessions(&root, 10_000_000).is_empty());
            std::fs::remove_file(&recent_path).unwrap();
        }

        // Oversized recent file is safely reset on the next write and returns empty on read.
        std::fs::write(
            &recent_path,
            vec![b'x'; (MAX_RECENT_FILE_BYTES + 16) as usize],
        )
        .unwrap();
        assert!(read_recent_sessions(&root, 10_000_000).is_empty());
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: dir.path().join("app"),
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms: 10_000_000,
                exit_code: Some(0),
                host: host_marker().map(str::to_owned),
                log_file: None,
            },
            10_000_000,
        );
        assert_eq!(read_recent_sessions(&root, 10_000_000).len(), 1);
    }

    #[test]
    fn prune_stale_records_writes_tombstone_only_for_local_records_within_retention() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        let project = dir.path().join("killed-app");
        std::fs::create_dir_all(&project).unwrap();

        let record_path = root.dev_sessions_dir().join(format!(
            "999999-{}.json",
            session_key(&project, None, None, host_marker())
        ));
        let mut persisted = persisted_session();
        persisted.session.lpm_pid = 999_999;
        persisted.session.project_dir = project.clone();
        persisted.host = host_marker().map(str::to_owned);
        persisted.launch = Some(sample_launch());
        let bytes = serde_json::to_vec(&persisted).unwrap();
        std::fs::write(&record_path, &bytes).unwrap();

        let system = FakeSystem::healthy();
        let (observation, remaining_stale) = observe_and_prune_with(&root, &system).unwrap();
        assert_eq!(observation.stale_records(), 1);
        assert_eq!(remaining_stale, 0);
        assert!(observation.sessions().is_empty());

        let recent = read_recent_sessions(&root, unix_time_ms());
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].project_dir, project);
        assert_eq!(recent[0].exit_code, None);
    }

    #[test]
    fn session_log_filename_validator_accepts_relaunch_logs_and_rejects_traversal() {
        assert!(is_safe_session_log_filename(
            "relaunch-1798488384-a1b2c3d4.log"
        ));
        assert!(is_safe_session_log_filename("relaunch-0-deadbeef.log"));
        for bad in [
            "",
            "relaunch-.log",
            "other-123.log",
            "relaunch-123.txt",
            "../relaunch-123.log",
            "relaunch-../secret.log",
            "relaunch-a/b.log",
            "relaunch-a\\b.log",
            "relaunch-a..b.log",
            "relaunch-123\n.log",
            "relaunch-123\0.log",
            &format!("relaunch-{}.log", "a".repeat(60)),
        ] {
            assert!(
                !is_safe_session_log_filename(bad),
                "expected invalid session log filename: {bad:?}"
            );
        }
    }

    #[test]
    fn recent_session_propagates_valid_log_file_and_drops_unsafe_values() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        let project = dir.path().join("logged-app");
        std::fs::create_dir_all(&project).unwrap();

        let mut persisted = persisted_session();
        persisted.session.project_dir = project.clone();
        persisted.host = host_marker().map(str::to_owned);
        let mut launch = sample_launch();
        launch.log_file = Some("relaunch-1798488384-cafebabe.log".to_string());
        persisted.launch = Some(launch.clone());

        let valid = recent_session_from_persisted(&persisted, unix_time_ms(), Some(143)).unwrap();
        assert_eq!(
            valid.log_file.as_deref(),
            Some("relaunch-1798488384-cafebabe.log")
        );

        let mut tampered_launch = launch;
        tampered_launch.log_file = Some("../secret.log".to_string());
        persisted.launch = Some(tampered_launch);
        let stripped =
            recent_session_from_persisted(&persisted, unix_time_ms(), Some(143)).unwrap();
        assert_eq!(stripped.log_file, None);

        // Tampered recent-sessions.jsonl on disk must also drop unsafe log_file values.
        let now_ms = unix_time_ms();
        record_recent_session_in(
            &root.dev_sessions_dir(),
            RecentDevSession {
                project_dir: project,
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms,
                exit_code: Some(0),
                host: host_marker().map(str::to_owned),
                log_file: Some("../escape.log".to_string()),
            },
            now_ms,
        );
        let loaded = read_recent_sessions(&root, now_ms);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].log_file, None);
    }

    #[cfg(unix)]
    #[test]
    fn stop_dev_session_returns_already_stopped_when_record_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        let target = StopSessionTarget {
            id: DevSessionId::generate(),
            generation: 1,
            expected_pid: 999_999,
            expected_identity: serde_json::from_str("\"macos:1:1\"").unwrap(),
            expected_controller_sessions: 1,
        };
        assert_eq!(
            stop_dev_session(&root, &target).unwrap(),
            StopSessionOutcome::AlreadyStopped
        );
    }

    #[cfg(unix)]
    #[test]
    fn stop_dev_session_rejects_foreign_host_self_pid_generation_mismatch_and_duplicate_ids() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        let project = dir.path().join("stoppable-app");
        std::fs::create_dir_all(&project).unwrap();
        let my_pid = std::process::id();
        let my_identity = ports::process_identity_for_pid(my_pid).expect("self process identity");

        // Foreign host record must be rejected.
        let foreign_launch = sample_launch();
        let mut foreign = persisted_session();
        foreign.session.lpm_pid = my_pid;
        foreign.session.project_dir = project.clone();
        foreign.host = Some("other-host-never-local".to_string());
        foreign.lpm_identity = Some(my_identity.clone());
        foreign.launch = Some(foreign_launch.clone());
        let foreign_path = root.dev_sessions_dir().join("foreign.json");
        std::fs::write(&foreign_path, serde_json::to_vec(&foreign).unwrap()).unwrap();
        let err = stop_dev_session(
            &root,
            &StopSessionTarget {
                id: foreign_launch.session_id.clone(),
                generation: foreign_launch.generation,
                expected_pid: my_pid,
                expected_identity: my_identity.clone(),
                expected_controller_sessions: 1,
            },
        )
        .unwrap_err();
        assert!(err.contains("another host"), "unexpected error: {err}");
        let _ = std::fs::remove_file(&foreign_path);

        // Self PID must be rejected by the protected-PID guard specifically.
        let self_launch = sample_launch();
        let mut self_rec = persisted_session();
        self_rec.session.lpm_pid = my_pid;
        self_rec.session.project_dir = project;
        self_rec.host = host_marker().map(str::to_owned);
        self_rec.lpm_identity = Some(my_identity.clone());
        self_rec.launch = Some(self_launch.clone());
        let self_path = root.dev_sessions_dir().join("self.json");
        std::fs::write(&self_path, serde_json::to_vec(&self_rec).unwrap()).unwrap();
        let self_err = stop_dev_session(
            &root,
            &StopSessionTarget {
                id: self_launch.session_id.clone(),
                generation: self_launch.generation,
                expected_pid: my_pid,
                expected_identity: my_identity.clone(),
                expected_controller_sessions: 1,
            },
        )
        .unwrap_err();
        assert!(
            self_err.contains("Refusing to stop this session process"),
            "unexpected self-PID error: {self_err}"
        );

        // Generation mismatch must report session changed rather than AlreadyStopped.
        let gen_err = stop_dev_session(
            &root,
            &StopSessionTarget {
                id: self_launch.session_id.clone(),
                generation: self_launch.generation + 1,
                expected_pid: my_pid,
                expected_identity: my_identity.clone(),
                expected_controller_sessions: 1,
            },
        )
        .unwrap_err();
        assert!(
            gen_err.contains("changed"),
            "unexpected generation-mismatch error: {gen_err}"
        );

        // Duplicate IDs across two records must be rejected even when generations differ.
        let dup_path = root.dev_sessions_dir().join("self-dup.json");
        let mut dup_rec = self_rec;
        dup_rec.launch.as_mut().unwrap().generation += 1;
        std::fs::write(&dup_path, serde_json::to_vec(&dup_rec).unwrap()).unwrap();
        let dup_err = stop_dev_session(
            &root,
            &StopSessionTarget {
                id: self_launch.session_id,
                generation: self_launch.generation,
                expected_pid: my_pid,
                expected_identity: my_identity,
                expected_controller_sessions: 1,
            },
        )
        .unwrap_err();
        assert!(
            dup_err.contains("Multiple session records"),
            "unexpected duplicate-id error: {dup_err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stop_dev_session_rejects_non_lpm_executable_identity_drift_and_shared_controllers() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();
        let project = dir.path().join("child-app");
        std::fs::create_dir_all(&project).unwrap();

        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let child_pid = child.id();
        let child_identity =
            ports::process_identity_for_pid(child_pid).expect("child process identity");

        let child_launch = sample_launch();
        let mut child_rec = persisted_session();
        child_rec.session.lpm_pid = child_pid;
        child_rec.session.project_dir = project;
        child_rec.host = host_marker().map(str::to_owned);
        child_rec.lpm_identity = Some(child_identity.clone());
        child_rec.launch = Some(child_launch.clone());
        let child_path = root.dev_sessions_dir().join("child-a.json");
        std::fs::write(&child_path, serde_json::to_vec(&child_rec).unwrap()).unwrap();

        // Public stop_dev_session refuses non-lpm executables like /bin/sleep.
        let non_lpm_err = stop_dev_session(
            &root,
            &StopSessionTarget {
                id: child_launch.session_id.clone(),
                generation: child_launch.generation,
                expected_pid: child_pid,
                expected_identity: child_identity.clone(),
                expected_controller_sessions: 1,
            },
        )
        .unwrap_err();
        assert!(
            non_lpm_err.contains("not an LPM session controller"),
            "expected non-lpm rejection, got: {non_lpm_err}"
        );

        // Mismatched expected_identity (record replaced after render) is rejected without signaling.
        let drift_err = stop_dev_session_with(
            &root,
            &StopSessionTarget {
                id: child_launch.session_id.clone(),
                generation: child_launch.generation,
                expected_pid: child_pid,
                expected_identity: serde_json::from_str("\"macos:0:0\"").unwrap(),
                expected_controller_sessions: 1,
            },
            |_| ControllerCheck::Verified,
        )
        .unwrap_err();
        assert!(
            drift_err.contains("changed"),
            "expected identity drift error, got: {drift_err}"
        );

        // Second record sharing the same controller PID blocks stop unless expected_controller_sessions >= 2.
        let sibling_launch = sample_launch();
        let mut sibling_rec = child_rec.clone();
        sibling_rec.launch = Some(sibling_launch);
        let sibling_path = root.dev_sessions_dir().join("child-b.json");
        std::fs::write(&sibling_path, serde_json::to_vec(&sibling_rec).unwrap()).unwrap();
        let shared_err = stop_dev_session_with(
            &root,
            &StopSessionTarget {
                id: child_launch.session_id.clone(),
                generation: child_launch.generation,
                expected_pid: child_pid,
                expected_identity: child_identity.clone(),
                expected_controller_sessions: 1,
            },
            |_| ControllerCheck::Verified,
        )
        .unwrap_err();
        assert!(
            shared_err.contains("shares this command"),
            "expected shared-controller error, got: {shared_err}"
        );

        // Adding a third sibling also blocks when only 2 sessions were approved.
        let third_launch = sample_launch();
        let mut third_rec = child_rec.clone();
        third_rec.launch = Some(third_launch);
        let third_path = root.dev_sessions_dir().join("child-c.json");
        std::fs::write(&third_path, serde_json::to_vec(&third_rec).unwrap()).unwrap();
        let third_err = stop_dev_session_with(
            &root,
            &StopSessionTarget {
                id: child_launch.session_id.clone(),
                generation: child_launch.generation,
                expected_pid: child_pid,
                expected_identity: child_identity.clone(),
                expected_controller_sessions: 2,
            },
            |_| ControllerCheck::Verified,
        )
        .unwrap_err();
        assert!(
            third_err.contains("shares this command"),
            "expected third-sibling error, got: {third_err}"
        );
        let _ = std::fs::remove_file(&third_path);

        // A same-PID local record missing `lpm_identity` must fail closed before signaling.
        let unverified_launch = sample_launch();
        let mut unverified_rec = child_rec;
        unverified_rec.lpm_identity = None;
        unverified_rec.launch = Some(unverified_launch);
        let unverified_path = root.dev_sessions_dir().join("child-unverified.json");
        std::fs::write(
            &unverified_path,
            serde_json::to_vec(&unverified_rec).unwrap(),
        )
        .unwrap();
        let unverified_err = stop_dev_session_with(
            &root,
            &StopSessionTarget {
                id: child_launch.session_id.clone(),
                generation: child_launch.generation,
                expected_pid: child_pid,
                expected_identity: child_identity.clone(),
                expected_controller_sessions: 3,
            },
            |_| ControllerCheck::Verified,
        )
        .unwrap_err();
        assert!(
            unverified_err.contains("unverified identity"),
            "expected unverified same-PID rejection, got: {unverified_err}"
        );
        let _ = std::fs::remove_file(&unverified_path);

        // Removing the target record while a sibling remains returns TargetMissing (AlreadyStopped).
        let missing_target_check = inspect_controller_records(
            &root,
            &StopSessionTarget {
                id: DevSessionId::generate(),
                generation: 1,
                expected_pid: child_pid,
                expected_identity: child_identity.clone(),
                expected_controller_sessions: 2,
            },
        )
        .unwrap();
        assert!(matches!(
            missing_target_check,
            ControllerRecordsCheck::TargetMissing
        ));

        // Corrupt published record fails closed during controller inspection.
        let corrupt_path = root.dev_sessions_dir().join("corrupt.json");
        std::fs::write(&corrupt_path, b"not-json").unwrap();
        assert!(
            inspect_controller_records(
                &root,
                &StopSessionTarget {
                    id: child_launch.session_id.clone(),
                    generation: child_launch.generation,
                    expected_pid: child_pid,
                    expected_identity: child_identity.clone(),
                    expected_controller_sessions: 2,
                },
            )
            .is_err()
        );
        let _ = std::fs::remove_file(&corrupt_path);

        // With expected_controller_sessions = 2 and a reaper thread, identity-bound SIGTERM cleanly stops the child.
        let reaper = std::thread::spawn(move || child.wait().expect("wait child"));
        let outcome = stop_dev_session_with(
            &root,
            &StopSessionTarget {
                id: child_launch.session_id,
                generation: child_launch.generation,
                expected_pid: child_pid,
                expected_identity: child_identity,
                expected_controller_sessions: 2,
            },
            |_| ControllerCheck::Verified,
        )
        .unwrap();
        let status = reaper.join().expect("join reaper");
        assert_eq!(outcome, StopSessionOutcome::Stopped);
        assert!(!status.success(), "child should have exited from SIGTERM");

        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                proc_bsd_comm_is_lpm(std::process::id()),
                ControllerCheck::NotLpm
            );
            assert_eq!(proc_bsd_comm_is_lpm(child_pid), ControllerCheck::NotFound);
        }

        assert!(is_lpm_controller_executable_path(Path::new(
            "/usr/local/bin/lpm"
        )));
        assert!(is_lpm_controller_executable_path(Path::new(
            "/tmp/target/debug/lpm-rs"
        )));
        assert!(is_lpm_controller_executable_path(Path::new(
            "/usr/local/bin/lpm (deleted)"
        )));
        assert!(is_lpm_controller_executable_name("lpm"));
        assert!(is_lpm_controller_executable_name("lpm-rs"));
        assert!(!is_lpm_controller_executable_path(Path::new("/bin/sleep")));
    }

    #[cfg(unix)]
    #[test]
    fn verify_dev_sessions_dir_owned_rejects_symlinks_and_world_writable_dirs() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(verify_dev_sessions_dir_owned(&real_dir).unwrap());
        assert!(!verify_dev_sessions_dir_owned(&dir.path().join("missing")).unwrap());

        let link_dir = dir.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(verify_dev_sessions_dir_owned(&link_dir).is_err());

        let world_dir = dir.path().join("world");
        std::fs::create_dir(&world_dir).unwrap();
        std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify_dev_sessions_dir_owned(&world_dir).is_err());
    }

    #[test]
    fn dev_session_lease_republish_preserves_validated_log_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        let project = dir.path().join("republish-app");
        std::fs::create_dir_all(&project).unwrap();

        let identity = DevLaunchIdentity::new();
        let mut initial = identity.next(DevLaunchDetails::new(ReadinessEvidence::Listener));
        initial.log_file = Some("relaunch-1798488384-11223344.log".to_string());

        let mut lease = PreparedDevSession::prepare_in(
            &root,
            DevSessionEndpoint {
                project_dir: &project,
                target: LocalTarget::loopback(LocalScheme::Http, 4321),
                owner_pid: None,
                owner_identity: None,
                service: None,
                https_active: false,
            },
            Some(initial),
        )
        .unwrap()
        .commit()
        .unwrap();

        assert_eq!(
            active_session_log_files(&root),
            Some(HashSet::from([
                "relaunch-1798488384-11223344.log".to_string()
            ]))
        );

        let mut replacement = identity.next(DevLaunchDetails::new(ReadinessEvidence::Listener));
        replacement.log_file = None;
        lease.republish(replacement).unwrap();
        assert_eq!(
            lease.launch().and_then(|l| l.log_file.as_deref()),
            Some("relaunch-1798488384-11223344.log")
        );
        lease.suppress_recent_history();
    }

    #[test]
    fn active_session_log_files_returns_none_on_corrupt_or_unreadable_launch_records() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("home"));
        std::fs::create_dir_all(root.dev_sessions_dir()).unwrap();

        let corrupt_path = root.dev_sessions_dir().join("corrupt.json");
        std::fs::write(&corrupt_path, b"not-json").unwrap();
        assert!(active_session_log_files(&root).is_none());
        std::fs::remove_file(&corrupt_path).unwrap();

        // A record whose `launch` cannot be parsed (e.g. invalid `sessionId` from a
        // newer/malformed CLI while still carrying `logFile`) sets `unreadable_launch = true`
        // and must make the protection scan return `None` so pruning skips deletion.
        let mut persisted = persisted_session();
        persisted.launch = Some(sample_launch());
        let mut raw_value = serde_json::to_value(&persisted).unwrap();
        raw_value["launch"]["sessionId"] = serde_json::json!("not-a-valid-session-id");
        raw_value["launch"]["logFile"] = serde_json::json!("relaunch-1798488384-deadbeef.log");
        let unreadable_path = root.dev_sessions_dir().join("unreadable-launch.json");
        std::fs::write(&unreadable_path, serde_json::to_vec(&raw_value).unwrap()).unwrap();
        assert!(active_session_log_files(&root).is_none());
    }
}
