//! One read-only snapshot of the running sessions, shared by the terminal
//! list, `--json` and the menu.

use crate::cache_check::{self, CheckOutcome, RemoteCacheCheck, ServiceStatus};
use crate::label::{BranchLabel, LabelCache, ProjectLabel, sanitize_label};
use lpm_common::{LocalScheme, LpmError, LpmRoot};
use lpm_runner::dev_session::{
    DevSessionId, DevSessionObservation, DevSessionState, ObservedDevSession, ReadinessEvidence,
    RecentDevSession, RelaunchSpec, RemoteTaskCachePolicy, TaskCachePolicy, TunnelAccess,
};
use lpm_runner::ports::ProcessIdentity;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// Everything one scan found.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub sessions: Vec<SessionView>,
    pub inactive: Vec<InactiveSessionView>,
    pub discovery: Discovery,
    pub observed_at_ms: u64,
}

/// One recently stopped `lpm dev` / `lpm run` session shown in the Inactive
/// sessions section (last 1 hour).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InactiveSessionView {
    pub project_dir: PathBuf,
    pub worktree_root: Option<PathBuf>,
    pub project: ProjectLabel,
    pub show_folder: bool,
    pub distinct_folder: Option<String>,
    /// Sanitized script name for display when `relaunch` is `RunScript`.
    pub script: Option<String>,
    pub relaunch: RelaunchSpec,
    pub stopped_at_ms: u64,
    pub exit_code: Option<i32>,
    pub log_file: Option<String>,
}

impl InactiveSessionView {
    /// True when the process exited with a non-zero failure exit code (not a
    /// normal stop via exit 0, SIGHUP 129, SIGINT 130, or SIGTERM 143).
    pub fn is_failure_exit(&self) -> bool {
        matches!(
            self.exit_code,
            Some(code) if code != 0 && code != 129 && code != 130 && code != 143
        )
    }

    /// The secondary status line shown under the project title, e.g.
    /// `"Stopped 6 min ago"` or `"Exited with code 1 · 38 min ago"`.
    pub fn status_text(&self, now_ms: u64) -> String {
        let elapsed = ago(now_ms, self.stopped_at_ms);
        if let Some(code) = self.exit_code
            && self.is_failure_exit()
        {
            format!("Exited with code {code} · {elapsed}")
        } else {
            format!("Stopped {elapsed}")
        }
    }

    /// Folder disambiguator shown when two inactive checkouts share a name and branch.
    pub fn shown_folder(&self) -> Option<&str> {
        if !self.show_folder {
            return None;
        }
        match &self.distinct_folder {
            Some(folder) => Some(folder.as_str()),
            None => {
                (self.project.folder != self.project.name).then_some(self.project.folder.as_str())
            }
        }
    }
}

/// How complete the scan was.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Discovery {
    pub listener_scan_complete: bool,
    pub truncated: bool,
    pub skipped_records: usize,
    pub unreadable_entries: usize,
    pub stale_records: usize,
}

impl Snapshot {
    /// How many sessions are in each state: the running ones, then those
    /// with a closed port and not verified when there are any.
    pub fn summary(&self) -> String {
        let count = |state| {
            self.sessions
                .iter()
                .filter(|session| session.state == state)
                .count()
        };
        let mut summary = format!("{} running", count(SessionState::Ready));
        for (state, label) in [
            (SessionState::NotListening, "port closed"),
            (SessionState::Unverified, "not verified"),
        ] {
            let sessions = count(state);
            if sessions > 0 {
                summary.push_str(&format!(", {sessions} {label}"));
            }
        }
        summary
    }

    /// For each session, whether its row shows its cache badge: only the
    /// first of a checkout's sessions with one badge does, so a checkout's
    /// cache shows once.
    pub fn cache_badge_rows(&self) -> Vec<bool> {
        let mut shown: HashMap<&std::path::Path, Vec<&CacheBadge>> =
            HashMap::with_capacity(self.sessions.len());
        self.sessions
            .iter()
            .map(|session| {
                let Some(badge) = session.cache.as_ref() else {
                    return false;
                };
                let in_checkout = shown.entry(session.project_dir.as_path()).or_default();
                if in_checkout.contains(&badge) {
                    false
                } else {
                    in_checkout.push(badge);
                    true
                }
            })
            .collect()
    }
}

impl Discovery {
    /// Whether every record was read and every listener checked.
    pub fn complete(&self) -> bool {
        self.listener_scan_complete
            && !self.truncated
            && self.skipped_records == 0
            && self.unreadable_entries == 0
    }
}

/// What the scan verified about one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Its server owns its listener and passed the launch's readiness check.
    Ready,
    /// Its LPM process runs, but the server exited or stopped listening.
    NotListening,
    /// A process or the listener table could not be checked.
    Unverified,
}

impl SessionState {
    /// The machine-readable name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NotListening => "not_listening",
            Self::Unverified => "unverified",
        }
    }

    /// The name shown beside a session.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::NotListening => "Port closed",
            Self::Unverified => "Unverified",
        }
    }
}

/// Validated service endpoint view rebuilt from structured endpoint parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceView {
    pub name: String,
    pub url: String,
    pub port: u16,
    pub ready: bool,
    pub primary: bool,
}

/// One running `lpm dev` session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionView {
    /// The launch's ID, absent from records of CLIs that predate Sessions.
    pub id: Option<DevSessionId>,
    pub generation: Option<u64>,
    pub project_dir: PathBuf,
    pub project: ProjectLabel,
    /// Whether the folder must be shown to tell this session from another
    /// with the same name and branch, or because the branch is unknown.
    pub show_folder: bool,
    /// The folder with as many of its parents as tell it from another
    /// session's folder of the same name, when the name alone doesn't.
    pub distinct_folder: Option<String>,
    pub service: Option<String>,
    pub services: Vec<ServiceView>,
    pub script: Option<String>,
    /// True when the underlying record is a passive script session (including
    /// malformed/unprintable script values that `script` sanitized away).
    pub is_passive_script: bool,
    /// Worktree scope root captured when the session was published.
    pub worktree_root: Option<PathBuf>,
    pub state: SessionState,
    pub readiness: Option<ReadinessEvidence>,
    pub started_at_ms: Option<u64>,
    pub ready_at_ms: Option<u64>,
    pub preview: Option<Preview>,
    pub proxy_hosts: Vec<String>,
    pub environment: Option<String>,
    pub lan: Option<LanAccess>,
    pub tunnel: Option<Tunnel>,
    pub cache: Option<CacheBadge>,
    /// Validated basename of the detached relaunch log under `sessions/logs/`,
    /// present when launched from the menu bar.
    pub log_file: Option<String>,
    /// PID of the `lpm` controller process that published this session.
    pub lpm_pid: u32,
    /// Kernel process identity of the `lpm` controller process, used to bind
    /// stop actions to the exact observed process.
    pub lpm_identity: Option<ProcessIdentity>,
    /// True when the record originated on this host (not a shared home on another machine).
    pub local_origin: bool,
    /// Number of live sessions in this snapshot that share this session's local
    /// `lpm` controller process (`> 1` for parallel multi-script commands).
    pub shared_controller_sessions: usize,
}

/// The browser-facing local URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub url: String,
    /// The URL's host, checked again before the URL is opened.
    pub host: String,
    pub scheme: LocalScheme,
    pub port: u16,
    pub base_path: String,
    /// Whether one of the session's own processes holds the URL's port.
    pub listening: bool,
    /// The addresses on which it does; an unspecified address stands for
    /// every address in its family.
    pub listeners: Vec<std::net::IpAddr>,
    /// The session's own processes: its LPM process and its server.
    pub owners: Vec<u32>,
}

/// How other devices on the local network can reach a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanAccess {
    /// LPM serves it on the local network (`lpm dev --network`).
    Lpm { scheme: LocalScheme, port: u16 },
    /// The server itself listens beyond this computer: on every interface
    /// or on a network address.
    Server,
}

/// A relay tunnel that forwards to a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// The public domain, `None` when the published one isn't a valid host
    /// name. The tunnel stays listed either way: public reach is never hidden.
    pub domain: Option<String>,
    pub access: TunnelAccess,
}

/// What a person can do with a session from the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    OpenPreview,
    CopyUrl,
    RevealFolder,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenPreview => "open_preview",
            Self::CopyUrl => "copy_url",
            Self::RevealFolder => "reveal_folder",
        }
    }
}

/// The checkout's remote task cache state, once per session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheBadge {
    /// The last check found the cache enabled.
    Remote {
        provider: String,
        checked_at_ms: u64,
    },
    /// The last check found the cache enabled, and uploads are off by the
    /// project or environment, or for the credential.
    ReadOnly {
        provider: String,
        reason: ReadOnlyReason,
        checked_at_ms: u64,
    },
    /// Personal overrides keep task output on this computer.
    LocalOnly { provider: String },
    /// The service paused the cache for the account.
    Paused {
        provider: String,
        checked_at_ms: u64,
    },
    /// The account is over its storage limit; reads can still work.
    OverLimit {
        provider: String,
        checked_at_ms: u64,
    },
    /// The credential may upload but not restore.
    WriteOnly {
        provider: String,
        checked_at_ms: u64,
    },
    /// No check stands for the account.
    Unverified {
        provider: Option<String>,
        reason: UnverifiedReason,
        last_checked_at_ms: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyReason {
    /// `remoteCache.readOnly` or `LPM_REMOTE_CACHE_READ_ONLY`.
    Configuration,
    /// The service reported that the credential can't write.
    Credential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnverifiedReason {
    NeverChecked,
    /// The last check is not from the past day.
    Expired,
    /// The credential the last check used has expired.
    CredentialExpired,
    CheckFailed,
    ServiceDisabled,
    InvalidConfiguration,
}

impl CacheBadge {
    /// The machine-readable name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Remote { .. } => "remote_cache",
            Self::ReadOnly { .. } => "read_only",
            Self::LocalOnly { .. } => "local_only",
            Self::Paused { .. } => "paused",
            Self::OverLimit { .. } => "over_limit",
            Self::WriteOnly { .. } => "write_only",
            Self::Unverified { .. } => "unverified",
        }
    }

    /// The short label beside a session.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Remote { .. } => "Remote cache",
            Self::ReadOnly { .. } => "Read only",
            Self::LocalOnly { .. } => "Local only",
            Self::Paused { .. } => "Cache paused",
            Self::OverLimit { .. } => "Over limit",
            Self::WriteOnly { .. } => "Write only",
            Self::Unverified { .. } => "Cache unverified",
        }
    }

    /// Whether the badge reports a problem or something to do, which must
    /// never be dropped before a routine label.
    pub fn needs_attention(&self) -> bool {
        matches!(
            self,
            Self::Paused { .. } | Self::OverLimit { .. } | Self::Unverified { .. }
        )
    }

    pub fn provider(&self) -> Option<&str> {
        match self {
            Self::Remote { provider, .. }
            | Self::ReadOnly { provider, .. }
            | Self::LocalOnly { provider }
            | Self::Paused { provider, .. }
            | Self::OverLimit { provider, .. }
            | Self::WriteOnly { provider, .. } => Some(provider),
            Self::Unverified { provider, .. } => provider.as_deref(),
        }
    }

    /// One sentence on what the badge means.
    pub fn explanation(&self) -> String {
        match self {
            Self::Remote { provider, .. } => {
                format!("Tasks restore from and upload to the {provider} remote cache.")
            }
            Self::ReadOnly {
                provider,
                reason: ReadOnlyReason::Configuration,
                ..
            } => format!(
                "Tasks restore from the {provider} remote cache. The project or environment turned uploads off."
            ),
            Self::ReadOnly {
                provider,
                reason: ReadOnlyReason::Credential,
                ..
            } => format!(
                "Tasks restore from the {provider} remote cache. The credential can't upload."
            ),
            Self::LocalOnly { .. } => "The project has personal overrides on this computer, so its task output stays local.".to_string(),
            Self::Paused { provider, .. } => format!("The {provider} remote cache paused this account."),
            Self::OverLimit { provider, .. } => format!(
                "The {provider} remote cache account is over its storage limit. Restores can still work."
            ),
            Self::WriteOnly { provider, .. } => format!(
                "Tasks can't restore from the {provider} remote cache. They upload to it unless the project or environment turned uploads off."
            ),
            Self::Unverified { reason, .. } => match reason {
                UnverifiedReason::NeverChecked => {
                    "No remote cache check has run yet. Run lpm cache status in the project.".to_string()
                }
                UnverifiedReason::Expired => {
                    "The last remote cache check is not from the past day. Run lpm cache status in the project.".to_string()
                }
                UnverifiedReason::CredentialExpired => {
                    "The credential that the last remote cache check used has expired. Run lpm cache status in the project.".to_string()
                }
                UnverifiedReason::CheckFailed => {
                    "The last remote cache check failed. Run lpm cache status in the project to see why.".to_string()
                }
                UnverifiedReason::ServiceDisabled => {
                    "The remote cache service reports caching as off for this account.".to_string()
                }
                UnverifiedReason::InvalidConfiguration => {
                    "The remote cache configuration could not be read. Run lpm cache status in the project.".to_string()
                }
            },
        }
    }

    pub fn checked_at_ms(&self) -> Option<u64> {
        match self {
            Self::Remote { checked_at_ms, .. }
            | Self::ReadOnly { checked_at_ms, .. }
            | Self::Paused { checked_at_ms, .. }
            | Self::OverLimit { checked_at_ms, .. }
            | Self::WriteOnly { checked_at_ms, .. } => Some(*checked_at_ms),
            Self::Unverified {
                last_checked_at_ms, ..
            } => *last_checked_at_ms,
            Self::LocalOnly { .. } => None,
        }
    }
}

impl SessionView {
    /// The first eight characters of the ID, enough to name it on the
    /// command line.
    pub fn short_id(&self) -> Option<&str> {
        self.id.as_ref().map(|id| &id.as_str()[..8])
    }

    /// `name · branch`, with the folder when it is needed to tell sessions apart.
    pub fn title(&self) -> String {
        let mut title = self.project.name.clone();
        if let Some(branch) = &self.project.branch {
            title.push_str(" · ");
            title.push_str(&branch.display());
        }
        if let Some(folder) = self.shown_folder() {
            title.push_str(" (");
            title.push_str(folder);
            title.push(')');
        }
        title
    }

    /// The checkout folder, when the title shows it: to tell sessions apart
    /// that would otherwise look the same, and only if it adds something.
    pub fn shown_folder(&self) -> Option<&str> {
        if !self.show_folder {
            return None;
        }
        match &self.distinct_folder {
            Some(folder) => Some(folder.as_str()),
            None => {
                (self.project.folder != self.project.name).then_some(self.project.folder.as_str())
            }
        }
    }

    /// The preview URL when it was verified at the scan and its host can be
    /// this computer. A host name is checked again when it is opened.
    pub fn verified_preview(&self) -> Option<&str> {
        self.preview
            .as_ref()
            .filter(|preview| {
                preview.listening
                    && self.state == SessionState::Ready
                    && !is_foreign_address(&preview.host)
            })
            .map(|preview| preview.url.as_str())
    }

    /// The preview address as a row shows it, noted when the session is
    /// ready but its preview, such as a separate HTTPS frontend, isn't
    /// listening.
    pub fn address_line(&self) -> String {
        match &self.preview {
            None => "Preview unavailable".to_owned(),
            Some(preview) if self.state == SessionState::Ready && !preview.listening => {
                format!("{} (port closed)", preview.url)
            }
            Some(preview) => preview.url.clone(),
        }
    }

    /// The compact address shown on a menu row: prefers the first validated
    /// `*.localhost` proxy hostname when ready and listening, falling back to
    /// [`Self::address_line`].
    pub fn display_address(&self) -> String {
        if self.state == SessionState::Ready
            && self
                .preview
                .as_ref()
                .is_some_and(|preview| preview.listening)
            && let Some(host) = self.proxy_hosts.iter().find(|host| {
                let bytes = host.as_bytes();
                bytes.len() > ".localhost".len()
                    && bytes[bytes.len() - ".localhost".len()..].eq_ignore_ascii_case(b".localhost")
            })
        {
            return host.clone();
        }
        self.address_line()
    }

    /// What can be done with the session now.
    pub fn actions(&self) -> Vec<Action> {
        let mut actions = Vec::with_capacity(3);
        if self.verified_preview().is_some() {
            actions.push(Action::OpenPreview);
            actions.push(Action::CopyUrl);
        }
        actions.push(Action::RevealFolder);
        actions
    }
}

/// Takes a snapshot of the sessions under `root`. Reads files only: no
/// process is started and nothing is sent over the network.
pub fn snapshot(root: &LpmRoot) -> Result<Snapshot, LpmError> {
    let mut labels = LabelCache::default();
    snapshot_with_labels(root, &mut labels)
}

/// Recomputes disambiguating folder suffixes after filtering `snapshot.sessions`
/// (e.g. for `--worktree`), so excluded checkouts never pollute titles.
pub fn recompute_titles(snapshot: &mut Snapshot) {
    for session in &mut snapshot.sessions {
        session.show_folder = false;
        session.distinct_folder = None;
    }
    mark_ambiguous_titles(&mut snapshot.sessions);
}

/// Takes a snapshot of the sessions under `root`, reusing `labels` across
/// repeated polls without acquiring the prune lock.
pub fn snapshot_with_labels(root: &LpmRoot, labels: &mut LabelCache) -> Result<Snapshot, LpmError> {
    let observation = lpm_runner::dev_session::observe_sessions(root)?;
    Ok(snapshot_from(
        &observation,
        |project_dir| labels.label(project_dir),
        recorded_checks(root),
        now_ms(),
    ))
}

/// Takes a snapshot and removes the records of LPM processes that exited.
/// `labels` keeps checkout labels between snapshots, so a long-lived viewer
/// rereads only the checkouts that changed.
pub fn snapshot_and_prune(root: &LpmRoot, labels: &mut LabelCache) -> Result<Snapshot, LpmError> {
    let (snapshot, _) = snapshot_and_prune_with_pids(root, labels)?;
    Ok(snapshot)
}

#[cfg(target_os = "macos")]
pub(crate) fn snapshot_and_prune_with_pids(
    root: &LpmRoot,
    labels: &mut LabelCache,
) -> Result<(Snapshot, HashSet<u32>), LpmError> {
    snapshot_and_prune_with_pids_inner(root, labels)
}

#[cfg(not(target_os = "macos"))]
fn snapshot_and_prune_with_pids(
    root: &LpmRoot,
    labels: &mut LabelCache,
) -> Result<(Snapshot, HashSet<u32>), LpmError> {
    snapshot_and_prune_with_pids_inner(root, labels)
}

fn snapshot_and_prune_with_pids_inner(
    root: &LpmRoot,
    labels: &mut LabelCache,
) -> Result<(Snapshot, HashSet<u32>), LpmError> {
    // Observed after the prune, which may put a set-aside live record back.
    let (observation, stale) = lpm_runner::dev_session::observe_and_prune_sessions(root)?;
    let active_lpm_pids: HashSet<u32> = observation
        .sessions()
        .iter()
        .filter(|observed| observed.state() == DevSessionState::Active)
        .map(|observed| observed.session().lpm_pid)
        .collect();
    let now = now_ms();
    let mut snapshot = snapshot_from(
        &observation,
        |project_dir| labels.label(project_dir),
        recorded_checks(root),
        now,
    );
    snapshot.discovery.stale_records = stale;
    let recent = lpm_runner::dev_session::read_recent_sessions(root, now);
    snapshot.inactive = build_inactive_views(&snapshot.sessions, recent, |project_dir| {
        labels.label(project_dir)
    });
    Ok((snapshot, active_lpm_pids))
}

fn build_inactive_views(
    active_sessions: &[SessionView],
    recent: Vec<RecentDevSession>,
    mut label_for: impl FnMut(&std::path::Path) -> ProjectLabel,
) -> Vec<InactiveSessionView> {
    let active_keys: HashSet<(PathBuf, bool, Option<String>)> = active_sessions
        .iter()
        .map(|s| (s.project_dir.clone(), s.is_passive_script, s.script.clone()))
        .collect();
    let active_dirs: HashSet<&std::path::Path> = active_sessions
        .iter()
        .filter(|s| !s.is_passive_script)
        .map(|s| s.project_dir.as_path())
        .collect();

    let mut views = Vec::new();
    for entry in recent {
        let (is_script, _) = entry.relaunch.dedup_key();
        let script = entry
            .relaunch
            .script()
            .map(sanitize_label)
            .filter(|s| !s.is_empty());
        let key = (entry.project_dir.clone(), is_script, script.clone());
        if active_keys.contains(&key) {
            continue;
        }
        // If native `lpm dev` is currently running in this project, hide its
        // stopped Dev entry as well.
        if !is_script && active_dirs.contains(entry.project_dir.as_path()) {
            continue;
        }
        // Hide entries whose project directory (e.g. a temporary worktree) was deleted.
        if !entry.project_dir.is_dir() {
            continue;
        }
        let project = label_for(&entry.project_dir);
        views.push(InactiveSessionView {
            project_dir: entry.project_dir,
            worktree_root: entry.worktree_root,
            project,
            show_folder: false,
            distinct_folder: None,
            script,
            relaunch: entry.relaunch,
            stopped_at_ms: entry.stopped_at_ms,
            exit_code: entry.exit_code,
            log_file: entry
                .log_file
                .filter(|name| lpm_runner::dev_session::is_safe_session_log_filename(name)),
        });
    }
    mark_ambiguous_inactive_titles(&mut views);
    views
}

fn mark_ambiguous_inactive_titles(views: &mut [InactiveSessionView]) {
    let mut counts: HashMap<(String, Option<BranchLabel>, Option<String>), usize> = HashMap::new();
    for view in views.iter() {
        *counts
            .entry((
                view.project.name.clone(),
                view.project.branch.clone(),
                view.script.clone(),
            ))
            .or_insert(0) += 1;
    }
    for view in views.iter_mut() {
        view.show_folder = counts
            .get(&(
                view.project.name.clone(),
                view.project.branch.clone(),
                view.script.clone(),
            ))
            .copied()
            .unwrap_or(0)
            > 1;
        view.distinct_folder = None;
    }
    type LookAlike = (String, Option<BranchLabel>, Option<String>, String);
    let mut groups: HashMap<LookAlike, Vec<usize>> = HashMap::new();
    for (index, view) in views.iter().enumerate() {
        if view.show_folder {
            groups
                .entry((
                    view.project.name.clone(),
                    view.project.branch.clone(),
                    view.script.clone(),
                    view.project.folder.clone(),
                ))
                .or_default()
                .push(index);
        }
    }
    for indices in groups.values().filter(|indices| indices.len() > 1) {
        let group_paths: Vec<&std::path::Path> = indices
            .iter()
            .map(|&idx| views[idx].project_dir.as_path())
            .collect();
        let labels = compute_distinct_folder_labels(&group_paths);
        for (label, &index) in labels.into_iter().zip(indices) {
            views[index].distinct_folder = Some(label);
        }
    }
}

fn compute_distinct_folder_labels(group_paths: &[&std::path::Path]) -> Vec<String> {
    let paths: Vec<Vec<&std::ffi::OsStr>> = group_paths
        .iter()
        .map(|path| {
            path.components()
                .filter(|component| {
                    matches!(
                        component,
                        std::path::Component::Prefix(_) | std::path::Component::Normal(_)
                    )
                })
                .map(std::path::Component::as_os_str)
                .collect()
        })
        .collect();
    let mut order: Vec<usize> = (0..paths.len()).collect();
    order.sort_unstable_by(|&left, &right| paths[left].iter().rev().cmp(paths[right].iter().rev()));
    let mut shared = vec![0usize; paths.len()];
    for pair in order.windows(2) {
        let (left, right) = (pair[0], pair[1]);
        let common = paths[left]
            .iter()
            .rev()
            .zip(paths[right].iter().rev())
            .take_while(|(left, right)| left == right)
            .count();
        shared[left] = shared[left].max(common);
        shared[right] = shared[right].max(common);
    }
    paths
        .iter()
        .zip(&shared)
        .map(|(path, &shared)| {
            let depth = (shared + 1).max(2).min(path.len());
            path[path.len() - depth..]
                .iter()
                .map(|component| sanitize_label(&component.to_string_lossy()))
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect()
}

/// Observes sessions without reading `package.json`/git labels or cache checks
/// (for lightweight wait polling), optionally running a one-time stale prune
/// first so expired `.prune` tombstones cannot wedge short-prefix lookups.
pub fn observe_fast(
    root: &LpmRoot,
    id_prefix: Option<&str>,
    prune: bool,
) -> Result<(DevSessionObservation, Snapshot), LpmError> {
    let observation = match (id_prefix, prune) {
        (Some(prefix), _) if prefix.len() == 32 => {
            lpm_runner::dev_session::observe_sessions_with_id(root, prefix)?
        }
        (_, true) => lpm_runner::dev_session::observe_and_prune_sessions(root)?.0,
        (Some(prefix), false) => lpm_runner::dev_session::observe_sessions_with_id(root, prefix)?,
        (None, false) => lpm_runner::dev_session::observe_sessions(root)?,
    };
    let snapshot = snapshot_from_observation(&observation);
    Ok((observation, snapshot))
}

/// Hydrates full `ProjectLabel` (package name, git branch, worktree) and
/// `task_cache` metadata from an existing `DevSessionObservation` without
/// repeating listener discovery.
pub fn hydrate_snapshot_from_observation(
    root: &LpmRoot,
    observation: &DevSessionObservation,
    labels: &mut LabelCache,
) -> Snapshot {
    snapshot_from(
        observation,
        |project_dir| labels.label(project_dir),
        recorded_checks(root),
        now_ms(),
    )
}

/// A snapshot of only the sessions whose ID starts with `id_prefix`, for
/// checking one session again before acting on it. It reads no checkout
/// files or cache checks, so nothing that can stall runs between observing
/// the session's listeners and acting on them: its labels are the folder
/// names and it shows no cache state.
pub fn snapshot_of(root: &LpmRoot, id_prefix: &str) -> Result<Snapshot, LpmError> {
    let observation = lpm_runner::dev_session::observe_sessions_with_id(root, id_prefix)?;
    Ok(snapshot_from_observation(&observation))
}

pub(crate) fn snapshot_from_observation(observation: &DevSessionObservation) -> Snapshot {
    snapshot_from(observation, ProjectLabel::of_folder, |_| None, now_ms())
}

/// The recorded cache checks of `root`, each read once.
fn recorded_checks(root: &LpmRoot) -> impl FnMut(&str) -> Option<RemoteCacheCheck> + '_ {
    let mut generation: Option<Option<String>> = None;
    let mut checks: HashMap<String, Option<RemoteCacheCheck>> = HashMap::new();
    move |key| {
        if let Some(found) = checks.get(key) {
            return found.clone();
        }
        let found = generation
            .get_or_insert_with(|| cache_check::generation(root))
            .as_deref()
            .and_then(|generation| cache_check::read_in(root, generation, key));
        checks.insert(key.to_owned(), found.clone());
        found
    }
}

/// How long ago `then_ms` was, as a short phrase such as `4 min ago`.
pub fn ago(now_ms: u64, then_ms: u64) -> String {
    let seconds = now_ms.saturating_sub(then_ms) / 1000;
    match seconds {
        0..=59 => "just now".to_string(),
        60..=3_599 => format!("{} min ago", seconds / 60),
        3_600..=86_399 => format!("{} h ago", seconds / 3_600),
        _ => {
            let days = seconds / 86_400;
            format!("{days} day{} ago", if days == 1 { "" } else { "s" })
        }
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn snapshot_from(
    observation: &DevSessionObservation,
    label_for: impl FnMut(&std::path::Path) -> ProjectLabel,
    mut check_for: impl FnMut(&str) -> Option<RemoteCacheCheck>,
    now: u64,
) -> Snapshot {
    let mut label_for = once_per_checkout(label_for);
    let mut sessions: Vec<SessionView> = observation
        .sessions()
        .iter()
        .map(|observed| {
            let project = label_for(&observed.session().project_dir);
            session_view(observed, project, &mut check_for, now)
        })
        .collect();
    assign_shared_controller_counts(&mut sessions);
    mark_ambiguous_titles(&mut sessions);
    Snapshot {
        sessions,
        inactive: Vec::new(),
        discovery: Discovery {
            listener_scan_complete: observation.listener_scan_complete(),
            truncated: observation.truncated(),
            skipped_records: observation.skipped().len(),
            unreadable_entries: observation.unreadable_entries(),
            stale_records: observation.stale_records(),
        },
        observed_at_ms: now,
    }
}

fn assign_shared_controller_counts(sessions: &mut [SessionView]) {
    let counts: Vec<usize> = {
        let mut by_controller: HashMap<(u32, &str), usize> = HashMap::new();
        for session in sessions.iter() {
            if session.local_origin
                && let Some(identity) = session.lpm_identity.as_ref()
            {
                *by_controller
                    .entry((session.lpm_pid, identity.as_str()))
                    .or_insert(0) += 1;
            }
        }
        sessions
            .iter()
            .map(|session| {
                if session.local_origin
                    && let Some(identity) = session.lpm_identity.as_ref()
                {
                    by_controller
                        .get(&(session.lpm_pid, identity.as_str()))
                        .copied()
                        .unwrap_or(1)
                } else {
                    1
                }
            })
            .collect()
    };
    for (session, count) in sessions.iter_mut().zip(counts) {
        session.shared_controller_sessions = count;
    }
}

/// Asks `label_for` once for each run of sessions in one checkout, which
/// a scan lists together: a label checks its checkout's files again.
fn once_per_checkout<'a>(
    mut label_for: impl FnMut(&std::path::Path) -> ProjectLabel,
) -> impl FnMut(&'a std::path::Path) -> ProjectLabel {
    let mut last: Option<(&'a std::path::Path, ProjectLabel)> = None;
    move |project_dir| {
        if let Some((seen, label)) = &last
            && *seen == project_dir
        {
            return label.clone();
        }
        let label = label_for(project_dir);
        last = Some((project_dir, label.clone()));
        label
    }
}

fn session_view(
    observed: &ObservedDevSession,
    project: ProjectLabel,
    mut check_for: impl FnMut(&str) -> Option<RemoteCacheCheck>,
    now: u64,
) -> SessionView {
    let session = observed.session();
    let state = match observed.state() {
        DevSessionState::Active => SessionState::Ready,
        DevSessionState::NotListening => SessionState::NotListening,
        DevSessionState::Unverified => SessionState::Unverified,
    };
    let launch = observed.launch();
    let preview = launch
        .and_then(|launch| launch.preview.as_ref())
        .and_then(|preview| {
            let host = browser_host(&preview.host);
            preview_url(preview.scheme, host, preview.port, &preview.base_path).map(|url| Preview {
                url,
                host: host.trim().to_ascii_lowercase(),
                scheme: preview.scheme,
                port: preview.port,
                base_path: preview.base_path.clone(),
                listening: observed.preview_listening(),
                listeners: observed.preview_addresses().to_vec(),
                owners: std::iter::once(session.lpm_pid)
                    .chain(session.owner_pid)
                    .collect(),
            })
        });
    let lan = launch
        .and_then(|launch| launch.network)
        .map(|network| LanAccess::Lpm {
            scheme: network.scheme,
            port: network.port,
        })
        .or_else(|| {
            observed
                .reachable_from_the_network()
                .then_some(LanAccess::Server)
        });
    let tunnel = launch
        .and_then(|launch| launch.tunnel.as_ref())
        .map(tunnel_view);
    SessionView {
        id: launch.map(|launch| launch.session_id.clone()),
        generation: launch.map(|launch| launch.generation),
        project_dir: session.project_dir.clone(),
        project,
        show_folder: false,
        distinct_folder: None,
        service: session
            .service
            .as_deref()
            .map(sanitize_label)
            .filter(|service| !service.is_empty()),
        services: launch
            .map(|launch| {
                launch
                    .services
                    .iter()
                    .filter_map(|svc| {
                        let name = sanitize_label(&svc.name);
                        let host = browser_host(&svc.host).trim();
                        if name.is_empty() || svc.port == 0 || is_foreign_address(host) {
                            return None;
                        }
                        let url = preview_url(svc.scheme, host, svc.port, &svc.base_path)?;
                        Some(ServiceView {
                            name,
                            url,
                            port: svc.port,
                            ready: svc.ready,
                            primary: svc.primary,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
        script: launch
            .and_then(|launch| launch.script.as_deref())
            .map(sanitize_label)
            .filter(|script| !script.is_empty()),
        is_passive_script: observed.is_passive_script(),
        worktree_root: launch.and_then(|launch| launch.worktree_root.clone()),
        state,
        readiness: launch.map(|launch| launch.readiness),
        started_at_ms: launch.and_then(|launch| launch.started_at_ms),
        ready_at_ms: launch.and_then(|launch| launch.ready_at_ms),
        preview,
        proxy_hosts: launch
            .map(|launch| {
                launch
                    .proxy_hosts
                    .iter()
                    .filter_map(|host| hostname(host))
                    .collect()
            })
            .unwrap_or_default(),
        environment: launch
            .and_then(|launch| launch.environment.as_deref())
            .map(sanitize_label)
            .filter(|environment| !environment.is_empty()),
        lan,
        tunnel,
        cache: launch
            .and_then(|launch| launch.task_cache.as_ref())
            .and_then(|policy| cache_badge(policy, &mut check_for, now)),
        log_file: launch
            .and_then(|launch| launch.log_file.as_deref())
            .filter(|name| lpm_runner::dev_session::is_safe_session_log_filename(name))
            .map(str::to_owned),
        lpm_pid: session.lpm_pid,
        lpm_identity: observed.lpm_identity().cloned(),
        local_origin: observed.is_local(),
        shared_controller_sessions: 1,
    }
}

/// The badge for a checkout's cache policy and its account's last check.
pub(crate) fn cache_badge(
    policy: &TaskCachePolicy,
    check_for: &mut impl FnMut(&str) -> Option<RemoteCacheCheck>,
    now: u64,
) -> Option<CacheBadge> {
    if !policy.cacheable_tasks {
        return None;
    }
    let (provider, account, uploads_off) = match &policy.remote {
        RemoteTaskCachePolicy::Off | RemoteTaskCachePolicy::Unknown => return None,
        RemoteTaskCachePolicy::Invalid => {
            return Some(CacheBadge::Unverified {
                provider: None,
                reason: UnverifiedReason::InvalidConfiguration,
                last_checked_at_ms: None,
            });
        }
        RemoteTaskCachePolicy::LocalOnly { provider } => {
            return Some(CacheBadge::LocalOnly {
                provider: provider_name(provider),
            });
        }
        RemoteTaskCachePolicy::Remote {
            provider,
            account,
            read_only,
        } => (provider, account, *read_only),
    };
    let provider = provider_name(provider);
    let unverified = |reason, last_checked_at_ms| CacheBadge::Unverified {
        provider: Some(provider.clone()),
        reason,
        last_checked_at_ms,
    };
    // Uploads being off says nothing of whether restores work: that, and a
    // service problem, only a fresh check tells.
    let Some(check) = check_for(account) else {
        return Some(unverified(UnverifiedReason::NeverChecked, None));
    };
    let checked_at_ms = check.checked_at_ms;
    if now.saturating_sub(checked_at_ms) > cache_check::CHECK_FRESH_FOR_MS
        || checked_at_ms > now.saturating_add(cache_check::CLOCK_AHEAD_TOLERANCE_MS)
    {
        return Some(unverified(UnverifiedReason::Expired, Some(checked_at_ms)));
    }
    if check.valid_until_ms.is_some_and(|until| now >= until) {
        return Some(unverified(
            UnverifiedReason::CredentialExpired,
            Some(checked_at_ms),
        ));
    }
    Some(match check.outcome {
        // `Unknown` is a newer CLI's outcome, which a check by this one replaces.
        CheckOutcome::Failed | CheckOutcome::Unknown => {
            unverified(UnverifiedReason::CheckFailed, Some(checked_at_ms))
        }
        CheckOutcome::Status { status, read_only } => match status {
            ServiceStatus::Paused => CacheBadge::Paused {
                provider,
                checked_at_ms,
            },
            ServiceStatus::OverLimit => CacheBadge::OverLimit {
                provider,
                checked_at_ms,
            },
            ServiceStatus::Disabled => {
                unverified(UnverifiedReason::ServiceDisabled, Some(checked_at_ms))
            }
            ServiceStatus::WriteOnly => CacheBadge::WriteOnly {
                provider,
                checked_at_ms,
            },
            ServiceStatus::Unknown => {
                unverified(UnverifiedReason::CheckFailed, Some(checked_at_ms))
            }
            ServiceStatus::Enabled if uploads_off => CacheBadge::ReadOnly {
                provider,
                reason: ReadOnlyReason::Configuration,
                checked_at_ms,
            },
            ServiceStatus::Enabled if read_only => CacheBadge::ReadOnly {
                provider,
                reason: ReadOnlyReason::Credential,
                checked_at_ms,
            },
            ServiceStatus::Enabled => CacheBadge::Remote {
                provider,
                checked_at_ms,
            },
        },
    })
}

fn provider_name(provider: &str) -> String {
    match provider {
        "lpm" => "LPM.dev".to_string(),
        "vercel" => "Vercel".to_string(),
        "github" => "GitHub Actions".to_string(),
        other => sanitize_label(other),
    }
}

/// Shows the folder for sessions whose titles would otherwise match, and
/// for any whose branch is unknown.
fn mark_ambiguous_titles(sessions: &mut [SessionView]) {
    fn rendered_qualifier(session: &SessionView) -> Option<String> {
        match (&session.service, &session.script) {
            (Some(service), Some(script)) => Some(format!("{service} · {script}")),
            (Some(label), None) | (None, Some(label)) => Some(label.clone()),
            (None, None) => None,
        }
    }
    let qualifiers: Vec<Option<String>> = sessions.iter().map(rendered_qualifier).collect();
    let shown: Vec<bool> = {
        let mut seen = HashMap::with_capacity(sessions.len());
        for (session, qualifier) in sessions.iter().zip(&qualifiers) {
            let key = (
                session.project.name.as_str(),
                session.project.branch.as_ref(),
                qualifier.as_deref(),
            );
            *seen.entry(key).or_insert(0usize) += 1;
        }
        sessions
            .iter()
            .zip(&qualifiers)
            .map(|(session, qualifier)| {
                let key = (
                    session.project.name.as_str(),
                    session.project.branch.as_ref(),
                    qualifier.as_deref(),
                );
                seen[&key] > 1 || session.project.branch.is_none()
            })
            .collect()
    };
    for (session, show) in sessions.iter_mut().zip(shown) {
        session.show_folder = show;
        session.distinct_folder = None;
    }
    // Same-named folders under one rendered title get as many parent folders
    // as tell them apart.
    type LookAlike = (String, Option<BranchLabel>, Option<String>, String);
    let mut groups: HashMap<LookAlike, Vec<usize>> = HashMap::new();
    for (index, (session, qualifier)) in sessions.iter().zip(qualifiers).enumerate() {
        if session.show_folder {
            groups
                .entry((
                    session.project.name.clone(),
                    session.project.branch.clone(),
                    qualifier,
                    session.project.folder.clone(),
                ))
                .or_default()
                .push(index);
        }
    }
    for indices in groups.values().filter(|indices| indices.len() > 1) {
        let group_paths: Vec<&std::path::Path> = indices
            .iter()
            .map(|&index| sessions[index].project_dir.as_path())
            .collect();
        let mut labels = compute_distinct_folder_labels(&group_paths);
        // One path for two records, or names shortened alike: the session
        // IDs tell them apart.
        let mut alike: HashMap<String, usize> = HashMap::with_capacity(labels.len());
        for label in &labels {
            *alike.entry(label.clone()).or_default() += 1;
        }
        for (label, &index) in labels.iter_mut().zip(indices) {
            if alike[label.as_str()] > 1
                && let Some(id) = sessions[index].short_id()
            {
                label.push_str(" · ");
                label.push_str(id);
            }
        }
        for (label, &index) in labels.into_iter().zip(indices) {
            sessions[index].distinct_folder = Some(label);
        }
    }
}

/// A browser URL built from parts, never from a stored string. `None` when
/// the host is not a plain hostname or IP address.
pub(crate) fn preview_url(
    scheme: LocalScheme,
    host: &str,
    port: u16,
    base_path: &str,
) -> Option<String> {
    let host = host.trim();
    let authority_host = match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(address)) => format!("[{address}]"),
        Ok(std::net::IpAddr::V4(address)) => address.to_string(),
        Err(_) if is_hostname(host) => host.to_ascii_lowercase(),
        Err(_) => {
            let unbracketed = host.strip_prefix('[')?.strip_suffix(']')?;
            format!("[{}]", unbracketed.parse::<std::net::Ipv6Addr>().ok()?)
        }
    };
    let path = normalized_base_path(base_path)?;
    Some(format!("{scheme}://{authority_host}:{port}{path}"))
}

/// A base path of RFC 3986 path characters only: unreserved, sub-delims,
/// `:`, `@`, `/` and complete percent escapes.
fn normalized_base_path(base_path: &str) -> Option<String> {
    let path = if base_path.starts_with('/') {
        base_path.to_owned()
    } else {
        format!("/{base_path}")
    };
    let bytes = path.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let escape = bytes.get(index + 1..index + 3)?;
                if !escape.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                index += 3;
                continue;
            }
            byte if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&byte) => {}
            _ => return None,
        }
        index += 1;
    }
    Some(path)
}

/// The host a browser on this computer uses for a preview published under
/// `host`: an unspecified address, which `lpm dev --host 0.0.0.0` names and
/// browsers refuse, is this computer's `localhost`.
fn browser_host(host: &str) -> &str {
    let unbracketed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_unspecified())
    {
        "localhost"
    } else {
        host
    }
}

/// Whether `host` is an IP address literal that isn't loopback, which a
/// local preview can never be.
pub(crate) fn is_foreign_address(host: &str) -> bool {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| !address.is_loopback())
}

/// A published host name, lowercased, when it is a valid DNS name. Valid
/// names hold no character a terminal or label could misread, so they are
/// kept whole rather than shortened like display labels.
/// A published tunnel as listed: always shown, with its domain only when
/// it is a valid host name.
fn tunnel_view(tunnel: &lpm_runner::dev_session::TunnelExposure) -> Tunnel {
    Tunnel {
        domain: tunnel.domain.as_deref().and_then(hostname),
        access: tunnel.access,
    }
}

fn hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let host = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    is_hostname(&host).then_some(host)
}

/// A DNS name of letters, digits, hyphens and dots, as a local URL needs.
/// A name whose last label is numeric, such as `127.1` or `0x7f.1`, is an
/// address in disguise that resolvers read in different ways, so it isn't one.
pub(crate) fn is_hostname(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    let numeric_last = last.bytes().all(|byte| byte.is_ascii_digit())
        || last.to_ascii_lowercase().starts_with("0x");
    !host.is_empty()
        && !numeric_last
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(remote: RemoteTaskCachePolicy) -> TaskCachePolicy {
        TaskCachePolicy {
            cacheable_tasks: true,
            remote,
        }
    }

    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

    fn lpm_remote(read_only: bool) -> RemoteTaskCachePolicy {
        RemoteTaskCachePolicy::Remote {
            provider: "lpm".to_string(),
            account: ACCOUNT.to_string(),
            read_only,
        }
    }

    fn check(outcome: CheckOutcome, checked_at_ms: u64) -> RemoteCacheCheck {
        RemoteCacheCheck {
            provider: "lpm".to_string(),
            valid_until_ms: None,
            account: ACCOUNT.to_string(),
            checked_at_ms,
            outcome,
        }
    }

    const NOW: u64 = 10 * cache_check::CHECK_FRESH_FOR_MS;

    fn badge(policy: &TaskCachePolicy, found: Option<RemoteCacheCheck>) -> Option<CacheBadge> {
        cache_badge(
            policy,
            &mut |key| {
                assert_eq!(key, ACCOUNT);
                found.clone()
            },
            NOW,
        )
    }

    #[test]
    fn a_scan_labels_each_run_of_sessions_in_one_checkout_once() {
        let (shop, docs) = (PathBuf::from("/code/shop"), PathBuf::from("/code/docs"));
        let asked = std::cell::RefCell::new(Vec::new());
        let mut label_for = once_per_checkout(|project_dir: &std::path::Path| {
            asked.borrow_mut().push(project_dir.to_path_buf());
            ProjectLabel::of_folder(project_dir)
        });

        let labels: Vec<String> = [&shop, &shop, &shop, &docs, &docs]
            .into_iter()
            .map(|project_dir| label_for(project_dir).name)
            .collect();

        assert_eq!(labels, ["shop", "shop", "shop", "docs", "docs"]);
        assert_eq!(
            *asked.borrow(),
            [PathBuf::from("/code/shop"), PathBuf::from("/code/docs")]
        );
    }

    #[test]
    fn no_badge_without_cacheable_tasks_or_a_remote_cache() {
        let mut no_tasks = policy(lpm_remote(false));
        no_tasks.cacheable_tasks = false;
        assert_eq!(badge(&no_tasks, None), None);
        assert_eq!(badge(&policy(RemoteTaskCachePolicy::Off), None), None);
    }

    #[test]
    fn a_remote_cache_is_unverified_until_a_fresh_check_finds_it_enabled() {
        let remote = policy(lpm_remote(false));
        assert!(matches!(
            badge(&remote, None),
            Some(CacheBadge::Unverified {
                reason: UnverifiedReason::NeverChecked,
                ..
            })
        ));
        let enabled = CheckOutcome::Status {
            status: ServiceStatus::Enabled,
            read_only: false,
        };
        assert_eq!(
            badge(&remote, Some(check(enabled.clone(), NOW - 1_000))),
            Some(CacheBadge::Remote {
                provider: "LPM.dev".to_string(),
                checked_at_ms: NOW - 1_000
            })
        );
        assert!(matches!(
            badge(
                &remote,
                Some(check(enabled, NOW - cache_check::CHECK_FRESH_FOR_MS - 1))
            ),
            Some(CacheBadge::Unverified {
                reason: UnverifiedReason::Expired,
                last_checked_at_ms: Some(_),
                ..
            })
        ));
    }

    #[test]
    fn a_check_stands_no_longer_than_the_credential_it_used() {
        let remote = policy(lpm_remote(false));
        let enabled = CheckOutcome::Status {
            status: ServiceStatus::Enabled,
            read_only: false,
        };
        let until = |valid_until_ms| RemoteCacheCheck {
            valid_until_ms: Some(valid_until_ms),
            ..check(enabled.clone(), NOW - 60_000)
        };

        assert!(matches!(
            badge(&remote, Some(until(NOW + 1))),
            Some(CacheBadge::Remote { .. })
        ));
        let expired = badge(&remote, Some(until(NOW))).unwrap();
        assert!(
            matches!(
                expired,
                CacheBadge::Unverified {
                    reason: UnverifiedReason::CredentialExpired,
                    ..
                }
            ),
            "a check made with an expired token still stood"
        );
        assert!(
            expired.explanation().contains("credential"),
            "{}",
            expired.explanation()
        );
        // A day-old check says so even when its credential expired too.
        assert!(matches!(
            badge(
                &remote,
                Some(RemoteCacheCheck {
                    valid_until_ms: Some(NOW),
                    ..check(enabled, NOW - cache_check::CHECK_FRESH_FOR_MS - 1)
                })
            ),
            Some(CacheBadge::Unverified {
                reason: UnverifiedReason::Expired,
                ..
            })
        ));
    }

    #[test]
    fn a_check_from_ahead_of_this_computer_s_clock_is_not_called_old() {
        let remote = policy(lpm_remote(false));
        let ahead = badge(
            &remote,
            Some(check(
                CheckOutcome::Status {
                    status: ServiceStatus::Enabled,
                    read_only: false,
                },
                NOW + cache_check::CLOCK_AHEAD_TOLERANCE_MS + 1,
            )),
        )
        .unwrap();

        assert!(matches!(
            ahead,
            CacheBadge::Unverified {
                reason: UnverifiedReason::Expired,
                ..
            }
        ));
        assert!(
            !ahead.explanation().contains("more than a day old"),
            "{}",
            ahead.explanation()
        );
    }

    #[test]
    fn service_states_map_to_their_own_badges() {
        let remote = policy(lpm_remote(false));
        let status =
            |status, read_only| Some(check(CheckOutcome::Status { status, read_only }, NOW));
        assert!(matches!(
            badge(&remote, status(ServiceStatus::Paused, false)),
            Some(CacheBadge::Paused { .. })
        ));
        assert!(
            matches!(
                badge(&remote, status(ServiceStatus::WriteOnly, false)),
                Some(CacheBadge::WriteOnly { .. })
            ),
            "a successful write-only check read as a failed one"
        );
        assert_eq!(
            ServiceStatus::from_api(Some("write-only")),
            ServiceStatus::WriteOnly
        );
        assert!(matches!(
            badge(&remote, status(ServiceStatus::OverLimit, false)),
            Some(CacheBadge::OverLimit { .. })
        ));
        assert!(matches!(
            badge(&remote, status(ServiceStatus::Enabled, true)),
            Some(CacheBadge::ReadOnly {
                reason: ReadOnlyReason::Credential,
                ..
            })
        ));
        assert!(matches!(
            badge(&remote, Some(check(CheckOutcome::Failed, NOW))),
            Some(CacheBadge::Unverified {
                reason: UnverifiedReason::CheckFailed,
                ..
            })
        ));
    }

    #[test]
    fn uploads_turned_off_read_as_read_only_only_once_a_check_finds_the_cache() {
        let read_only = policy(lpm_remote(true));
        let enabled = CheckOutcome::Status {
            status: ServiceStatus::Enabled,
            read_only: false,
        };

        assert!(matches!(
            badge(&read_only, None),
            Some(CacheBadge::Unverified {
                reason: UnverifiedReason::NeverChecked,
                ..
            })
        ));
        assert!(matches!(
            badge(&read_only, Some(check(enabled, NOW))),
            Some(CacheBadge::ReadOnly {
                reason: ReadOnlyReason::Configuration,
                checked_at_ms: NOW,
                ..
            })
        ));
        assert!(matches!(
            badge(
                &read_only,
                Some(check(
                    CheckOutcome::Status {
                        status: ServiceStatus::Paused,
                        read_only: false
                    },
                    NOW
                ))
            ),
            Some(CacheBadge::Paused { .. })
        ));
        assert!(matches!(
            badge(&read_only, Some(check(CheckOutcome::Failed, NOW))),
            Some(CacheBadge::Unverified {
                reason: UnverifiedReason::CheckFailed,
                ..
            })
        ));
    }

    #[test]
    fn personal_overrides_need_no_check() {
        assert_eq!(
            cache_badge(
                &policy(RemoteTaskCachePolicy::LocalOnly {
                    provider: "vercel".to_string()
                }),
                &mut |_| unreachable!(),
                NOW
            ),
            Some(CacheBadge::LocalOnly {
                provider: "Vercel".to_string()
            })
        );
    }

    #[test]
    fn numeric_host_names_and_unsafe_path_characters_never_make_a_url() {
        for host in [
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            "017700000001",
            "a.0X7F",
        ] {
            assert_eq!(
                preview_url(LocalScheme::Http, host, 80, "/"),
                None,
                "{host}"
            );
        }
        assert!(preview_url(LocalScheme::Http, "shop.test", 80, "/a%20b/~c").is_some());
        for path in ["/a^b", "/a|b", "/{x}", "/a%2", "/a%zz", "/é"] {
            assert_eq!(
                preview_url(LocalScheme::Http, "localhost", 80, path),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn a_preview_published_on_every_address_is_this_computer_s_localhost() {
        for host in ["0.0.0.0", "::", "[::]", " 0.0.0.0 "] {
            assert_eq!(browser_host(host), "localhost", "{host:?}");
        }
        for host in ["127.0.0.1", "[::1]", "shop.localhost", "192.168.1.5"] {
            assert_eq!(browser_host(host), host);
        }
    }

    fn row(project_dir: &str, state: SessionState, cache: Option<CacheBadge>) -> SessionView {
        SessionView {
            id: None,
            generation: None,
            project_dir: PathBuf::from(project_dir),
            project: ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: false,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        }
    }

    fn snapshot_of_rows(sessions: Vec<SessionView>) -> Snapshot {
        Snapshot {
            sessions,
            inactive: Vec::new(),
            discovery: Discovery::default(),
            observed_at_ms: 0,
        }
    }

    #[test]
    fn the_summary_counts_each_state_apart() {
        let ready = row("/a", SessionState::Ready, None);
        assert_eq!(snapshot_of_rows(vec![ready.clone()]).summary(), "1 running");
        assert_eq!(
            snapshot_of_rows(vec![
                ready,
                row("/b", SessionState::NotListening, None),
                row("/c", SessionState::Unverified, None),
                row("/d", SessionState::Unverified, None),
            ])
            .summary(),
            "1 running, 1 port closed, 2 not verified"
        );
    }

    #[test]
    fn inactive_session_views_filter_active_and_deleted_dirs_and_format_exit_status() {
        let dir = tempfile::tempdir().unwrap();
        let active_dir = dir.path().join("active-app");
        let stopped_dir = dir.path().join("storefront");
        let failed_dir = dir.path().join("docs");
        let deleted_dir = dir.path().join("gone-worktree");
        let dup_a = dir.path().join("team-a").join("web");
        let dup_b = dir.path().join("team-b").join("web");
        std::fs::create_dir_all(&active_dir).unwrap();
        std::fs::create_dir_all(&stopped_dir).unwrap();
        std::fs::create_dir_all(&failed_dir).unwrap();
        std::fs::create_dir_all(&dup_a).unwrap();
        std::fs::create_dir_all(&dup_b).unwrap();

        let active = row(active_dir.to_str().unwrap(), SessionState::Ready, None);
        let now_ms = 10_000_000_u64;
        let recent = vec![
            RecentDevSession {
                project_dir: active_dir,
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: lpm_runner::dev_session::DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 60_000,
                exit_code: Some(0),
                host: None,
                log_file: None,
            },
            RecentDevSession {
                project_dir: deleted_dir,
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: lpm_runner::dev_session::DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 120_000,
                exit_code: Some(0),
                host: None,
                log_file: None,
            },
            RecentDevSession {
                project_dir: stopped_dir.clone(),
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: lpm_runner::dev_session::DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 6 * 60_000,
                exit_code: Some(129),
                host: None,
                log_file: Some("relaunch-1798488384-abcd1234.log".to_string()),
            },
            RecentDevSession {
                project_dir: failed_dir.clone(),
                worktree_root: None,
                relaunch: RelaunchSpec::RunScript {
                    script: "dev\x1b[31m\n".to_string(),
                    environment: None,
                    scrub_env: false,
                    no_env_check: false,
                    no_verify_deps: false,
                    has_extra_args: false,
                    launch_path: None,
                },
                stopped_at_ms: now_ms - 38 * 60_000,
                exit_code: Some(1),
                host: None,
                log_file: Some("../unsafe.log".to_string()),
            },
            RecentDevSession {
                project_dir: dup_a,
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: lpm_runner::dev_session::DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 40 * 60_000,
                exit_code: Some(0),
                host: None,
                log_file: None,
            },
            RecentDevSession {
                project_dir: dup_b,
                worktree_root: None,
                relaunch: RelaunchSpec::Dev {
                    environment: None,
                    services: Vec::new(),
                    flags: lpm_runner::dev_session::DevRelaunchFlags::default(),
                },
                stopped_at_ms: now_ms - 41 * 60_000,
                exit_code: Some(0),
                host: None,
                log_file: None,
            },
        ];

        let views = build_inactive_views(&[active], recent, ProjectLabel::of_folder);
        assert_eq!(views.len(), 4);
        assert_eq!(views[0].project_dir, stopped_dir);
        assert!(!views[0].is_failure_exit());
        assert_eq!(views[0].status_text(now_ms), "Stopped 6 min ago");
        assert_eq!(
            views[0].log_file.as_deref(),
            Some("relaunch-1798488384-abcd1234.log")
        );

        assert_eq!(views[1].project_dir, failed_dir);
        assert!(views[1].is_failure_exit());
        assert_eq!(views[1].script.as_deref(), Some("dev"));
        assert_eq!(views[1].log_file, None);
        assert_eq!(
            views[1].status_text(now_ms),
            "Exited with code 1 · 38 min ago"
        );

        assert_eq!(views[2].shown_folder(), Some("team-a/web"));
        assert_eq!(views[3].shown_folder(), Some("team-b/web"));
    }

    #[test]
    fn a_checkout_shows_its_cache_badge_once() {
        let local = || {
            Some(CacheBadge::LocalOnly {
                provider: "LPM.dev".to_string(),
            })
        };
        let remote = Some(CacheBadge::Remote {
            provider: "LPM.dev".to_string(),
            checked_at_ms: 1,
        });
        let rows = snapshot_of_rows(vec![
            row("/code/shop", SessionState::Ready, local()),
            row("/code/shop", SessionState::Ready, local()),
            row("/code/shop", SessionState::Ready, remote),
            row("/code/docs", SessionState::Ready, local()),
            row("/code/api", SessionState::Ready, None),
        ])
        .cache_badge_rows();

        assert_eq!(
            rows,
            vec![true, false, true, true, false],
            "a second launch in one checkout repeated its cache badge"
        );
    }

    #[test]
    fn open_and_copy_are_never_offered_for_an_address_that_is_not_loopback() {
        let session = |host: &str| SessionView {
            id: None,
            generation: None,
            project_dir: PathBuf::from("/code/shop"),
            project: ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: true,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: Some(Preview {
                url: format!("http://{host}:3000/"),
                host: host.to_string(),
                scheme: LocalScheme::Http,
                port: 3000,
                base_path: "/".to_string(),
                listening: true,
                listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                owners: vec![10, 20],
            }),
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        };

        assert_eq!(session("0.0.0.0").actions(), vec![Action::RevealFolder]);
        assert_eq!(
            session("127.0.0.1").address_line(),
            "http://127.0.0.1:3000/"
        );
        let mut frontend_gone = session("127.0.0.1");
        frontend_gone.preview.as_mut().unwrap().listening = false;
        assert_eq!(
            frontend_gone.address_line(),
            "http://127.0.0.1:3000/ (port closed)",
            "a ready row showed a preview that doesn't answer as its address"
        );
        frontend_gone.preview = None;
        assert_eq!(frontend_gone.address_line(), "Preview unavailable");
        assert_eq!(session("192.168.1.5").actions(), vec![Action::RevealFolder]);
        assert_eq!(
            session("127.0.0.1").actions(),
            vec![Action::OpenPreview, Action::CopyUrl, Action::RevealFolder]
        );
    }

    #[test]
    fn the_folder_is_shown_only_when_it_differs_from_the_name() {
        let session = |name: &str, folder: &str| SessionView {
            id: None,
            generation: None,
            project_dir: PathBuf::from("/code").join(folder),
            project: ProjectLabel {
                name: name.to_string(),
                branch: None,
                folder: folder.to_string(),
                worktree: false,
            },
            show_folder: true,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        };

        assert_eq!(session("demo", "demo").shown_folder(), None);
        assert_eq!(session("demo", "demo").title(), "demo");
        assert_eq!(session("shop", "shop-fix").shown_folder(), Some("shop-fix"));
        assert_eq!(session("shop", "shop-fix").title(), "shop (shop-fix)");
    }

    #[test]
    fn checkouts_with_one_folder_name_are_told_apart_by_their_parent_folders() {
        let session = |path: &str| SessionView {
            id: None,
            generation: None,
            project_dir: PathBuf::from(path),
            project: ProjectLabel {
                name: "app".to_string(),
                branch: None,
                folder: "app".to_string(),
                worktree: false,
            },
            show_folder: false,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        };
        let mut web = session("/code/web");
        web.project.name = "web".to_string();
        web.project.folder = "web".to_string();
        let mut sessions = vec![session("/code/main/app"), session("/code/fix/app"), web];

        mark_ambiguous_titles(&mut sessions);

        assert_eq!(sessions[0].title(), "app (main/app)");
        assert_eq!(sessions[1].title(), "app (fix/app)");
        assert_eq!(
            sessions[2].title(),
            "web",
            "a title nothing else shares changed"
        );
    }

    #[test]
    fn folders_that_differ_only_past_a_shortened_label_or_in_their_id_still_differ() {
        let long = "x".repeat(90);
        let session = |path: String, id: char| SessionView {
            id: DevSessionId::try_from(id.to_string().repeat(32)).ok(),
            generation: Some(1),
            project_dir: PathBuf::from(path),
            project: ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: false,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        };
        let mut sessions = vec![
            session(format!("/code/{long}-0/apps/shop"), 'a'),
            session(format!("/code/{long}-1/apps/shop"), 'b'),
            session("/copy/shop".to_string(), 'c'),
            session("/copy/shop".to_string(), 'd'),
        ];

        mark_ambiguous_titles(&mut sessions);

        let titles: Vec<String> = sessions.iter().map(SessionView::title).collect();
        let distinct: std::collections::HashSet<&String> = titles.iter().collect();
        assert_eq!(distinct.len(), titles.len(), "{titles:?}");
    }

    #[test]
    fn many_deep_checkouts_alike_but_for_their_first_folder_are_told_apart_quickly() {
        let session = |path: String| SessionView {
            id: None,
            generation: None,
            project_dir: PathBuf::from(path),
            project: ProjectLabel {
                name: "app".to_string(),
                branch: None,
                folder: "app".to_string(),
                worktree: false,
            },
            show_folder: false,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: None,
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 0,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        };
        let deep = "d/".repeat(1_000);
        let mut sessions: Vec<SessionView> = (0..256)
            .map(|index| session(format!("/r{index}/{deep}app")))
            .collect();
        sessions.push(session(format!("/{deep}app")));

        let started = std::time::Instant::now();
        mark_ambiguous_titles(&mut sessions);
        let took = started.elapsed();

        for (index, session) in sessions.iter().take(256).enumerate() {
            let shown = session.distinct_folder.as_deref().unwrap();
            assert!(shown.starts_with(&format!("r{index}/d/")), "{index}");
            assert!(shown.ends_with("/d/app"), "{index}");
        }
        assert!(
            sessions[256]
                .distinct_folder
                .as_deref()
                .unwrap()
                .starts_with("d/d/")
        );
        assert!(
            took < std::time::Duration::from_secs(3),
            "telling deep look-alike folders apart took {took:?}"
        );
    }

    #[test]
    fn a_tunnel_whose_domain_is_unreadable_stays_listed_with_its_access() {
        for published in [
            serde_json::json!({"domain": "relay.example:8443/path", "access": "public"}),
            serde_json::json!({"domain": null, "access": "public"}),
            serde_json::json!({"domain": ["docs.lpm.fyi"], "access": "public"}),
            serde_json::json!({"access": "public"}),
        ] {
            let tunnel: lpm_runner::dev_session::TunnelExposure =
                serde_json::from_value(published.clone()).unwrap();

            let listed = tunnel_view(&tunnel);

            assert_eq!(listed.domain, None, "{published}");
            assert_eq!(listed.access, TunnelAccess::Public, "{published}");
        }
    }

    #[test]
    fn long_valid_host_names_are_kept_whole_and_invalid_ones_dropped() {
        let long = format!("{}.lpm.llc", "a".repeat(63));
        assert_eq!(hostname(&long), Some(long.clone()));
        assert!(long.len() > 64);
        assert_eq!(hostname("Demo.LPM.fyi."), Some("demo.lpm.fyi".to_string()));
        assert_eq!(hostname("evil\u{1b}[31m.lpm.fyi"), None);
        assert_eq!(hostname("a b.lpm.fyi"), None);
        assert_eq!(hostname(&format!("{}.lpm.llc", "a".repeat(64))), None);
    }

    #[test]
    fn ages_read_as_short_phrases() {
        assert_eq!(ago(10_000, 9_000), "just now");
        assert_eq!(ago(10 * 60_000, 6 * 60_000), "4 min ago");
        assert_eq!(ago(3 * 3_600_000, 0), "3 h ago");
        assert_eq!(ago(86_400_000, 0), "1 day ago");
        assert_eq!(ago(0, 5_000), "just now");
    }

    #[test]
    fn preview_urls_are_built_from_parts_and_reject_anything_else() {
        assert_eq!(
            preview_url(LocalScheme::Https, "localhost", 9443, "/").as_deref(),
            Some("https://localhost:9443/")
        );
        assert_eq!(
            preview_url(LocalScheme::Http, "::1", 3000, "/app").as_deref(),
            Some("http://[::1]:3000/app")
        );
        assert_eq!(
            preview_url(LocalScheme::Http, "Shop.Localhost", 3000, "docs").as_deref(),
            Some("http://shop.localhost:3000/docs")
        );
        assert_eq!(
            preview_url(LocalScheme::Http, "user:pw@evil.example", 80, "/"),
            None
        );
        assert_eq!(
            preview_url(LocalScheme::Http, "localhost/evil", 80, "/"),
            None
        );
        assert_eq!(
            preview_url(LocalScheme::Http, "localhost", 80, "/a?b"),
            None
        );
        assert_eq!(
            preview_url(LocalScheme::Http, "localhost", 80, "/a b"),
            None
        );
    }

    #[test]
    fn different_scripts_in_one_checkout_and_branch_are_not_marked_ambiguous() {
        let mut dev = row("/code/shop", SessionState::Ready, None);
        dev.project.branch = Some(BranchLabel::Branch("main".to_string()));
        let mut start = dev.clone();
        start.script = Some("start".to_string());
        let mut sessions = vec![dev, start];

        mark_ambiguous_titles(&mut sessions);

        assert!(!sessions[0].show_folder);
        assert!(!sessions[1].show_folder);

        let mut second_start = sessions[1].clone();
        second_start.project_dir = PathBuf::from("/code/shop-fix");
        second_start.project.folder = "shop-fix".to_string();
        let mut duplicate_scripts = vec![sessions[1].clone(), second_start];

        mark_ambiguous_titles(&mut duplicate_scripts);

        assert!(duplicate_scripts[0].show_folder);
        assert!(duplicate_scripts[1].show_folder);

        let mut service_web = row("/code/shop-a", SessionState::Ready, None);
        service_web.project.branch = Some(BranchLabel::Branch("main".to_string()));
        service_web.project.folder = "shop-a".to_string();
        service_web.service = Some("web".to_string());
        let mut script_web = row("/code/shop-b", SessionState::Ready, None);
        script_web.project.branch = Some(BranchLabel::Branch("main".to_string()));
        script_web.project.folder = "shop-b".to_string();
        script_web.script = Some("web".to_string());
        let mut mixed = vec![service_web, script_web];

        mark_ambiguous_titles(&mut mixed);

        assert!(
            mixed[0].show_folder && mixed[1].show_folder,
            "service and script with the same visible label should disambiguate by folder"
        );
    }

    #[test]
    fn display_address_prefers_proxy_host_only_when_ready_and_listening() {
        let mut session = row("/code/shop", SessionState::Ready, None);
        session.preview = Some(Preview {
            url: "http://localhost:4321/".to_string(),
            host: "localhost".to_string(),
            scheme: LocalScheme::Http,
            port: 4321,
            base_path: "/".to_string(),
            listening: true,
            listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            owners: vec![1],
        });
        session.proxy_hosts = vec!["shop.test".to_string(), "shop.localhost".to_string()];
        assert_eq!(session.display_address(), "shop.localhost");

        session.proxy_hosts = vec!["shop.test".to_string()];
        assert_eq!(session.display_address(), "http://localhost:4321/");

        session.proxy_hosts = vec!["shop.localhost".to_string()];
        session.preview.as_mut().unwrap().listening = false;
        assert_eq!(
            session.display_address(),
            "http://localhost:4321/ (port closed)"
        );

        session.preview.as_mut().unwrap().listening = true;
        session.state = SessionState::NotListening;
        assert_eq!(session.display_address(), "http://localhost:4321/");
    }

    #[test]
    fn service_view_normalizes_wildcard_hosts_and_rejects_padded_foreign_ips() {
        assert!(!is_foreign_address(browser_host("0.0.0.0").trim()));
        assert!(!is_foreign_address(browser_host("::").trim()));
        assert_eq!(browser_host("0.0.0.0").trim(), "localhost");
        assert_eq!(browser_host("::").trim(), "localhost");
        assert!(is_foreign_address(" 10.0.0.1 "));
        assert!(is_foreign_address(" [2001:db8::1] "));
        assert!(!is_foreign_address(" 127.0.0.1 "));
        assert!(!is_foreign_address(" [::1] "));
    }

    #[test]
    fn shared_controller_sessions_counts_only_local_siblings_with_same_pid_and_identity() {
        let shared_id: ProcessIdentity = serde_json::from_str("\"macos:10:1\"").unwrap();
        let other_id: ProcessIdentity = serde_json::from_str("\"macos:20:1\"").unwrap();
        let mut a = row("/code/api", SessionState::Ready, None);
        a.lpm_pid = 500;
        a.lpm_identity = Some(shared_id.clone());
        let mut b = row("/code/web", SessionState::Ready, None);
        b.lpm_pid = 500;
        b.lpm_identity = Some(shared_id.clone());
        let mut remote = row("/code/remote", SessionState::Ready, None);
        remote.lpm_pid = 500;
        remote.lpm_identity = Some(shared_id);
        remote.local_origin = false;
        let mut solo = row("/code/solo", SessionState::Ready, None);
        solo.lpm_pid = 600;
        solo.lpm_identity = Some(other_id);

        let mut sessions = vec![a, b, remote, solo];
        assign_shared_controller_counts(&mut sessions);
        assert_eq!(sessions[0].shared_controller_sessions, 2);
        assert_eq!(sessions[1].shared_controller_sessions, 2);
        assert_eq!(sessions[2].shared_controller_sessions, 1);
        assert_eq!(sessions[3].shared_controller_sessions, 1);
    }
}
