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
#[serde(rename_all = "camelCase")]
struct PersistedDevSession {
    #[serde(flatten)]
    session: ActiveDevSession,
    #[serde(default)]
    lpm_identity: Option<ProcessIdentity>,
    #[serde(default)]
    owner_identity: Option<ProcessIdentity>,
    #[serde(default)]
    https_active: bool,
    /// The machine and process namespace that published the record. Absent
    /// from records of older CLIs and where it can't be determined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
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

/// RAII lease that removes its active-session record when dropped.
pub struct DevSessionLease {
    path: PathBuf,
    record_bytes: Vec<u8>,
}

/// Prepared active-session record that is not discoverable until committed.
pub struct PreparedDevSession {
    path: PathBuf,
    staged_path: PathBuf,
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
        project_dir: &Path,
        target: LocalTarget,
        owner_pid: Option<u32>,
        owner_identity: Option<ProcessIdentity>,
        service: Option<String>,
        https_active: bool,
    ) -> Result<Self, LpmError> {
        PreparedDevSession::prepare(
            project_dir,
            target,
            owner_pid,
            owner_identity,
            service,
            https_active,
        )?
        .commit()
    }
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
        project_dir: &Path,
        target: LocalTarget,
        owner_pid: Option<u32>,
        owner_identity: Option<ProcessIdentity>,
        service: Option<String>,
        https_active: bool,
    ) -> Result<Self, LpmError> {
        let root = resolved_home(&LpmRoot::from_env()?);
        Self::prepare_in(
            &root,
            project_dir,
            target,
            owner_pid,
            owner_identity,
            service,
            https_active,
        )
    }

    /// Like [`prepare`](Self::prepare), in `root`, which a launch resolves
    /// once with [`resolved_home`] for all its publications.
    pub fn prepare_in(
        root: &LpmRoot,
        project_dir: &Path,
        target: LocalTarget,
        owner_pid: Option<u32>,
        owner_identity: Option<ProcessIdentity>,
        service: Option<String>,
        https_active: bool,
    ) -> Result<Self, LpmError> {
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
        let persisted = PersistedDevSession {
            session: record.clone(),
            lpm_identity,
            owner_identity,
            https_active,
            host: host_marker().map(str::to_owned),
        };
        let path = directory.join(format!(
            "{lpm_pid}-{}.json",
            session_key(&record.project_dir, record.service.as_deref())
        ));
        let bytes = serde_json::to_vec(&persisted)?;
        let staged_path = directory.join(format!(
            ".{}-{:032x}.next",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("session"),
            rand::random::<u128>()
        ));
        lpm_common::write_file_atomic(&staged_path, &bytes)?;
        set_private_file_permissions(&staged_path)?;
        let previous_record_bytes = read_existing_record(&path)?;
        Ok(Self {
            path,
            staged_path,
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
                lpm_common::write_file_atomic(&self.staged_path, &self.record_bytes)?;
                set_private_file_permissions(&self.staged_path)?;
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
                record_bytes: self.record_bytes.clone(),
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
        let lease = self
            .lease
            .take()
            .expect("published session rollback must retain its lease");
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
            let _ = std::fs::remove_file(&self.path);
        }
    }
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
            lpm_common::write_file_atomic(path, bytes)?;
            set_private_file_permissions(path)?;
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

fn session_key(project_dir: &Path, service: Option<&str>) -> String {
    use sha2::Digest as _;

    let mut digest = sha2::Sha256::new();
    digest.update(project_dir.as_os_str().as_encoded_bytes());
    digest.update([0]);
    if let Some(service) = service {
        digest.update(service.as_bytes());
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

/// Observes the current user's `lpm dev` sessions and removes the records
/// of exited ones, looking again when that put a set-aside record back, so
/// a live session that was set aside is listed at once. Returns the
/// observation and how many stale records it still holds.
pub fn observe_and_prune_sessions() -> Result<(DevSessionObservation, usize), LpmError> {
    let root = LpmRoot::from_env()?;
    observe_and_prune_with(&root, &LiveSystem)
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
    // Another host's session can't be the one to share from here, so it
    // never makes the choice uncertain.
    let complete = observation.complete()
        && observation.sessions.iter().all(|observed| {
            observed.state != DevSessionState::Unverified
                || observed.record.origin() == RecordOrigin::Elsewhere
        });
    Ok(ActiveSessions {
        sessions: observation
            .sessions
            .into_iter()
            .filter(|observed| observed.state == DevSessionState::Active)
            .map(|observed| observed.record.session)
            .collect(),
        complete,
    })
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
}

/// A session record whose LPM process is still running.
#[derive(Debug, Clone)]
pub struct ObservedDevSession {
    record: PersistedDevSession,
    state: DevSessionState,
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
    skipped: Vec<SkippedRecordReason>,
    truncated: bool,
    unreadable_entries: usize,
    listener_scan_complete: bool,
}

#[derive(Debug)]
struct StaleRecord {
    path: PathBuf,
    bytes: Vec<u8>,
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
        if self.stale.is_empty() && self.left_aside.is_empty() && self.superseded.is_empty() {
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
        self.stale
            .iter()
            .filter(|stale| remove_record_if_unchanged(&stale.path, &stale.bytes))
            .count()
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

/// Snapshot the current user's `lpm dev` sessions without changing any file.
pub fn observe_sessions() -> Result<DevSessionObservation, LpmError> {
    let root = LpmRoot::from_env()?;
    observe_sessions_with(&root, &LiveSystem)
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
const CONNECT_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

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
    Unknown,
}

fn observe_sessions_with(
    root: &LpmRoot,
    system: &dyn SystemProbe,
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
        match read_session_record(&path) {
            Ok((bytes, record)) => records.push(ReadRecord {
                path,
                bytes,
                record,
            }),
            Err(reason) => observation.skipped.push(reason),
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
    }
    let identities = system.identities(&pids);

    let mut live = Vec::with_capacity(records.len());
    for read in records {
        match lpm_process_liveness(&read.record, &identities, system) {
            OwnerLiveness::Exited => observation.stale.push(StaleRecord {
                path: read.path,
                bytes: read.bytes,
            }),
            OwnerLiveness::Alive => live.push((read.record, true)),
            OwnerLiveness::Unknown => live.push((read.record, false)),
        }
    }

    // Only an owner still the process the record names can make a session
    // active; another process that reused its PID needn't be read at all.
    let listener_pids: HashSet<u32> = live
        .iter()
        .filter(|(_, verified)| *verified)
        .filter_map(|(record, _)| {
            let owner_pid = record.session.owner_pid?;
            let owner = record.owner_identity.as_ref()?;
            (record.session.target.is_loopback() && identities.get(&owner_pid) == Some(owner))
                .then_some(owner_pid)
        })
        .collect();
    let listeners = system.listeners(&listener_pids).map(ListenersByPid::new);
    observation.listener_scan_complete = listeners.is_some();
    let ports_in_use = std::cell::OnceCell::new();
    observation.sessions = live
        .into_iter()
        .map(|(record, lpm_verified)| {
            let state = if lpm_verified {
                endpoint_state(
                    &record,
                    listeners.as_ref(),
                    &identities,
                    system,
                    &ports_in_use,
                )
            } else {
                DevSessionState::Unverified
            };
            ObservedDevSession { record, state }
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
fn is_published_record_name(name: &std::ffi::OsStr) -> bool {
    let name = name.as_encoded_bytes();
    !name.starts_with(b".") && name.ends_with(b".json")
}

fn lpm_process_liveness(
    record: &PersistedDevSession,
    identities: &HashMap<u32, ProcessIdentity>,
    system: &dyn SystemProbe,
) -> OwnerLiveness {
    let pid = record.session.lpm_pid;
    if record.origin() != RecordOrigin::Here {
        // Its process IDs mean nothing here, or may not.
        return OwnerLiveness::Unknown;
    }
    match (record.lpm_identity.as_ref(), identities.get(&pid)) {
        (Some(recorded), Some(current)) if recorded == current => OwnerLiveness::Alive,
        (Some(_), Some(_)) => OwnerLiveness::Exited,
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
fn host_marker() -> Option<&'static str> {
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

fn remove_record_if_unchanged(path: &Path, expected: &[u8]) -> bool {
    remove_record_if_unchanged_with(path, expected, || {}, put_back)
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
    let unchanged = read_record_bytes(&aside).is_ok_and(|moved| moved == expected);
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

fn unix_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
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

fn read_session_record(path: &Path) -> Result<(Vec<u8>, PersistedDevSession), SkippedRecordReason> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| SkippedRecordReason::Unreadable)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(SkippedRecordReason::NotAFile);
    }
    let bytes = read_record_bytes(path).map_err(|error| match error {
        lpm_common::BoundedReadError::TooLarge { .. } => SkippedRecordReason::Oversized,
        _ => SkippedRecordReason::Unreadable,
    })?;
    let record = serde_json::from_slice(&bytes).map_err(|_| SkippedRecordReason::Malformed)?;
    Ok((bytes, record))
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

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the file mode"
)]
fn set_private_file_permissions(_path: &Path) -> Result<(), LpmError> {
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
        }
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
    fn legacy_session_without_process_identities_is_unverified_and_kept() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = None;
        record.owner_identity = None;
        let path = write_record(&root, "10-a.json", &record);

        let active = discover_active_sessions_with(&root, &FakeSystem::healthy())
            .unwrap()
            .sessions;
        let observation = observe_sessions_with(&root, &FakeSystem::healthy()).unwrap();

        assert!(active.is_empty());
        assert!(path.is_file());
        assert_eq!(
            observation.sessions()[0].state(),
            DevSessionState::Unverified
        );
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
            &project,
            LocalTarget::loopback(LocalScheme::Http, 5173),
            Some(42),
            None,
            None,
            false,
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
            &project,
            LocalTarget::loopback(LocalScheme::Http, 5173),
            Some(42),
            None,
            Some("web".into()),
            false,
        )
        .unwrap()
        .commit()
        .unwrap();

        let new = PreparedDevSession::prepare_in(
            &root,
            &project,
            LocalTarget::loopback(LocalScheme::Http, 6173),
            Some(43),
            None,
            Some("web".into()),
            false,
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
            project,
            LocalTarget::loopback(LocalScheme::Http, port),
            Some(pid),
            ports::process_identity_for_pid(pid),
            None,
            https_active,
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
    fn a_record_another_machine_published_is_never_pruned_here() {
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

    /// An identity only another platform's CLI writes.
    fn another_platform_identity() -> ProcessIdentity {
        process_identity(if cfg!(target_os = "linux") {
            "macos:7:1"
        } else {
            "linux:6f1c0d2e-boot:42"
        })
    }

    #[test]
    fn a_record_an_older_cli_wrote_on_another_platform_is_never_pruned_here() {
        let (_temp, root) = temp_root();
        let mut record = persisted_session();
        record.lpm_identity = Some(another_platform_identity());
        record.owner_identity = Some(another_platform_identity());
        let path = write_record(&root, "10-a.json", &record);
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
            &project,
            LocalTarget::loopback(LocalScheme::Http, 5173),
            Some(42),
            None,
            None,
            false,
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

        let removed = remove_record_if_unchanged_with(&path, &stale_bytes, || {}, |_, _| false);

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
            &project,
            LocalTarget::loopback(LocalScheme::Http, 5173),
            Some(42),
            None,
            Some("web".into()),
            false,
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
            &project,
            LocalTarget::loopback(LocalScheme::Http, 5173),
            Some(42),
            None,
            Some("web".into()),
            false,
        )
        .unwrap()
        .commit()
        .unwrap();
        let old_bytes = old.record_bytes.clone();
        let new = PreparedDevSession::prepare_in(
            &root,
            &project,
            LocalTarget::loopback(LocalScheme::Http, 6173),
            Some(43),
            None,
            Some("web".into()),
            false,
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
            &project,
            LocalTarget::loopback(LocalScheme::Http, 5173),
            Some(42),
            None,
            Some("web".into()),
            false,
        )
        .unwrap()
        .commit()
        .unwrap();
        let old_bytes = old.record_bytes.clone();
        let new = PreparedDevSession::prepare_in(
            &root,
            &project,
            LocalTarget::loopback(LocalScheme::Http, 6173),
            Some(43),
            None,
            Some("web".into()),
            false,
        )
        .unwrap();

        let publication = new.commit_reversible().unwrap();
        assert_ne!(std::fs::read(&old.path).unwrap(), old_bytes);
        publication.rollback().unwrap();

        assert_eq!(std::fs::read(&old.path).unwrap(), old_bytes);
    }
}
