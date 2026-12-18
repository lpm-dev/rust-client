//! Copies of freshly published objects, made while an install is still
//! resolving, that a link entry populated afterwards takes by rename instead
//! of copying the object on the install's critical path.
//!
//! Each object is copied at most once: by a worker, or by the link entry
//! that needs it before a worker starts on it. The first entry that needs a
//! copy a worker is making waits for it.
//!
//! Each install keeps its copies in its own directory under
//! `link-staging/`, locked for as long as the install runs. A directory whose
//! lock nobody holds belongs to an install that ended without cleaning up; it
//! is set aside and removed in the background by the next install that
//! starts copying or the first publish of any store on the root, and in the
//! foreground by `lpm cache prune --apply`.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak, mpsc};
use std::thread::JoinHandle;

use lpm_common::LpmError;

use super::fs_util::{
    create_tmp_dir_locked, ensure_store_tier_dir_locked, materialize_into_with_integrity,
    tmp_sibling,
};
use super::tree_hash::{TreeMetadataDigests, compute_tree_metadata_integrities};

const LINK_STAGING_DIR: &str = "link-staging";
const LINK_STAGING_CLEANUP_LOCK: &str = "cleanup.lock";
const LOCK_SUFFIX: &str = ".lock";
const INSTALL_DIR_STEM: &str = "install";
/// Directories set aside for removal, which no install uses any more.
const TRASH_DIR_STEM: &str = "trash";
/// Background copiers at most. Each copy takes one of the volume's two link
/// writer slots, so a third would only queue.
const MAX_LINK_PRECLONE_WORKERS: usize = 2;

/// A copy to make. `sequence` names its directory and ties together the
/// timeline records of its queueing, copying, waits and adoption, which run
/// under unrelated spans on different threads.
struct Job {
    object_dir: Arc<Path>,
    key: Arc<Path>,
    sequence: u64,
}

/// The key an object's copy is kept under: the object directory's name.
/// Objects are named by their content, so the name identifies one however
/// the store root a caller holds is spelled.
fn copy_key(object_dir: &Path) -> &Path {
    object_dir.file_name().map_or(object_dir, Path::new)
}

/// A copy ready to adopt, with what it and its object were when it was made.
struct Staged {
    path: PathBuf,
    sequence: u64,
    identity: DirectoryIdentity,
    /// A repaired object is a new directory at the same path.
    object_identity: DirectoryIdentity,
    digests: TreeMetadataDigests,
}

/// Which directory is at a path. A directory made again after one was
/// removed can get the old inode number (ext4 reuses them at once), so its
/// birth time is part of what tells them apart where the volume records it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct DirectoryIdentity {
    dev: u64,
    ino: u64,
    born: Option<std::time::SystemTime>,
}

/// Where an object's copy stands.
enum CopyState {
    Queued,
    /// A worker is making it. The first entry that needs it waits for it;
    /// another entry for the object (another peer context) can't take it
    /// too, so it copies the object itself instead of waiting.
    Copying {
        sequence: u64,
        awaited: bool,
    },
    Ready(Staged),
    /// An entry took the copy, or needed the object before a worker started
    /// on it and copies it itself, so the queued copy is skipped.
    Claimed,
}

struct Shared {
    dir: PathBuf,
    copies: Mutex<HashMap<Arc<Path>, CopyState>>,
    copy_settled: Condvar,
    jobs: Mutex<mpsc::Receiver<Job>>,
    stopped: AtomicBool,
    next_sequence: AtomicU64,
    /// Entries blocked waiting for a copy, so tests can act once one is.
    #[cfg(test)]
    waiting_entries: std::sync::atomic::AtomicUsize,
}

impl Shared {
    fn copies(&self) -> MutexGuard<'_, HashMap<Arc<Path>, CopyState>> {
        self.copies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A copy a link entry took, to place with [`Self::place`]. One dropped
/// unplaced, as when the entry fails before placing it, is removed.
pub(crate) struct TakenCopy {
    staged: Option<Staged>,
}

impl TakenCopy {
    /// Moves the copy to `destination`, which must not exist, and returns its
    /// metadata digests. `None`, discarding the copy, when it or `object_dir`
    /// is no longer the directory it was when the copy was made.
    pub(crate) fn place(
        mut self,
        object_dir: &Path,
        destination: &Path,
    ) -> Option<TreeMetadataDigests> {
        let staged = self.staged.take()?;
        let _span = tracing::trace_span!(
            target: "lpm_install_timeline",
            "link_preclone_adopt",
            sequence = staged.sequence
        )
        .entered();
        let unchanged = directory_identity(&staged.path) == Some(staged.identity)
            && directory_identity(object_dir) == Some(staged.object_identity);
        let adopted = unchanged && std::fs::rename(&staged.path, destination).is_ok();
        tracing::event!(name: "adopt_result", target: "lpm_install_timeline", tracing::Level::TRACE, success = adopted);
        if !adopted {
            let _ = std::fs::remove_dir_all(&staged.path);
        }
        adopted.then_some(staged.digests)
    }
}

impl Drop for TakenCopy {
    fn drop(&mut self) {
        if let Some(staged) = self.staged.take() {
            let _ = std::fs::remove_dir_all(&staged.path);
        }
    }
}

#[cfg(test)]
pub(crate) struct Adoption {
    pub(crate) digests: Option<TreeMetadataDigests>,
    pub(crate) wait_ns: u64,
}

pub(crate) struct LinkPreclones {
    shared: Arc<Shared>,
    jobs: Mutex<Option<mpsc::Sender<Job>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    lock_path: PathBuf,
    lock: Mutex<Option<lpm_common::SingleFileExclusiveLockHandle>>,
}

/// The copies for `store_root`, shared by every install pipeline in this
/// process that uses the store (each target of a workspace install has its
/// own `Store`, while one of them fetches for all). Copying stops, and
/// unadopted copies are removed, when the last pipeline lets go.
pub(crate) fn shared_for_root(store_root: &Path) -> Result<Arc<LinkPreclones>, LpmError> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Weak<LinkPreclones>>>> = OnceLock::new();
    // Pipelines key the store by its canonical path, which only exists once
    // the store does: a pipeline that started before the store was made
    // would otherwise key it by another spelling and copy for itself alone.
    ensure_store_tier_dir_locked(&store_root.join(LINK_STAGING_DIR))
        .map_err(|error| LpmError::Store(format!("failed to create link staging dir: {error}")))?;
    let key = std::fs::canonicalize(store_root).map_err(|error| {
        LpmError::Store(format!(
            "failed to resolve store root {}: {error}",
            store_root.display()
        ))
    })?;
    let mut registry = REGISTRY
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = registry.get(&key).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    let created = Arc::new(LinkPreclones::start(store_root)?);
    registry.retain(|_, preclones| preclones.strong_count() > 0);
    registry.insert(key, Arc::downgrade(&created));
    Ok(created)
}

impl LinkPreclones {
    /// Starts copying into a new directory under `store_root`, after setting
    /// aside, for removal in the background, directories left by installs
    /// that no longer hold their lock.
    pub(crate) fn start(store_root: &Path) -> Result<Self, LpmError> {
        // One core is left to extraction and resolution.
        let workers = lpm_common::resources::effective_cpu_count()
            .saturating_sub(1)
            .clamp(1, MAX_LINK_PRECLONE_WORKERS);
        Self::start_with_workers(store_root, workers)
    }

    fn start_with_workers(store_root: &Path, workers: usize) -> Result<Self, LpmError> {
        let root = store_root.join(LINK_STAGING_DIR);
        ensure_store_tier_dir_locked(&root).map_err(|error| {
            LpmError::Store(format!("failed to create link staging dir: {error}"))
        })?;
        // The directory and its lock are made under the cleanup lock, so a
        // concurrent sweep never finds this install's directory unlocked.
        let (dir, lock_path, lock, abandoned) = {
            let _cleanup = lock_staging_cleanup(&root)?;
            let abandoned = set_aside_abandoned_locked(&root);
            if let Some(error) = &abandoned.first_error {
                tracing::debug!("left some abandoned link staging as it is: {error}");
            }
            let dir = tmp_sibling(&root.join(INSTALL_DIR_STEM));
            create_tmp_dir_locked(&dir).map_err(|error| {
                LpmError::Store(format!("failed to create link staging dir: {error}"))
            })?;
            let lock_path = staging_lock_path(&root, dir.file_name().unwrap_or_default());
            match lpm_common::acquire_single_file_exclusive_lock(&lock_path) {
                Ok(lock) => (dir, lock_path, lock, abandoned.trash),
                Err(error) => {
                    let _ = std::fs::remove_dir_all(&dir);
                    return Err(error);
                }
            }
        };
        remove_trash_in_background(abandoned);

        let (tx, rx) = mpsc::channel::<Job>();
        let mut preclones = Self {
            shared: Arc::new(Shared {
                dir,
                copies: Mutex::new(HashMap::new()),
                copy_settled: Condvar::new(),
                jobs: Mutex::new(rx),
                stopped: AtomicBool::new(false),
                next_sequence: AtomicU64::new(0),
                #[cfg(test)]
                waiting_entries: std::sync::atomic::AtomicUsize::new(0),
            }),
            jobs: Mutex::new(Some(tx)),
            workers: Mutex::new(Vec::with_capacity(workers)),
            lock_path,
            lock: Mutex::new(Some(lock)),
        };
        for _ in 0..workers {
            let shared = Arc::clone(&preclones.shared);
            // On failure `preclones` drops, which stops the workers already
            // started and removes the directory.
            let worker = std::thread::Builder::new()
                .name("lpm-link-preclone".into())
                .spawn(move || copy_until_stopped(&shared))
                .map_err(|error| {
                    LpmError::Store(format!("failed to start link preclone worker: {error}"))
                })?;
            preclones
                .workers
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(worker);
        }
        Ok(preclones)
    }

    /// Queues a copy of a freshly published object, unless it already has
    /// one. In a workspace install some targets link while objects for the
    /// others are still arriving, so publishing keeps queueing copies after
    /// linking begins.
    pub(crate) fn schedule(&self, object_dir: &Path) {
        if self.shared.stopped.load(Ordering::Acquire) {
            return;
        }
        let jobs = self
            .jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(jobs) = jobs.as_ref() else {
            return;
        };
        let key: Arc<Path> = Arc::from(copy_key(object_dir));
        match self.shared.copies().entry(Arc::clone(&key)) {
            Entry::Occupied(_) => return,
            Entry::Vacant(vacant) => {
                vacant.insert(CopyState::Queued);
            }
        }
        let sequence = self.shared.next_sequence.fetch_add(1, Ordering::Relaxed);
        tracing::event!(name: "link_preclone_queued", target: "lpm_install_timeline", tracing::Level::TRACE, sequence);
        let _ = jobs.send(Job {
            object_dir: Arc::from(object_dir),
            key,
            sequence,
        });
    }

    /// Takes the copy of `object_dir` for a link entry, waiting for it if a
    /// worker is making it, and says how long it waited. `None` when the
    /// entry has to copy the object itself: no copy was scheduled, another
    /// entry took it or waits for it, or it failed. A queued copy no worker
    /// has started is claimed, so none ever starts.
    pub(crate) fn take(&self, object_dir: &Path) -> (Option<TakenCopy>, u64) {
        let (staged, wait_ns) = self.take_copy(object_dir);
        (
            staged.map(|staged| TakenCopy {
                staged: Some(staged),
            }),
            wait_ns,
        )
    }

    #[cfg(test)]
    pub(crate) fn adopt(&self, object_dir: &Path, destination: &Path) -> Adoption {
        let (taken, wait_ns) = self.take(object_dir);
        Adoption {
            digests: taken.and_then(|taken| taken.place(object_dir, destination)),
            wait_ns,
        }
    }

    fn take_copy(&self, object_dir: &Path) -> (Option<Staged>, u64) {
        let key = copy_key(object_dir);
        let mut copies = self.shared.copies();
        let mut waited_for = None;
        let mut wait_started = None;
        let staged = loop {
            let Some(state) = copies.get_mut(key) else {
                break None;
            };
            match std::mem::replace(state, CopyState::Claimed) {
                CopyState::Ready(staged) => break Some(staged),
                CopyState::Copying { sequence, awaited } => {
                    *state = CopyState::Copying {
                        sequence,
                        awaited: true,
                    };
                    if wait_decision(sequence, awaited, waited_for) == WaitDecision::CopyItself {
                        break None;
                    }
                    if waited_for.is_none() {
                        tracing::event!(name: "link_preclone_wait", target: "lpm_install_timeline", tracing::Level::TRACE, sequence);
                        waited_for = Some(sequence);
                        wait_started = Some(std::time::Instant::now());
                    }
                    #[cfg(test)]
                    self.shared.waiting_entries.fetch_add(1, Ordering::SeqCst);
                    copies = self
                        .shared
                        .copy_settled
                        .wait(copies)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    #[cfg(test)]
                    self.shared.waiting_entries.fetch_sub(1, Ordering::SeqCst);
                }
                CopyState::Queued | CopyState::Claimed => break None,
            }
        };
        let wait_ns = wait_started.map_or(0, |started| {
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
        });
        (staged, wait_ns)
    }

    #[cfg(test)]
    pub(crate) fn wait_until_ready(&self, object_dir: &Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !matches!(
            self.shared.copies().get(copy_key(object_dir)),
            Some(CopyState::Ready(_))
        ) {
            assert!(
                std::time::Instant::now() < deadline,
                "copy of {} never became ready",
                object_dir.display()
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Stops the copiers and removes every copy no entry adopted.
    fn finish(&self) {
        self.shared.stopped.store(true, Ordering::Release);
        drop(
            self.jobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        for worker in std::mem::take(
            &mut *self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ) {
            let _ = worker.join();
        }
        self.shared.copies().clear();
        self.shared.copy_settled.notify_all();
        // Usually every copy was taken and the directory is empty. Copies no
        // entry took are removed off the install's path; a process that exits
        // first leaves them as trash for the next sweep.
        if std::fs::remove_dir(&self.shared.dir).is_err()
            && let Some(root) = self.shared.dir.parent()
        {
            match set_aside(root, &self.shared.dir) {
                Ok(Some(trash)) => remove_trash_in_background(vec![trash]),
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!("removing link staging in place: {error}");
                    let _ = std::fs::remove_dir_all(&self.shared.dir);
                }
            }
        }
        if self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .is_some()
        {
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WaitDecision {
    Wait,
    CopyItself,
}

/// What an entry does on finding the copy `sequence` in progress, `awaited`
/// by an entry already, having itself waited for `waited_for` if anything.
/// Only one entry can take a copy, so only the first to need it waits; an
/// entry whose copy failed doesn't wait for one retried for someone else.
fn wait_decision(sequence: u64, awaited: bool, waited_for: Option<u64>) -> WaitDecision {
    match waited_for {
        Some(waited_for) if waited_for == sequence => WaitDecision::Wait,
        Some(_) => WaitDecision::CopyItself,
        None if awaited => WaitDecision::CopyItself,
        None => WaitDecision::Wait,
    }
}

impl std::fmt::Debug for LinkPreclones {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LinkPreclones")
            .field("dir", &self.shared.dir)
            .finish_non_exhaustive()
    }
}

impl Drop for LinkPreclones {
    fn drop(&mut self) {
        self.finish();
    }
}

fn copy_until_stopped(shared: &Shared) {
    loop {
        let next = shared
            .jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv();
        let Ok(job) = next else {
            return;
        };
        if shared.stopped.load(Ordering::Acquire) {
            return;
        }
        copy_job(shared, &job);
    }
}

/// Makes the copy `job` asks for, unless an entry claimed the object first.
fn copy_job(shared: &Shared, job: &Job) {
    // A copy an entry claimed, or one copying no longer wants, isn't worth a
    // turn at a writer slot.
    if shared.stopped.load(Ordering::Acquire)
        || !matches!(
            shared.copies().get(job.key.as_ref()),
            Some(CopyState::Queued)
        )
    {
        return;
    }
    // A copy takes one of the volume's link writer slots, as the entry it
    // stands in for would: in a workspace install targets link while copies
    // for the others are still being made, and the volume serializes both.
    // The slot is taken before the copy is marked in progress, so an entry
    // waiting for a copy in progress always leaves a slot to its worker.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let writer_slot = super::store::acquire_volume_populate_permit();
    // Copying may have stopped while this worker waited for its slot.
    if shared.stopped.load(Ordering::Acquire) {
        return;
    }
    let path = shared.dir.join(job.sequence.to_string());
    let Some(copy) = CopyInProgress::begin(shared, &job.key, job.sequence, path) else {
        return;
    };
    // A root span: parenting it to the publish that queued it would hold
    // that span open, and skew its duration, until the copy finished.
    let _span = tracing::trace_span!(
        target: "lpm_install_timeline",
        parent: None,
        "link_preclone",
        sequence = job.sequence
    )
    .entered();
    let staged = copy_object_with_permit(
        &job.object_dir,
        &copy.path,
        job.sequence,
        &shared.stopped,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Some(writer_slot),
    );
    tracing::event!(name: "copy_result", target: "lpm_install_timeline", tracing::Level::TRACE, success = staged.is_some());
    copy.finish(staged);
}

/// A copy a worker is making. However it ends, finished or dropped midway as
/// a panic would, entries waiting on it are released: with the copy, or
/// without one when it failed, so none waits forever.
struct CopyInProgress<'a> {
    shared: &'a Shared,
    key: &'a Path,
    path: PathBuf,
    made: Option<Staged>,
}

impl<'a> CopyInProgress<'a> {
    fn begin(shared: &'a Shared, key: &'a Path, sequence: u64, path: PathBuf) -> Option<Self> {
        let mut copies = shared.copies();
        let state = copies.get_mut(key)?;
        if !matches!(state, CopyState::Queued) {
            return None;
        }
        *state = CopyState::Copying {
            sequence,
            awaited: false,
        };
        Some(Self {
            shared,
            key,
            path,
            made: None,
        })
    }

    fn finish(mut self, made: Option<Staged>) {
        self.made = made;
    }
}

impl Drop for CopyInProgress<'_> {
    fn drop(&mut self) {
        let (kept, awaited) = {
            let mut copies = self.shared.copies();
            let stopped = self.shared.stopped.load(Ordering::Acquire);
            let awaited = matches!(
                copies.get(self.key),
                Some(CopyState::Copying { awaited: true, .. })
            );
            let kept = match (copies.get_mut(self.key), self.made.take()) {
                (Some(state), Some(staged)) if !stopped => {
                    *state = CopyState::Ready(staged);
                    true
                }
                (Some(_), _) => {
                    copies.remove(self.key);
                    false
                }
                (None, _) => false,
            };
            (kept, awaited)
        };
        if awaited {
            self.shared.copy_settled.notify_all();
        }
        if !kept {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Copies an object the way a link entry would on a volume that serializes
/// link writes, recording the copy's identity and metadata digests so
/// adoption can tell it was left alone.
#[cfg(test)]
fn copy_object(
    object_dir: &Path,
    path: &Path,
    sequence: u64,
    stopped: &AtomicBool,
) -> Option<Staged> {
    copy_object_with_permit(
        object_dir,
        path,
        sequence,
        stopped,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        None,
    )
}

fn copy_object_with_permit(
    object_dir: &Path,
    path: &Path,
    sequence: u64,
    stopped: &AtomicBool,
    #[cfg(any(target_os = "macos", target_os = "linux"))] writer_slot: Option<
        super::store::VolumePopulatePermit,
    >,
) -> Option<Staged> {
    let object_identity = directory_identity(object_dir)?;
    let materialized =
        materialize_into_with_integrity(object_dir, path, false, false, false).ok()?;
    // Release the volume writer permit immediately after the mutating clone/copy
    // so read-only metadata walks never stall other link populates.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    drop(writer_slot);
    let digests = match materialized {
        Some(digests) => digests,
        // The tree walk is skipped for a copy the install no longer wants.
        None if stopped.load(Ordering::Acquire) => return None,
        None => compute_tree_metadata_integrities(path).ok()?,
    };
    let identity = directory_identity(path)?;
    if directory_identity(object_dir)? != object_identity {
        return None;
    }
    Some(Staged {
        path: path.to_path_buf(),
        sequence,
        identity,
        object_identity,
        digests,
    })
}

fn directory_identity(path: &Path) -> Option<DirectoryIdentity> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    metadata.file_type().is_dir().then(|| DirectoryIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        born: metadata.created().ok(),
    })
}

/// Removes the copies left by installs that ended without cleaning up, and
/// says how many staging directories it removed. Copies an install still
/// holds the lock of are kept.
pub(crate) fn sweep_abandoned_in_store(store_root: &Path) -> Result<usize, LpmError> {
    let Some(root) = existing_staging_root(store_root) else {
        return Ok(0);
    };
    let abandoned = {
        let _cleanup = lock_staging_cleanup(&root)?;
        set_aside_abandoned_locked(&root)
    };
    let removed = remove_trash(&abandoned.trash);
    match (abandoned.first_error, removed) {
        (Some(error), _) | (None, Err(error)) => Err(error),
        (None, Ok(removed)) => Ok(removed),
    }
}

/// Sets abandoned copies aside under the cleanup lock and removes them on a
/// thread of its own, so the caller never waits on the removal. Does nothing
/// while another sweep holds the lock.
pub(crate) fn sweep_abandoned_in_background(store_root: &Path) {
    let Some(root) = existing_staging_root(store_root) else {
        return;
    };
    let cleanup = match try_lock_staging(&root.join(LINK_STAGING_CLEANUP_LOCK), true) {
        Ok(Some(cleanup)) => cleanup,
        Ok(None) => return,
        Err(error) => {
            tracing::debug!("left abandoned link staging for a later sweep: {error}");
            return;
        }
    };
    let abandoned = set_aside_abandoned_locked(&root);
    drop(cleanup);
    if let Some(error) = &abandoned.first_error {
        tracing::debug!("left some abandoned link staging as it is: {error}");
    }
    remove_trash_in_background(abandoned.trash);
}

fn existing_staging_root(store_root: &Path) -> Option<PathBuf> {
    let root = store_root.join(LINK_STAGING_DIR);
    std::fs::symlink_metadata(&root)
        .is_ok_and(|metadata| metadata.is_dir())
        .then_some(root)
}

fn lock_staging_cleanup(
    root: &Path,
) -> Result<lpm_common::SingleFileExclusiveLockHandle, LpmError> {
    lpm_common::acquire_single_file_exclusive_lock(root.join(LINK_STAGING_CLEANUP_LOCK))
}

fn staging_lock_path(root: &Path, dir_name: &std::ffi::OsStr) -> PathBuf {
    let mut name = dir_name.to_os_string();
    name.push(LOCK_SUFFIX);
    root.join(name)
}

/// Opens `lock_path`, never through a link, and takes its lock if nobody
/// holds it. `None` when it is held, or (without `create`) when it doesn't
/// exist.
fn try_lock_staging(
    lock_path: &Path,
    create: bool,
) -> Result<Option<lpm_common::SingleFileExclusiveLockHandle>, LpmError> {
    let opened = if create {
        lpm_common::open_lock_file_nofollow(lock_path)
    } else {
        open_existing_lock_file_nofollow(lock_path)
    };
    let file = match opened {
        Ok(file) => file,
        Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(LpmError::Store(format!(
                "failed to open link staging lock {}: {error}",
                lock_path.display()
            )));
        }
    };
    lpm_common::try_acquire_single_file_exclusive_lock_from_file(file)
}

fn open_existing_lock_file_nofollow(lock_path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(format!(
            "refusing lock path that is not a regular file: {}",
            lock_path.display()
        )));
    }
    Ok(file)
}

/// What a sweep set aside for removal, and the first entry it couldn't
/// handle; it keeps going past those.
struct Abandoned {
    trash: Vec<PathBuf>,
    first_error: Option<LpmError>,
}

/// Under the cleanup lock: renames each abandoned install directory aside as
/// trash and collects it with trash an earlier sweep left, for removal once
/// the lock is released, and removes lock files whose directory is gone.
fn set_aside_abandoned_locked(root: &Path) -> Abandoned {
    let mut abandoned = Abandoned {
        trash: Vec::new(),
        first_error: None,
    };
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) => {
            abandoned.first_error = Some(LpmError::Store(format!(
                "failed to scan link staging dirs: {error}"
            )));
            return abandoned;
        }
    };
    for entry in entries {
        let outcome = entry
            .map_err(|error| {
                LpmError::Store(format!("failed to inspect link staging dir: {error}"))
            })
            .and_then(|entry| set_aside_entry(root, &entry));
        match outcome {
            Ok(Some(trash)) => abandoned.trash.push(trash),
            Ok(None) => {}
            Err(error) => {
                abandoned.first_error.get_or_insert(error);
            }
        }
    }
    abandoned
}

/// The trash one staging entry leaves: an abandoned install directory set
/// aside, or trash an earlier sweep left. Removes the lock file of an install
/// that removed its directory but exited before its lock file.
fn set_aside_entry(root: &Path, entry: &std::fs::DirEntry) -> Result<Option<PathBuf>, LpmError> {
    let file_type = entry
        .file_type()
        .map_err(|error| LpmError::Store(format!("failed to inspect link staging dir: {error}")))?;
    let name = entry.file_name();
    let Some(name_text) = name.to_str() else {
        return Ok(None);
    };
    if file_type.is_dir() {
        if is_generated_name(name_text, TRASH_DIR_STEM) {
            let trash = entry.path();
            return Ok((!trash_in_removal()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&trash))
            .then_some(trash));
        }
        if !is_generated_name(name_text, INSTALL_DIR_STEM) {
            return Ok(None);
        }
        let lock_path = staging_lock_path(root, &name);
        let Some(lock) = try_lock_staging(&lock_path, true)? else {
            return Ok(None);
        };
        let trash = set_aside(root, &entry.path());
        drop(lock);
        let _ = std::fs::remove_file(lock_path);
        return trash;
    }
    if !file_type.is_file() || name_text == LINK_STAGING_CLEANUP_LOCK {
        return Ok(None);
    }
    let Some(dir_name) = name_text
        .strip_suffix(LOCK_SUFFIX)
        .filter(|dir_name| is_generated_name(dir_name, INSTALL_DIR_STEM))
    else {
        return Ok(None);
    };
    if std::fs::symlink_metadata(root.join(dir_name)).is_ok() {
        return Ok(None);
    }
    if let Some(lock) = try_lock_staging(&entry.path(), false)? {
        drop(lock);
        let _ = std::fs::remove_file(entry.path());
    }
    Ok(None)
}

/// Whether `name` is one [`tmp_sibling`] made from `stem`, so a directory
/// someone else put in the staging root is never taken for one of ours.
fn is_generated_name(name: &str, stem: &str) -> bool {
    name.strip_prefix(stem)
        .and_then(|rest| rest.strip_prefix(".tmp."))
        .is_some_and(|suffix| {
            suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// Renames `dir` to a new trash name in `root`. `None` when it is already
/// gone, as when its install finished while a sweep looked at it.
fn set_aside(root: &Path, dir: &Path) -> Result<Option<PathBuf>, LpmError> {
    let trash = tmp_sibling(&root.join(TRASH_DIR_STEM));
    match std::fs::rename(dir, &trash) {
        Ok(()) => Ok(Some(trash)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(LpmError::Store(format!(
            "failed to set aside link staging dir {}: {error}",
            dir.display()
        ))),
    }
}

/// Removes trash and says how many directories it removed; one another
/// sweep removed first is not an error.
fn remove_trash(trash: &[PathBuf]) -> Result<usize, LpmError> {
    let mut removed = 0;
    let mut first_error = None;
    for dir in trash {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                first_error.get_or_insert(LpmError::Store(format!(
                    "failed to remove link staging trash {}: {error}",
                    dir.display()
                )));
            }
        }
    }
    first_error.map_or(Ok(removed), Err)
}

/// Trash this process is removing in the background, which a sweep running
/// meanwhile, for another store on the root, leaves to that removal.
fn trash_in_removal() -> &'static Mutex<std::collections::HashSet<PathBuf>> {
    static IN_REMOVAL: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    IN_REMOVAL.get_or_init(Default::default)
}

fn remove_trash_in_background(trash: Vec<PathBuf>) {
    if trash.is_empty() {
        return;
    }
    let release = |trash: &[PathBuf]| {
        let mut in_removal = trash_in_removal()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for dir in trash {
            in_removal.remove(dir);
        }
    };
    trash_in_removal()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .extend(trash.iter().cloned());
    let removing = trash.clone();
    let spawned = std::thread::Builder::new()
        .name("lpm-link-staging-cleanup".into())
        .spawn(move || {
            if let Err(error) = remove_trash(&removing) {
                tracing::debug!("left link staging trash for a later sweep: {error}");
            }
            release(&removing);
        });
    if let Err(error) = spawned {
        tracing::debug!("left link staging trash for a later sweep: {error}");
        release(&trash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_object(root: &Path, name: &str) -> PathBuf {
        let object = root.join(name);
        std::fs::create_dir_all(object.join("lib")).unwrap();
        std::fs::write(
            object.join("package.json"),
            format!(r#"{{"name":"{name}"}}"#),
        )
        .unwrap();
        std::fs::write(object.join("lib/index.js"), b"module.exports = 1;").unwrap();
        object
    }

    #[test]
    fn an_adopted_copy_is_moved_into_place_once_with_its_digests() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-a");
        let preclones = LinkPreclones::start(store.path()).unwrap();
        preclones.schedule(&object);
        preclones.wait_until_ready(&object);

        let destination = store.path().join("entry/node_modules/object-a");
        std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
        let adoption = preclones.adopt(&object, &destination);
        assert_eq!(adoption.wait_ns, 0, "a ready copy needs no wait");
        let digests = adoption.digests.expect("the ready copy is adopted");

        assert_eq!(
            std::fs::read(destination.join("lib/index.js")).unwrap(),
            b"module.exports = 1;"
        );
        assert_eq!(
            digests,
            compute_tree_metadata_integrities(&destination).unwrap(),
            "the digests recorded at copy time still describe the moved tree"
        );
        assert!(
            preclones
                .adopt(&object, &store.path().join("second"))
                .digests
                .is_none(),
            "a second entry for the same object copies it itself"
        );
        assert_ne!(
            std::fs::metadata(object.join("lib/index.js"))
                .unwrap()
                .ino(),
            std::fs::metadata(destination.join("lib/index.js"))
                .unwrap()
                .ino(),
            "the entry never shares inodes with the object"
        );
    }

    #[test]
    fn a_copy_replaced_after_it_was_made_is_discarded() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-b");
        let preclones = LinkPreclones::start(store.path()).unwrap();
        preclones.schedule(&object);
        preclones.wait_until_ready(&object);
        let staged_path = match &preclones.shared.copies()[copy_key(&object)] {
            CopyState::Ready(staged) => staged.path.clone(),
            _ => unreachable!("the copy is ready"),
        };
        // Kept until the replacement exists, so it can't take the old inode.
        let original = store.path().join("original-copy");
        std::fs::rename(&staged_path, &original).unwrap();
        std::fs::create_dir_all(&staged_path).unwrap();

        let destination = store.path().join("entry-b");
        assert!(preclones.adopt(&object, &destination).digests.is_none());
        assert!(!destination.exists());
        assert!(!staged_path.exists(), "the replaced copy is removed");
    }

    #[test]
    fn finishing_removes_copies_no_entry_adopted() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-c");
        let preclones = LinkPreclones::start(store.path()).unwrap();
        preclones.schedule(&object);
        preclones.wait_until_ready(&object);
        let dir = preclones.shared.dir.clone();

        preclones.finish();

        assert!(!dir.exists());
        preclones.schedule(&object);
        assert!(
            preclones
                .adopt(&object, &store.path().join("late"))
                .digests
                .is_none()
        );
    }

    #[test]
    fn pipelines_on_one_store_share_copies_until_the_last_lets_go() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-d");
        let fetching = shared_for_root(store.path()).unwrap();
        let linking = shared_for_root(store.path()).unwrap();
        assert!(Arc::ptr_eq(&fetching, &linking));
        fetching.schedule(&object);
        linking.wait_until_ready(&object);
        let dir = fetching.shared.dir.clone();

        drop(fetching);
        assert!(
            dir.exists(),
            "a pipeline still using the store keeps the copies"
        );
        assert!(
            linking
                .adopt(&object, &store.path().join("entry-d"))
                .digests
                .is_some()
        );
        drop(linking);
        assert!(
            !dir.exists(),
            "the last pipeline to let go removes the staging dir"
        );
    }

    #[test]
    fn pipelines_share_copies_when_the_store_is_created_between_their_starts() {
        let real = tempfile::tempdir().unwrap();
        let links = tempfile::tempdir().unwrap();
        let linked = links.path().join("home");
        std::os::unix::fs::symlink(real.path(), &linked).unwrap();
        let store_root = linked.join("store");

        let first = shared_for_root(&store_root).unwrap();
        let second = shared_for_root(&store_root).unwrap();

        assert!(
            Arc::ptr_eq(&first, &second),
            "a store reached through a link is still one store"
        );
    }

    #[test]
    fn an_object_copied_through_one_spelling_of_the_store_is_taken_through_another() {
        let real = tempfile::tempdir().unwrap();
        let links = tempfile::tempdir().unwrap();
        let linked = links.path().join("store");
        std::os::unix::fs::symlink(real.path(), &linked).unwrap();
        write_object(real.path(), "object-n");
        let preclones = LinkPreclones::start(real.path()).unwrap();
        let through_link = linked.join("object-n");
        preclones.schedule(&through_link);
        preclones.wait_until_ready(&through_link);

        let adoption = preclones.adopt(&real.path().join("object-n"), &real.path().join("entry-n"));

        assert!(
            adoption.digests.is_some(),
            "one object, whichever way the store's path is spelled"
        );
    }

    #[test]
    fn a_new_install_removes_staging_left_by_one_that_ended_without_cleaning_up() {
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join(LINK_STAGING_DIR);
        let abandoned = root.join("install.tmp.00000000000000a1");
        std::fs::create_dir_all(abandoned.join("0")).unwrap();
        let live = LinkPreclones::start(store.path()).unwrap();

        let next = LinkPreclones::start(store.path()).unwrap();

        assert!(!abandoned.exists(), "an unlocked staging dir is removed");
        assert!(
            live.shared.dir.exists(),
            "a staging dir whose install still holds its lock is kept"
        );
        drop(next);
        drop(live);
    }

    #[test]
    fn a_store_sweep_removes_abandoned_copies_and_stray_locks_but_keeps_a_live_install() {
        let store = tempfile::tempdir().unwrap();
        assert_eq!(
            sweep_abandoned_in_store(store.path()).unwrap(),
            0,
            "a store that never copied has nothing to sweep"
        );
        let object = write_object(store.path(), "object-e");
        let live = LinkPreclones::start(store.path()).unwrap();
        live.schedule(&object);
        live.wait_until_ready(&object);
        let root = store.path().join(LINK_STAGING_DIR);
        let abandoned = root.join("install.tmp.00000000000000a1");
        std::fs::create_dir_all(abandoned.join("0/lib")).unwrap();
        std::fs::write(abandoned.join("0/lib/index.js"), b"stale").unwrap();
        std::fs::write(root.join("install.tmp.00000000000000a1.lock"), b"").unwrap();
        let stray_lock = root.join("install.tmp.00000000000000a2.lock");
        std::fs::write(&stray_lock, b"").unwrap();

        assert_eq!(sweep_abandoned_in_store(store.path()).unwrap(), 1);

        assert!(!abandoned.exists());
        assert!(!root.join("install.tmp.00000000000000a1.lock").exists());
        assert!(
            !stray_lock.exists(),
            "a lock whose directory is gone is removed"
        );
        assert!(live.shared.dir.exists(), "a live install's copies are kept");
        assert!(live.lock_path.exists(), "a live install keeps its lock");
        assert!(
            live.adopt(&object, &store.path().join("entry-e"))
                .digests
                .is_some(),
            "a live install's copy is still adoptable after a sweep"
        );
    }

    /// A store with no copy workers, whose queue the test drives itself.
    fn start_without_workers(store: &Path) -> LinkPreclones {
        LinkPreclones::start_with_workers(store, 0).unwrap()
    }

    fn next_job(preclones: &LinkPreclones) -> Job {
        preclones
            .shared
            .jobs
            .lock()
            .unwrap()
            .try_recv()
            .expect("a copy is queued")
    }

    /// Blocks until an entry is waiting on the copy condvar. The counter is
    /// raised under the copies lock the wait releases, so a copy settled
    /// after this returns always wakes the entry.
    fn wait_for_waiting_entry(preclones: &LinkPreclones) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while preclones.shared.waiting_entries.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the entry never waited"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn staged_dirs(preclones: &LinkPreclones) -> usize {
        std::fs::read_dir(&preclones.shared.dir).unwrap().count()
    }

    #[test]
    fn an_entry_that_needs_an_object_before_its_copy_starts_claims_it_and_no_copy_is_made() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-f");
        let preclones = start_without_workers(store.path());
        preclones.schedule(&object);

        let adoption = preclones.adopt(&object, &store.path().join("entry-f"));
        assert!(adoption.digests.is_none(), "the entry copies it itself");
        assert_eq!(adoption.wait_ns, 0, "nothing was in progress to wait for");
        copy_job(&preclones.shared, &next_job(&preclones));

        assert_eq!(staged_dirs(&preclones), 0, "the claimed copy is never made");
    }

    #[test]
    fn a_copy_dequeued_after_copying_stopped_is_skipped() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-o");
        let preclones = start_without_workers(store.path());
        preclones.schedule(&object);
        let job = next_job(&preclones);
        preclones.shared.stopped.store(true, Ordering::Release);

        copy_job(&preclones.shared, &job);

        assert!(
            matches!(
                preclones.shared.copies().get(copy_key(&object)),
                Some(CopyState::Queued)
            ),
            "the copy never started"
        );
    }

    #[test]
    fn an_entry_waits_only_for_the_copy_it_first_waited_for() {
        assert_eq!(
            wait_decision(1, false, None),
            WaitDecision::Wait,
            "the first entry to need a copy in progress waits"
        );
        assert_eq!(
            wait_decision(1, true, None),
            WaitDecision::CopyItself,
            "another entry already waits for it"
        );
        assert_eq!(
            wait_decision(1, true, Some(1)),
            WaitDecision::Wait,
            "the waiting entry keeps waiting through a spurious wakeup"
        );
        assert_eq!(
            wait_decision(2, true, Some(1)),
            WaitDecision::CopyItself,
            "the copy it waited for failed and another is being made for another entry"
        );
        assert_eq!(
            wait_decision(2, false, Some(1)),
            WaitDecision::CopyItself,
            "a retried copy isn't the one it waited for"
        );
    }

    #[test]
    fn an_object_is_queued_once() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-j");
        let preclones = start_without_workers(store.path());

        preclones.schedule(&object);
        preclones.schedule(&object);

        next_job(&preclones);
        assert!(preclones.shared.jobs.lock().unwrap().try_recv().is_err());
    }

    #[test]
    fn a_second_entry_for_an_object_whose_copy_one_entry_awaits_copies_it_itself() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-m");
        let preclones = start_without_workers(store.path());
        preclones.schedule(&object);
        let job = next_job(&preclones);
        let path = preclones.shared.dir.join(job.sequence.to_string());
        let copy = CopyInProgress::begin(&preclones.shared, &job.key, job.sequence, path.clone())
            .expect("the queued copy starts");

        std::thread::scope(|scope| {
            let first = scope.spawn(|| preclones.adopt(&object, &store.path().join("entry-m1")));
            wait_for_waiting_entry(&preclones);

            let (second, wait_ns) = preclones.take(&object);
            assert!(second.is_none(), "only one entry can take the copy");
            assert_eq!(wait_ns, 0, "so the other doesn't wait for it");

            copy.finish(copy_object(
                &job.object_dir,
                &path,
                job.sequence,
                &AtomicBool::new(false),
            ));
            assert!(first.join().unwrap().digests.is_some());
        });
    }

    #[test]
    fn an_entry_waits_for_a_copy_in_progress_and_takes_it() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-g");
        let preclones = start_without_workers(store.path());
        preclones.schedule(&object);
        let job = next_job(&preclones);
        let path = preclones.shared.dir.join(job.sequence.to_string());
        let copy = CopyInProgress::begin(&preclones.shared, &job.key, job.sequence, path.clone())
            .expect("the queued copy starts");
        let destination = store.path().join("entry-g");

        std::thread::scope(|scope| {
            let entry = scope.spawn(|| preclones.adopt(&object, &destination));
            wait_for_waiting_entry(&preclones);
            assert!(!entry.is_finished(), "the entry waits for the copy");
            copy.finish(copy_object(
                &job.object_dir,
                &path,
                job.sequence,
                &AtomicBool::new(false),
            ));
            let adoption = entry.join().unwrap();
            assert!(adoption.digests.is_some(), "the entry takes the copy");
            assert!(adoption.wait_ns > 0, "the wait is reported");
        });
        assert_eq!(
            std::fs::read(destination.join("lib/index.js")).unwrap(),
            b"module.exports = 1;"
        );
    }

    #[test]
    fn an_entry_waiting_on_a_copy_that_never_completes_copies_the_object_itself() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-h");
        let preclones = start_without_workers(store.path());
        preclones.schedule(&object);
        let job = next_job(&preclones);
        let path = preclones.shared.dir.join(job.sequence.to_string());
        let copy = CopyInProgress::begin(&preclones.shared, &job.key, job.sequence, path.clone())
            .expect("the queued copy starts");
        std::fs::create_dir_all(path.join("partial")).unwrap();

        std::thread::scope(|scope| {
            let entry = scope.spawn(|| preclones.adopt(&object, &store.path().join("entry-h")));
            wait_for_waiting_entry(&preclones);
            assert!(!entry.is_finished(), "the entry waits for the copy");
            drop(copy);
            assert!(
                entry.join().unwrap().digests.is_none(),
                "a copy that ends without finishing, as a panic would end it, releases its waiters"
            );
        });
        assert!(!path.exists(), "the partial copy is removed");
    }

    #[test]
    fn a_copy_of_an_object_replaced_after_it_was_copied_is_discarded() {
        let store = tempfile::tempdir().unwrap();
        let object = write_object(store.path(), "object-i");
        let preclones = LinkPreclones::start(store.path()).unwrap();
        preclones.schedule(&object);
        preclones.wait_until_ready(&object);
        // Kept until the repair exists, so it can't take the old inode.
        std::fs::rename(&object, store.path().join("object-i-original")).unwrap();
        let replaced = write_object(store.path(), "object-i");
        std::fs::write(replaced.join("lib/index.js"), b"module.exports = 2;").unwrap();

        let destination = store.path().join("entry-i");
        assert!(
            preclones.adopt(&object, &destination).digests.is_none(),
            "a copy of the object as it was before a repair is never adopted"
        );
        assert!(!destination.exists());
        assert_eq!(staged_dirs(&preclones), 0, "the stale copy is removed");
    }

    #[test]
    fn a_sweep_never_follows_a_link_at_a_lock_path() {
        let store = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = store.path().join(LINK_STAGING_DIR);
        let planted = root.join("install.tmp.00000000000000a3");
        std::fs::create_dir_all(&planted).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("lock-target"),
            root.join("install.tmp.00000000000000a3.lock"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("stray-target"),
            root.join("install.tmp.00000000000000a2.lock"),
        )
        .unwrap();

        assert!(
            sweep_abandoned_in_store(store.path()).is_err(),
            "a link at a lock path is reported"
        );

        assert!(!outside.path().join("lock-target").exists());
        assert!(
            !outside.path().join("stray-target").exists(),
            "a link where a stray lock would be is never taken for a lock file"
        );
        assert!(
            planted.exists(),
            "a directory whose lock can't be checked safely is kept"
        );
    }

    fn trash_dirs(store: &Path) -> usize {
        std::fs::read_dir(store.join(LINK_STAGING_DIR))
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(TRASH_DIR_STEM)
            })
            .count()
    }

    fn wait_until_no_trash(store: &Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while trash_dirs(store) > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "set-aside copies are removed in the background"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn an_install_sets_abandoned_copies_aside_and_removes_them_off_its_path() {
        let store = tempfile::tempdir().unwrap();
        let abandoned = store
            .path()
            .join(LINK_STAGING_DIR)
            .join("install.tmp.00000000000000a1");
        std::fs::create_dir_all(abandoned.join("0/lib")).unwrap();

        let preclones = LinkPreclones::start(store.path()).unwrap();

        assert!(!abandoned.exists());
        wait_until_no_trash(store.path());
        drop(preclones);
        wait_until_no_trash(store.path());
        assert_eq!(
            std::fs::read_dir(store.path().join(LINK_STAGING_DIR))
                .unwrap()
                .filter(|entry| entry.as_ref().unwrap().file_type().unwrap().is_dir())
                .count(),
            0,
            "a finished install leaves no staging behind"
        );
    }

    #[test]
    fn trash_an_interrupted_sweep_left_is_removed_by_the_next() {
        let store = tempfile::tempdir().unwrap();
        let trash = store
            .path()
            .join(LINK_STAGING_DIR)
            .join("trash.tmp.00000000000000a4");
        std::fs::create_dir_all(trash.join("0")).unwrap();

        assert_eq!(sweep_abandoned_in_store(store.path()).unwrap(), 1);

        assert!(!trash.exists());
    }

    #[test]
    fn a_directory_gone_before_it_is_set_aside_is_not_an_error() {
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join(LINK_STAGING_DIR);
        std::fs::create_dir_all(&root).unwrap();

        assert!(
            set_aside(&root, &root.join("install.tmp.00000000000000a5"))
                .unwrap()
                .is_none(),
            "an install that finished while a sweep looked at it left nothing to set aside"
        );
    }

    #[test]
    fn a_sweep_leaves_entries_it_does_not_own_alone() {
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join(LINK_STAGING_DIR);
        let unrelated = [
            "unrelated",
            "trash.backup",
            "install.backup",
            "trash.tmp.not-hex",
        ];
        for name in unrelated {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        std::fs::write(root.join("notes.lock"), b"").unwrap();

        assert_eq!(sweep_abandoned_in_store(store.path()).unwrap(), 0);

        for name in unrelated {
            assert!(
                root.join(name).exists(),
                "{name} wasn't made by an install, so it stays"
            );
        }
        assert!(
            root.join("notes.lock").exists(),
            "a lock file no install made stays"
        );
    }

    #[test]
    fn a_sweep_leaves_trash_this_process_is_already_removing_to_that_removal() {
        let store = tempfile::tempdir().unwrap();
        let trash = store
            .path()
            .join(LINK_STAGING_DIR)
            .join("trash.tmp.00000000000000d1");
        std::fs::create_dir_all(trash.join("0")).unwrap();
        trash_in_removal().lock().unwrap().insert(trash.clone());

        let removed = sweep_abandoned_in_store(store.path());
        trash_in_removal().lock().unwrap().remove(&trash);

        assert_eq!(removed.unwrap(), 0);
        assert!(trash.exists(), "the removal already under way owns it");
    }
}
