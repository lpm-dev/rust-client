//! Local task cache — store outputs on miss, restore on hit, replay stdout.
//!
//! Cache layout:
//! ```text
//! ~/.lpm/cache/tasks/
//!   {cache-key}/
//!     meta.json       ← timing, command, key info
//!     stdout.log      ← captured stdout
//!     stderr.log      ← captured stderr
//!     outputs.tar.zst ← archived output files
//! ```

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::Dir;
use lpm_common::{LpmError, LpmRoot};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(test)]
#[derive(Clone)]
struct CacheRaceBarrier {
    target: PathBuf,
    validated: std::sync::Arc<std::sync::Barrier>,
    resume: std::sync::Arc<std::sync::Barrier>,
}

#[cfg(test)]
static SNAPSHOT_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static ARCHIVE_SIZE_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static RESTORE_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static STAGED_OUTPUT_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static PUBLISHED_OUTPUT_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(all(test, any(target_os = "macos", target_os = "linux", windows)))]
static STAGED_TREE_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static RECOVERY_BACKUP_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static PROJECT_PATH_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static CACHE_FILE_READ_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
static CACHE_STORE_STAGING_RACE_BARRIER: std::sync::Mutex<Vec<CacheRaceBarrier>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
#[derive(Clone)]
struct StagedFileFinalizeFailure {
    project: PathBuf,
    relative: PathBuf,
}

#[cfg(test)]
static STAGED_FILE_FINALIZE_FAILURE: std::sync::Mutex<Option<StagedFileFinalizeFailure>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
#[derive(Clone)]
struct BackupFailure {
    project: PathBuf,
    relative: PathBuf,
}

// One slot per project, so tests that inject failures in parallel don't
// clear each other's.
#[cfg(test)]
static BACKUP_FAILURES: std::sync::Mutex<Vec<BackupFailure>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
struct InjectedBackupFailure(PathBuf);

#[cfg(test)]
impl InjectedBackupFailure {
    fn new(project: PathBuf, relative: &str) -> Self {
        BACKUP_FAILURES.lock().unwrap().push(BackupFailure {
            project: project.clone(),
            relative: PathBuf::from(relative),
        });
        Self(project)
    }
}

#[cfg(test)]
impl Drop for InjectedBackupFailure {
    fn drop(&mut self) {
        BACKUP_FAILURES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|failure| failure.project != self.0);
    }
}

#[cfg(test)]
static STAGING_CLEANUP_FAILURE: std::sync::Mutex<Option<std::ffi::OsString>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
static STAGING_CLEANUP_LEFTOVER: std::sync::Mutex<Option<std::ffi::OsString>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
std::thread_local! {
    static DURABILITY_SYNC_COUNT: std::cell::Cell<Option<usize>> = const {
        std::cell::Cell::new(None)
    };
}

#[cfg(test)]
fn record_durability_sync() {
    DURABILITY_SYNC_COUNT.with(|count| {
        if let Some(current) = count.get() {
            count.set(Some(current + 1));
        }
    });
}

#[cfg(not(test))]
#[inline]
fn record_durability_sync() {}

/// Runs `operation` and counts the file and directory syncs it issues on
/// this thread, through `sync_file` and `sync_open_directory`.
#[cfg(test)]
fn count_durability_syncs<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    DURABILITY_SYNC_COUNT.with(|count| count.set(Some(0)));
    let result = operation();
    let syncs = DURABILITY_SYNC_COUNT.with(|count| count.replace(None).unwrap_or(0));
    (result, syncs)
}

#[cfg(test)]
fn wait_for_cache_race_barrier(barriers: &std::sync::Mutex<Vec<CacheRaceBarrier>>, target: &Path) {
    let barriers = barriers.lock().expect("cache race barrier lock").clone();
    if let Some(barrier) = barriers.into_iter().find(|barrier| {
        barrier.target == target
            || matches!(
                (
                    std::fs::canonicalize(&barrier.target),
                    std::fs::canonicalize(target)
                ),
                (Ok(expected), Ok(actual)) if expected == actual
            )
    }) {
        barrier.validated.wait();
        barrier.resume.wait();
    }
}

/// Base directory for task cache.
///
/// Routes through [`LpmRoot::from_env`] so `$LPM_HOME` overrides and the
/// single canonical home-resolution rule are honored here too.
pub fn cache_dir() -> Result<PathBuf, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|e| LpmError::Task(format!("could not determine LPM home: {e}")))?;
    Ok(cache_dir_with_root(&root))
}

fn cache_dir_with_root(root: &LpmRoot) -> PathBuf {
    root.cache_tasks()
}

struct OpenTaskCache {
    tasks: Dir,
    path: PathBuf,
}

/// Current format version written to `meta.json` and `.format-version`.
///
/// Entries without a version field deserialize as `0` and are purged once on
/// cache open (and refused on read) so pre-masking logs and artifacts are never
/// reused.
pub const CACHE_ENTRY_FORMAT_VERSION: u32 = 2;

const CACHE_FORMAT_VERSION_FILE: &str = ".format-version";
const CACHE_FORMAT_VERSION_BYTES: &[u8] = b"2\n";

fn open_task_cache_raw(root: &LpmRoot, create: bool) -> Result<Option<OpenTaskCache>, LpmError> {
    if create {
        std::fs::create_dir_all(root.root())?;
    }
    let lpm = match Dir::open_ambient_dir(root.root(), cap_std::ambient_authority()) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(cache) = open_or_create_directory(&lpm, "cache", create, "task cache parent")? else {
        return Ok(None);
    };
    let Some(tasks) = open_or_create_directory(&cache, "tasks", create, "task cache directory")?
    else {
        return Ok(None);
    };
    Ok(Some(OpenTaskCache {
        tasks,
        path: root.cache_tasks(),
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FormatVersionCheckState {
    /// On-disk marker verified or written cleanly.
    Verified,
    /// Legacy purge hit an unremovable entry; marker was left unwritten so a
    /// future process retries, while this process skips repeated exclusive
    /// scans.
    PartialPurgeDeferred,
}

static VERIFIED_FORMAT_VERSION_DIRS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, FormatVersionCheckState>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn open_task_cache(root: &LpmRoot, create: bool) -> Result<Option<OpenTaskCache>, LpmError> {
    let Some(cache) = open_task_cache_raw(root, create)? else {
        return Ok(None);
    };
    ensure_cache_format_version(root, &cache, create)?;
    Ok(Some(cache))
}

fn has_current_cache_format_marker(dir: &Dir) -> bool {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let Ok(mut file) = dir.open_with(CACHE_FORMAT_VERSION_FILE, &options) else {
        return false;
    };
    let mut buf = [0u8; 16];
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    buf[..total].trim_ascii() == CACHE_FORMAT_VERSION_BYTES.trim_ascii()
}

fn write_format_version_marker(dir: &Dir) -> Result<(), LpmError> {
    let tmp_name = random_private_name(".format-version.tmp-")?;
    let mut file = create_private_cache_file(dir, &tmp_name)?;
    file.write_all(CACHE_FORMAT_VERSION_BYTES)?;
    sync_file(&file)?;
    drop(file);
    dir.rename(&tmp_name, dir, CACHE_FORMAT_VERSION_FILE)
        .map_err(|error| {
            let _ = dir.remove_file(&tmp_name);
            LpmError::Task(format!(
                "failed to publish task cache format version: {error}"
            ))
        })?;
    sync_open_directory(dir)?;
    Ok(())
}

/// One-time purge of legacy unversioned cache entries (logs and artifacts)
/// before any restore or store runs against `cache`.
fn ensure_cache_format_version(
    root: &LpmRoot,
    cache: &OpenTaskCache,
    create: bool,
) -> Result<(), LpmError> {
    if VERIFIED_FORMAT_VERSION_DIRS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains_key(&cache.path)
    {
        return Ok(());
    }
    if has_current_cache_format_marker(&cache.tasks) {
        VERIFIED_FORMAT_VERSION_DIRS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cache.path.clone(), FormatVersionCheckState::Verified);
        return Ok(());
    }
    let result = lpm_common::with_exclusive_lock(root.cache_clean_lock(), || {
        if has_current_cache_format_marker(&cache.tasks) {
            VERIFIED_FORMAT_VERSION_DIRS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(cache.path.clone(), FormatVersionCheckState::Verified);
            return Ok(());
        }
        let mut purged = 0u64;
        let mut all_removed = true;
        for entry in cache.tasks.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            if name == std::ffi::OsStr::new(".locks")
                || name == std::ffi::OsStr::new(CACHE_FORMAT_VERSION_FILE)
                || name == std::ffi::OsStr::new(crate::hash_cache::INPUT_HASH_CACHE_DIR_NAME)
            {
                continue;
            }
            let keep = name.to_str().is_some_and(|key| {
                validate_cache_key(key).is_ok()
                    && open_cache_entry(cache, key)
                        .and_then(|open| entry_has_current_format_version(&open))
                        .unwrap_or(false)
            });
            if !keep {
                match remove_open_directory_entry_inner(&cache.tasks, &name, false) {
                    Ok(()) => purged += 1,
                    Err(error) => {
                        // A locked/unremovable legacy entry must not brick all
                        // subsequent cache opens; leave the marker unwritten so
                        // a later open retries removing it.
                        tracing::warn!(
                            "could not remove legacy task cache entry {:?} during v{CACHE_ENTRY_FORMAT_VERSION} migration: {error}",
                            name
                        );
                        all_removed = false;
                    }
                }
            }
        }
        if purged > 0 {
            sync_open_directory(&cache.tasks)?;
            tracing::debug!(
                "purged {purged} legacy task cache entry(s) for format v{CACHE_ENTRY_FORMAT_VERSION}"
            );
        }
        let state = if all_removed {
            write_format_version_marker(&cache.tasks)?;
            FormatVersionCheckState::Verified
        } else {
            FormatVersionCheckState::PartialPurgeDeferred
        };
        VERIFIED_FORMAT_VERSION_DIRS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cache.path.clone(), state);
        Ok(())
    });
    match result {
        Ok(()) => Ok(()),
        Err(LpmError::Io(error))
            if !create
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
                ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// The LPM cache root a restore keeps its records in, created without a
/// sync: a restore's bookkeeping needs none.
fn open_cache_root(root: &LpmRoot, create: bool) -> Result<Option<(Dir, PathBuf)>, LpmError> {
    if create {
        std::fs::create_dir_all(root.root())?;
    }
    let lpm = match Dir::open_ambient_dir(root.root(), cap_std::ambient_authority()) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(
        open_or_create_directory_with(&lpm, "cache", create, false, "cache directory")?
            .map(|cache| (cache, root.cache_root())),
    )
}

/// Opens the project input-hash cache directory under `cache/tasks/.input-hashes`.
/// When `create` is false, parent and leaf directories are opened read-only
/// without mutating permissions so callers can reject directories accessible
/// to other accounts and still read from read-only cache mounts.
pub(crate) fn open_input_hash_cache_dir(
    root: &LpmRoot,
    create: bool,
) -> Result<Option<(Dir, PathBuf)>, LpmError> {
    let path = root
        .cache_tasks()
        .join(crate::hash_cache::INPUT_HASH_CACHE_DIR_NAME);
    if !create {
        let lpm = match Dir::open_ambient_dir(root.root(), cap_std::ambient_authority()) {
            Ok(dir) => dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let cache = match lpm.open_dir_nofollow("cache") {
            Ok(dir) => dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let tasks = match cache.open_dir_nofollow("tasks") {
            Ok(dir) => dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        return match tasks.open_dir_nofollow(crate::hash_cache::INPUT_HASH_CACHE_DIR_NAME) {
            Ok(dir) => Ok(Some((dir, path))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(LpmError::Task(format!(
                "failed to open task input hash cache directory without following links: {error}"
            ))),
        };
    }
    let Some(cache) = open_task_cache_raw(root, true)? else {
        return Ok(None);
    };
    let Some(dir) = open_or_create_directory_with(
        &cache.tasks,
        crate::hash_cache::INPUT_HASH_CACHE_DIR_NAME,
        true,
        false,
        "task input hash cache directory",
    )?
    else {
        return Ok(None);
    };
    #[cfg(windows)]
    {
        lpm_common::owner_only::protect_owner_only_directory(&dir).map_err(|error| {
            LpmError::Task(format!(
                "failed to protect task input hash cache directory: {error}"
            ))
        })?;
    }
    Ok(Some((dir, path)))
}

fn open_or_create_directory(
    parent: &Dir,
    name: &str,
    create: bool,
    label: &str,
) -> Result<Option<Dir>, LpmError> {
    open_or_create_directory_with(parent, name, create, true, label)
}

/// Opens `name` in `parent`, creating it when `create` is set, and syncing
/// `parent` after a creation when `durable` is: cache entries need that, a
/// restore's own bookkeeping doesn't.
fn open_or_create_directory_with(
    parent: &Dir,
    name: &str,
    create: bool,
    durable: bool,
    label: &str,
) -> Result<Option<Dir>, LpmError> {
    let open = || parent.open_dir_nofollow(name);
    match open() {
        Ok(dir) => {
            restrict_open_directory(&dir, label)?;
            Ok(Some(dir))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match parent.create_dir(name) {
                Ok(()) if durable => sync_open_directory(parent)?,
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            let dir = open().map_err(|error| {
                LpmError::Task(format!(
                    "failed to open {label} without following links: {error}"
                ))
            })?;
            restrict_open_directory(&dir, label)?;
            Ok(Some(dir))
        }
        Err(error) => Err(LpmError::Task(format!(
            "failed to open {label} without following links: {error}"
        ))),
    }
}

/// Keeps a cache directory to its owner: mode 0700, and on macOS without
/// the access list entries it took from the directory above, which grant
/// what the mode doesn't and pass on to everything cached in it.
#[cfg(unix)]
fn restrict_open_directory(dir: &Dir, label: &str) -> Result<(), LpmError> {
    use cap_std::fs::PermissionsExt as _;

    // A directory already restricted, as one is after its first open, is
    // left alone: a mode change writes its inode each time.
    let restricted = dir.dir_metadata().and_then(|metadata| {
        if metadata.permissions().mode() & 0o7777 == 0o700 {
            Ok(())
        } else {
            dir.set_permissions(".", cap_std::fs::Permissions::from_mode(0o700))
        }
    });
    #[cfg(target_os = "macos")]
    let restricted = restricted.and_then(|()| lpm_common::macos_acl::drop_extended_acl(dir));
    restricted
        .map_err(|error| LpmError::Task(format!("failed to restrict {label} permissions: {error}")))
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the directory mode"
)]
fn restrict_open_directory(_dir: &Dir, _label: &str) -> Result<(), LpmError> {
    Ok(())
}

fn sync_file(file: &std::fs::File) -> Result<(), std::io::Error> {
    record_durability_sync();
    file.sync_all()
}

#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "Unix syncs the directory, which can fail"
    )
)]
fn sync_open_directory(directory: &Dir) -> Result<(), std::io::Error> {
    record_durability_sync();
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags, fsync, openat};

        let syncable = openat(
            directory,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        fsync(syncable)?;
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    directory.try_clone()?.into_std_file().sync_all()?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}

/// Get the cache directory for a specific cache key.
///
/// Validates that the key contains only hex characters to prevent path traversal.
pub fn cache_entry_dir(key: &str) -> Result<PathBuf, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|e| LpmError::Task(format!("could not determine LPM home: {e}")))?;
    cache_entry_dir_with_root(&root, key)
}

fn cache_entry_dir_with_root(root: &LpmRoot, key: &str) -> Result<PathBuf, LpmError> {
    validate_cache_key(key)?;
    Ok(cache_dir_with_root(root).join(key))
}

fn validate_cache_key(key: &str) -> Result<(), LpmError> {
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(LpmError::Task(format!(
            "invalid cache key (must be hex only): {key}"
        )));
    }
    Ok(())
}

fn cache_entry_lock_path(root: &LpmRoot, key: &str) -> Result<PathBuf, LpmError> {
    validate_cache_key(key)?;
    Ok(root
        .cache_root()
        .join(".task-locks")
        .join(format!("{key}.lock")))
}

#[cfg(test)]
fn project_restore_lock_path(root: &LpmRoot, project_dir: &Path) -> Result<PathBuf, LpmError> {
    let canonical_project = canonical_project_dir(project_dir)?;
    Ok(canonical_project_restore_lock_path(
        root,
        &canonical_project,
    ))
}

fn canonical_project_dir(project_dir: &Path) -> Result<PathBuf, LpmError> {
    let canonical_project = std::fs::canonicalize(project_dir).map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task cache project directory {}: {error}",
            project_dir.display()
        ))
    })?;
    ensure_real_directory(&canonical_project, "task cache project directory")?;
    Ok(canonical_project)
}

struct OpenProject {
    path: PathBuf,
    dir: Dir,
}

fn open_project(project_dir: &Path) -> Result<OpenProject, LpmError> {
    let path = canonical_project_dir(project_dir)?;
    let dir = Dir::open_ambient_dir(&path, cap_std::ambient_authority())?;
    Ok(OpenProject { path, dir })
}

fn verify_open_project(project: &OpenProject) -> Result<(), LpmError> {
    verify_open_directory_path(&project.dir, &project.path, "task cache project directory")
}

fn verify_open_directory_path(opened: &Dir, path: &Path, label: &str) -> Result<(), LpmError> {
    let current = open_directory_path_nofollow(path).map_err(|error| {
        LpmError::Task(format!(
            "{label} changed while it was open at {}: {error}",
            path.display()
        ))
    })?;
    let expected = same_file::Handle::from_file(opened.try_clone()?.into_std_file())?;
    let current = same_file::Handle::from_file(current.into_std_file())?;
    if expected != current {
        return Err(LpmError::Task(format!(
            "{label} changed while it was open: {}",
            path.display()
        )));
    }
    Ok(())
}

fn open_directory_path_nofollow(path: &Path) -> Result<Dir, std::io::Error> {
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("directory path has no file name: {}", path.display()),
        )
    })?;
    let parent_path = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = Dir::open_ambient_dir(parent_path, cap_std::ambient_authority())?;
    parent.open_dir_nofollow(name)
}

fn canonical_project_restore_lock_path(root: &LpmRoot, canonical_project: &Path) -> PathBuf {
    let mut hasher = Sha256::new();
    hash_path_identity(&mut hasher, canonical_project);
    root.cache_tasks()
        .join(".locks")
        .join(format!("project-{}.lock", hex::encode(hasher.finalize())))
}

#[cfg(unix)]
fn hash_path_identity(hasher: &mut Sha256, path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    hasher.update(path.as_os_str().as_bytes());
}

#[cfg(windows)]
fn hash_path_identity(hasher: &mut Sha256, path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    for unit in path.as_os_str().encode_wide() {
        hasher.update(unit.to_le_bytes());
    }
}

/// What a restore from this computer's task cache did.
#[derive(Debug)]
pub enum LocalRestore {
    /// The entry's outputs were restored.
    Hit(CacheHit),
    /// The entry was turned down: `applies` refused it, or `validate` did
    /// once its outputs were staged.
    Declined,
    /// No entry is stored under the key.
    Missing,
}

/// Restore cached outputs to the project directory.
///
/// Returns the cached stdout content for replay.
pub fn restore_cache(
    key: &str,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<CacheHit, LpmError> {
    unconditional_hit(restore_cache_if(
        key,
        project_dir,
        output_globs,
        |_| true,
        |_| Ok(true),
    )?)
}

fn unconditional_hit(restored: LocalRestore) -> Result<CacheHit, LpmError> {
    match restored {
        LocalRestore::Hit(hit) => Ok(hit),
        LocalRestore::Declined => Err(LpmError::Task(
            "unconditional task cache restore was unexpectedly rejected".into(),
        )),
        LocalRestore::Missing => Err(LpmError::Task("task cache entry is missing".into())),
    }
}

/// Restore the entry under `key` if `applies`, given its metadata, accepts
/// it before anything else of it is read, and `validate` still does once
/// the outputs are staged.
pub fn restore_cache_if(
    key: &str,
    project_dir: &Path,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    restore_cache_with_root_if(&root, key, project_dir, output_globs, applies, validate)
}

#[cfg(test)]
fn restore_cache_with_root(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<CacheHit, LpmError> {
    unconditional_hit(restore_cache_with_root_if(
        root,
        key,
        project_dir,
        output_globs,
        |_| true,
        |_| Ok(true),
    )?)
}

/// Restores under the shared locks a store or clean waits for, so neither
/// replaces an entry the restore holds open, which Windows refuses. A
/// missing entry is answered before the project's lock is taken, so it
/// doesn't hold up restores in the project.
fn restore_cache_with_root_if(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
    validate_cache_key(key)?;
    let project = open_project(project_dir)?;
    let Some(cache) = open_task_cache(root, false)? else {
        return Ok(LocalRestore::Missing);
    };
    lpm_common::with_shared_lock(root.cache_clean_lock(), || {
        let _entry_lock =
            lpm_common::acquire_single_file_shared_lock(cache_entry_lock_path(root, key)?)?;
        let Some(entry) = open_existing_cache_entry(&cache, key)? else {
            return Ok(LocalRestore::Missing);
        };
        let _project_lock = lpm_common::acquire_single_file_exclusive_lock(
            canonical_project_restore_lock_path(root, &project.path),
        )?;
        #[cfg(test)]
        wait_for_cache_race_barrier(&PROJECT_PATH_RACE_BARRIER, &project.path);
        verify_open_project(&project)?;
        restore_cache_locked_if(root, &entry, key, &project, output_globs, applies, validate)
    })
}

fn restore_cache_locked_if(
    root: &LpmRoot,
    entry: &OpenCacheEntry,
    key: &str,
    project: &OpenProject,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
    let meta = read_cache_meta(entry, key)?;
    if !applies(&meta) {
        return Ok(LocalRestore::Declined);
    }
    let stdout = read_cache_log(entry, "stdout.log")?;
    let stderr = read_cache_log(entry, "stderr.log")?;
    let archive = open_cache_entry_file(entry, OUTPUTS_ARCHIVE_NAME, "task cache archive")?;

    if meta.output_file_count > 0 && archive.is_none() {
        return Err(LpmError::Task(
            "cache entry is missing outputs archive".into(),
        ));
    }
    let mut validate = Some(validate);
    let accepted = if let Some(mut archive) = archive {
        if let Some(fast_accepted) = manifest::try_fast_noop_restore(
            root,
            entry,
            key,
            &mut archive,
            meta.output_file_count,
            project,
            output_globs,
            || validate.take().expect("validate called once")(&meta),
        )? {
            fast_accepted
        } else {
            #[cfg(test)]
            wait_for_cache_race_barrier(
                &CACHE_FILE_READ_RACE_BARRIER,
                &entry.path.join(OUTPUTS_ARCHIVE_NAME),
            );
            restore_archive_with_expected_count_if(
                root,
                archive,
                project,
                meta.output_file_count,
                output_globs,
                || validate.take().expect("validate called once")(&meta),
            )?
        }
    } else {
        validate.take().expect("validate called once")(&meta)?
    };
    if !accepted {
        return Ok(LocalRestore::Declined);
    }

    Ok(LocalRestore::Hit(CacheHit {
        meta,
        stdout,
        stderr,
    }))
}

/// What [`store_cache`] did with a task's result.
#[derive(Debug)]
pub enum StoredCacheEntry {
    /// The result is now the key's entry.
    Published(PublishedCacheEntry),
    /// A valid entry was already stored under the key, so it was kept and
    /// holds another run's result.
    KeptExisting,
    /// The check given to [`store_cache_checked`] refused the result once
    /// its outputs were taken, so nothing was published.
    Withdrawn,
}

/// The cache entry one [`store_cache`] call published. A remote artifact is
/// built only from it, since the run's upload checks cover its own result
/// and no other.
#[derive(Debug)]
pub struct PublishedCacheEntry {
    key: String,
    identity: (u64, u64),
    stored_bytes: u64,
    // An identity is unique only while its directory exists, and Unix hands a
    // removed directory's inode to the next one, so the entry is held open
    // until the artifact is built from it. NTFS ids carry a reuse counter, and
    // an open handle on Windows would keep the entry from being replaced.
    #[cfg(unix)]
    _held_open: Dir,
}

impl PublishedCacheEntry {
    #[inline]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The bytes the entry holds in its outputs archive and logs, about
    /// what an artifact built from it weighs before it is built.
    #[inline]
    pub fn stored_bytes(&self) -> u64 {
        self.stored_bytes
    }
}

/// Stores task outputs to the cache, keeping an entry that is already valid.
pub fn store_cache(
    key: &str,
    project_dir: &Path,
    command: &str,
    output_globs: &[String],
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
) -> Result<StoredCacheEntry, LpmError> {
    store_cache_checked(
        key,
        project_dir,
        command,
        output_globs,
        stdout,
        stderr,
        duration_ms,
        &[],
        &|| true,
    )
}

/// [`store_cache`], publishing the result only if `publishable` still says
/// so once its outputs were taken. The entry keeps
/// `folders_without_env_project` (see [`CacheMeta`]).
#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload"
)]
pub fn store_cache_checked(
    key: &str,
    project_dir: &Path,
    command: &str,
    output_globs: &[String],
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
    folders_without_env_project: &[FolderWithoutEnvProject],
    publishable: &dyn Fn() -> bool,
) -> Result<StoredCacheEntry, LpmError> {
    store_cache_checked_with_patterns(
        key,
        project_dir,
        command,
        output_globs,
        stdout,
        stderr,
        duration_ms,
        folders_without_env_project,
        None,
        publishable,
    )
    .map(|(entry, _, _)| entry)
}

/// Like [`store_cache_checked`], additionally applying `extra_patterns` (on top
/// of the process-wide active masking session, deduplicated by content) in a
/// single bounded pass before storing logs, and returning the masked logs so
/// callers can reuse them for remote-cache checks without re-masking.
#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload"
)]
pub fn store_cache_checked_with_patterns<'a>(
    key: &str,
    project_dir: &Path,
    command: &str,
    output_globs: &[String],
    stdout: &'a str,
    stderr: &'a str,
    duration_ms: u64,
    folders_without_env_project: &[FolderWithoutEnvProject],
    extra_patterns: Option<&std::sync::Arc<lpm_common::secret_mask::PatternSet>>,
    publishable: &dyn Fn() -> bool,
) -> Result<
    (
        StoredCacheEntry,
        std::borrow::Cow<'a, str>,
        std::borrow::Cow<'a, str>,
    ),
    LpmError,
> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    store_cache_with_root_and_patterns(
        &root,
        key,
        project_dir,
        command,
        output_globs,
        stdout,
        stderr,
        duration_ms,
        folders_without_env_project,
        extra_patterns,
        publishable,
    )
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload"
)]
fn store_cache_with_root(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    command: &str,
    output_globs: &[String],
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
    folders_without_env_project: &[FolderWithoutEnvProject],
    publishable: &dyn Fn() -> bool,
) -> Result<StoredCacheEntry, LpmError> {
    store_cache_with_root_and_patterns(
        root,
        key,
        project_dir,
        command,
        output_globs,
        stdout,
        stderr,
        duration_ms,
        folders_without_env_project,
        None,
        publishable,
    )
    .map(|(entry, _, _)| entry)
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload"
)]
fn store_cache_with_root_and_patterns<'a>(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    command: &str,
    output_globs: &[String],
    stdout: &'a str,
    stderr: &'a str,
    duration_ms: u64,
    folders_without_env_project: &[FolderWithoutEnvProject],
    extra_patterns: Option<&std::sync::Arc<lpm_common::secret_mask::PatternSet>>,
    publishable: &dyn Fn() -> bool,
) -> Result<
    (
        StoredCacheEntry,
        std::borrow::Cow<'a, str>,
        std::borrow::Cow<'a, str>,
    ),
    LpmError,
> {
    validate_cache_key(key)?;
    validate_cache_log_len("stdout.log", stdout.as_bytes())?;
    validate_cache_log_len("stderr.log", stderr.as_bytes())?;
    let masked_stdout = cap_masked_cache_log(lpm_common::secret_mask::mask_str_with_active(
        extra_patterns,
        stdout,
    ));
    let masked_stderr = cap_masked_cache_log(lpm_common::secret_mask::mask_str_with_active(
        extra_patterns,
        stderr,
    ));
    let canonical_project = canonical_project_dir(project_dir)?;
    let cache = open_task_cache(root, true)?.expect("created task cache directory");
    let entry = lpm_common::with_shared_lock(root.cache_clean_lock(), || {
        let _entry_lock =
            lpm_common::acquire_single_file_exclusive_lock(cache_entry_lock_path(root, key)?)?;
        // An entry another run stored is kept only while it names the same
        // folders: one a hit just turned down for a folder that has an env
        // project now is replaced by a run that names that folder no more,
        // without its archive being read.
        let names_the_same_folders = open_cache_entry(&cache, key)
            .and_then(|entry| read_cache_meta(&entry, key))
            .is_ok_and(|kept| kept.folders_without_env_project == folders_without_env_project);
        if names_the_same_folders && validate_local_cache_entry(&cache, key).is_ok() {
            return Ok(StoredCacheEntry::KeptExisting);
        }
        let _project_lock = lpm_common::acquire_single_file_shared_lock(
            canonical_project_restore_lock_path(root, &canonical_project),
        )?;
        store_cache_locked(
            key,
            &cache,
            &canonical_project,
            command,
            output_globs,
            &masked_stdout,
            &masked_stderr,
            duration_ms,
            folders_without_env_project,
            publishable,
        )
        .map(|published| published.map_or(StoredCacheEntry::Withdrawn, StoredCacheEntry::Published))
    })?;
    Ok((entry, masked_stdout, masked_stderr))
}

/// Ensures a masked cache log never exceeds `MAX_CACHE_LOG_BYTES` even when
/// secret placeholders are longer than the short secrets they replaced.
fn cap_masked_cache_log(masked: std::borrow::Cow<'_, str>) -> std::borrow::Cow<'_, str> {
    let cap = MAX_CACHE_LOG_BYTES as usize;
    if masked.len() <= cap {
        return masked;
    }
    const NOTICE: &str = "\n[output truncated after masking]\n";
    let body_cap = cap.saturating_sub(NOTICE.len());
    let mut end = body_cap.min(masked.len());
    while end > 0 && !masked.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = String::with_capacity(end + NOTICE.len());
    truncated.push_str(&masked[..end]);
    truncated.push_str(NOTICE);
    std::borrow::Cow::Owned(truncated)
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload"
)]
fn store_cache_locked(
    key: &str,
    cache: &OpenTaskCache,
    project_dir: &Path,
    command: &str,
    output_globs: &[String],
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
    folders_without_env_project: &[FolderWithoutEnvProject],
    publishable: &dyn Fn() -> bool,
) -> Result<Option<PublishedCacheEntry>, LpmError> {
    // The metadata is written last, once the outputs are counted, so its
    // largest size is checked before anything is written.
    cache_meta_json(&CacheMeta {
        version: CACHE_ENTRY_FORMAT_VERSION,
        command: command.to_string(),
        cache_key: key.to_string(),
        duration_ms,
        output_file_count: usize::MAX,
        folders_without_env_project: folders_without_env_project.to_vec(),
    })?;
    publish_cache_entry(cache, key, publishable, |open| {
        write_private_cache_file(open, "stdout.log", stdout.as_bytes())?;
        write_private_cache_file(open, "stderr.log", stderr.as_bytes())?;
        let output_file_count = if output_globs.is_empty() {
            0
        } else {
            let mut archive = create_private_cache_file(open, OUTPUTS_ARCHIVE_NAME)?;
            let (count, output_manifest) =
                create_archive_in_file_with_manifest(key, project_dir, output_globs, &mut archive)?;
            if let Some(manifest_bytes) = output_manifest.encode() {
                write_private_cache_file(open, manifest::OUTPUTS_MANIFEST_NAME, &manifest_bytes)?;
            }
            count
        };
        write_cache_meta(
            open,
            &CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: command.to_string(),
                cache_key: key.to_string(),
                duration_ms,
                output_file_count,
                folders_without_env_project: folders_without_env_project.to_vec(),
            },
        )
    })
}

fn write_cache_meta(dir: &Dir, meta: &CacheMeta) -> Result<(), LpmError> {
    write_private_cache_file(dir, "meta.json", &cache_meta_json(meta)?)
}

/// `meta` as an entry holds it, refused when it's more than a restore reads.
fn cache_meta_json(meta: &CacheMeta) -> Result<Vec<u8>, LpmError> {
    let meta_json = serde_json::to_vec_pretty(meta)
        .map_err(|error| LpmError::Task(format!("failed to serialize cache meta: {error}")))?;
    if meta_json.len() as u64 > lpm_common::STATE_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Task(format!(
            "the folders without an env project that the task's lpm processes found take {} bytes to name, more than the {} a cache entry holds, so it isn't cached",
            meta_json.len(),
            lpm_common::STATE_FILE_SIZE_CAP_BYTES
        )));
    }
    Ok(meta_json)
}

fn directory_identity(directory: &Dir) -> Result<(u64, u64), LpmError> {
    Ok(lpm_common::atomic_write::file_identity(
        &directory.try_clone()?.into_std_file(),
    )?)
}

/// Writes a cache entry into a private staging directory with `write`, then
/// publishes it under `key`, replacing any entry already there, unless
/// `publishable` says otherwise once it's written. The caller holds the
/// entry's exclusive lock.
fn publish_cache_entry(
    cache: &OpenTaskCache,
    key: &str,
    publishable: &dyn Fn() -> bool,
    write: impl FnOnce(&Dir) -> Result<(), LpmError>,
) -> Result<Option<PublishedCacheEntry>, LpmError> {
    let entry = cache.path.join(key);
    let (staging_name, staging) = create_private_cache_directory(&cache.tasks)?;
    #[cfg(test)]
    wait_for_cache_race_barrier(&CACHE_STORE_STAGING_RACE_BARRIER, &cache.path);
    hold_for_test("staging");
    let mut staging = Some(staging);
    let mut staged_identity = None;
    let result = (|| {
        let open = staging.as_ref().expect("the staging directory is open");
        write(open)?;
        sync_open_directory(open)?;
        if !publishable() {
            return Ok(None);
        }
        let staged = directory_identity(open)?;
        staged_identity = Some(staged);
        // Windows can't rename a directory a handle holds open, so the
        // published entry is compared with the staged one by identity.
        staging = None;

        remove_open_directory_entry(&cache.tasks, std::ffi::OsStr::new(key))?;
        cache
            .tasks
            .rename(Path::new(&staging_name), &cache.tasks, Path::new(key))?;
        sync_open_directory(&cache.tasks)?;
        let published = cache.tasks.open_dir_nofollow(key)?;
        if directory_identity(&published)? != staged {
            return Err(LpmError::Task(format!(
                "task cache entry changed while it was published: {}",
                entry.display()
            )));
        }
        let stored_bytes = [OUTPUTS_ARCHIVE_NAME, "stdout.log", "stderr.log"]
            .into_iter()
            .filter_map(|name| published.symlink_metadata(name).ok())
            .map(|metadata| metadata.len())
            .sum();
        Ok(Some(PublishedCacheEntry {
            key: key.to_owned(),
            identity: staged,
            stored_bytes,
            #[cfg(unix)]
            _held_open: published,
        }))
    })();
    if !matches!(result, Ok(Some(_))) {
        // Closed for the publication, the staging directory is cleaned up
        // only while its name still holds the one staged.
        let staging = staging.or_else(|| {
            let reopened = cache.tasks.open_dir_nofollow(&staging_name).ok()?;
            (staged_identity.is_some() && directory_identity(&reopened).ok() == staged_identity)
                .then_some(reopened)
        });
        if let Some(staging) = staging {
            let _ = cleanup_private_cache_directory(&cache.tasks, &staging_name, staging);
        }
    }
    let published = result?;
    if published.is_some() {
        tracing::debug!("cached task output to {}", entry.display());
    }
    Ok(published)
}

/// The variable that makes a debug build wait at one point of storing a
/// task's outputs, `<phase>:<path>`: at that phase it creates
/// `<path>.<phase>`, then waits until `<path>.go` exists, so a test can act
/// there: before a task's outputs are taken and any cache lock is held
/// (`storing`), once its staging directory exists and before the outputs go
/// into it (`staging`), or once they're stored (`stored`).
const TEST_PAUSE_ENV: &str = "LPM_TEST_TASK_CACHE_PAUSE";

/// Waits at `phase` while a test holds it (see [`TEST_PAUSE_ENV`]); does
/// nothing in a release build.
pub fn hold_for_test(phase: &str) {
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(pause) = std::env::var(TEST_PAUSE_ENV).ok() else {
        return;
    };
    let Some(path) = pause
        .split_once(':')
        .and_then(|(held, path)| (held == phase).then_some(path))
    else {
        return;
    };
    let named = |suffix: &str| PathBuf::from(format!("{path}{suffix}"));
    if std::fs::write(named(&format!(".{phase}")), "").is_err() {
        return;
    }
    let go = named(".go");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !go.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn cleanup_private_cache_directory(parent: &Dir, name: &str, staging: Dir) -> Result<(), LpmError> {
    clean_open_cache_ephemeral(&staging)?;
    drop(staging);
    match parent.remove_dir(name) {
        Ok(()) => sync_open_directory(parent)?,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::DirectoryNotEmpty
                    | std::io::ErrorKind::NotADirectory
            ) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn create_private_cache_directory(parent: &Dir) -> Result<(String, Dir), LpmError> {
    let mut last_collision = None;
    for _ in 0..32 {
        let name = random_private_name(".task-cache-stage-")?;
        match parent.create_dir(&name) {
            Ok(()) => {
                let dir = parent.open_dir_nofollow(&name)?;
                restrict_open_directory(&dir, "task cache staging directory")?;
                sync_open_directory(parent)?;
                return Ok((name, dir));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = Some(error);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(last_collision
        .unwrap_or_else(|| std::io::Error::other("could not create task cache staging directory"))
        .into())
}

fn random_private_name(prefix: &str) -> Result<String, LpmError> {
    use std::fmt::Write as _;

    let mut random = [0u8; 16];
    getrandom::fill(&mut random)
        .map_err(|error| LpmError::Task(format!("failed to create cache name: {error}")))?;
    let mut name = String::with_capacity(prefix.len() + random.len() * 2);
    name.push_str(prefix);
    for byte in random {
        write!(name, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(name)
}

fn create_private_cache_file(dir: &Dir, name: &str) -> Result<std::fs::File, LpmError> {
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = dir.open_with(name, &options)?.into_std();
    set_open_file_permissions_restricted(&file)?;
    Ok(file)
}

fn write_private_cache_file(dir: &Dir, name: &str, bytes: &[u8]) -> Result<(), LpmError> {
    let mut file = create_private_cache_file(dir, name)?;
    file.write_all(bytes)?;
    sync_file(&file)?;
    Ok(())
}

struct OpenCacheEntry {
    dir: Dir,
    path: PathBuf,
}

fn open_cache_entry(cache: &OpenTaskCache, key: &str) -> Result<OpenCacheEntry, LpmError> {
    open_existing_cache_entry(cache, key)?.ok_or_else(|| {
        LpmError::Task(format!(
            "failed to open task cache entry {}: {}",
            cache.path.join(key).display(),
            std::io::Error::from(std::io::ErrorKind::NotFound)
        ))
    })
}

/// Opens the entry stored under `key`, or `None` when there is none.
fn open_existing_cache_entry(
    cache: &OpenTaskCache,
    key: &str,
) -> Result<Option<OpenCacheEntry>, LpmError> {
    validate_cache_key(key)?;
    let dir = match cache.tasks.open_dir_nofollow(key) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "failed to open task cache entry {}: {error}",
                cache.path.join(key).display()
            )));
        }
    };
    // An entry another account could write, as one an earlier release left
    // under a directory that hands access down, may hold what it put there.
    #[cfg(target_os = "macos")]
    if lpm_common::macos_acl::has_extended_acl(&dir).unwrap_or(true) {
        return Err(LpmError::Task(format!(
            "task cache entry {} is open to other accounts, so it isn't restored",
            cache.path.join(key).display()
        )));
    }
    Ok(Some(OpenCacheEntry {
        dir,
        path: cache.path.join(key),
    }))
}

fn open_cache_entry_file(
    entry: &OpenCacheEntry,
    name: &str,
    label: &str,
) -> Result<Option<std::fs::File>, LpmError> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = match entry.dir.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(LpmError::Task(format!(
                "{label} is not a real file or could not be opened without following links: {}: {error}",
                entry.path.join(name).display()
            )));
        }
    };
    if !file.metadata()?.is_file() {
        return Err(LpmError::Task(format!(
            "{label} is not a real file: {}",
            entry.path.join(name).display()
        )));
    }
    Ok(Some(file.into_std()))
}

fn require_cache_entry_file(
    entry: &OpenCacheEntry,
    name: &str,
    label: &str,
) -> Result<std::fs::File, LpmError> {
    open_cache_entry_file(entry, name, label)?.ok_or_else(|| {
        LpmError::Task(format!(
            "{label} is missing: {}",
            entry.path.join(name).display()
        ))
    })
}

#[cfg(test)]
thread_local! {
    /// The local entries this thread validated by reading their archive.
    static ARCHIVES_SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The output archives this thread built.
    static ARCHIVES_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn validate_local_cache_entry(cache: &OpenTaskCache, key: &str) -> Result<CacheMeta, LpmError> {
    #[cfg(test)]
    ARCHIVES_SCANNED.set(ARCHIVES_SCANNED.get() + 1);
    let entry = open_cache_entry(cache, key)?;
    let meta = read_cache_meta(&entry, key)?;
    drop(read_cache_log(&entry, "stdout.log")?);
    drop(read_cache_log(&entry, "stderr.log")?);
    let archive = open_cache_entry_file(&entry, OUTPUTS_ARCHIVE_NAME, "task cache archive")?;
    if meta.output_file_count > 0 && archive.is_none() {
        return Err(LpmError::Task(
            "cache entry is missing outputs archive".into(),
        ));
    }
    let archive_size = archive
        .as_ref()
        .map(|file| file.metadata().map(|m| m.len()))
        .transpose()?;
    manifest::validate_entry_manifest_if_present(
        &entry,
        key,
        meta.output_file_count,
        archive_size,
    )?;
    let actual_count = archive
        .map(|archive| scan_cache_archive(archive, "task cache archive"))
        .transpose()?
        .unwrap_or(0);
    if actual_count != meta.output_file_count {
        return Err(LpmError::Task(format!(
            "cache entry output count mismatch (expected {}, found {actual_count})",
            meta.output_file_count
        )));
    }
    Ok(meta)
}

fn entry_has_current_format_version(entry: &OpenCacheEntry) -> Result<bool, LpmError> {
    let meta_path = entry.path.join("meta.json");
    let file = require_cache_entry_file(entry, "meta.json", "task cache metadata")?;
    let (meta_bytes, _) = lpm_common::read_file_capped_from_open_file(
        file,
        &meta_path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|error| LpmError::Task(format!("failed to read cache meta: {error}")))?;
    let meta: CacheMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|error| LpmError::Task(format!("failed to parse cache meta: {error}")))?;
    Ok(meta.version == CACHE_ENTRY_FORMAT_VERSION)
}

fn read_cache_meta(entry: &OpenCacheEntry, expected_key: &str) -> Result<CacheMeta, LpmError> {
    let meta_path = entry.path.join("meta.json");
    let file = require_cache_entry_file(entry, "meta.json", "task cache metadata")?;
    #[cfg(test)]
    wait_for_cache_race_barrier(&CACHE_FILE_READ_RACE_BARRIER, &meta_path);
    let (meta_bytes, _) = lpm_common::read_file_capped_from_open_file(
        file,
        &meta_path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|error| LpmError::Task(format!("failed to read cache meta: {error}")))?;
    let meta: CacheMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|error| LpmError::Task(format!("failed to parse cache meta: {error}")))?;
    if meta.version != CACHE_ENTRY_FORMAT_VERSION {
        return Err(LpmError::Task(format!(
            "cache entry format version mismatch (expected {CACHE_ENTRY_FORMAT_VERSION}, got {})",
            meta.version
        )));
    }
    if meta.cache_key != expected_key {
        return Err(LpmError::Task(format!(
            "cache entry key mismatch (expected {expected_key}, got {})",
            meta.cache_key
        )));
    }
    Ok(meta)
}

fn read_cache_log(entry: &OpenCacheEntry, name: &str) -> Result<String, LpmError> {
    let path = entry.path.join(name);
    let file = require_cache_entry_file(entry, name, "task cache replay log")?;
    let (bytes, _) = lpm_common::read_file_capped_from_open_file(file, &path, MAX_CACHE_LOG_BYTES)
        .map_err(|error| match error {
            lpm_common::BoundedReadError::TooLarge { .. } => LpmError::Task(format!(
                "cache {name} is oversized (limit: {MAX_CACHE_LOG_BYTES} bytes)"
            )),
            error => LpmError::Task(format!("failed to read cache {name}: {error}")),
        })?;
    String::from_utf8(bytes)
        .map_err(|error| LpmError::Task(format!("cache {name} is not valid UTF-8: {error}")))
}

fn validate_cache_log_len(name: &str, bytes: &[u8]) -> Result<(), LpmError> {
    if bytes.len() as u64 > MAX_CACHE_LOG_BYTES {
        return Err(LpmError::Task(format!(
            "cache {name} is oversized ({} > {MAX_CACHE_LOG_BYTES} bytes)",
            bytes.len()
        )));
    }
    Ok(())
}

fn ensure_real_directory(path: &Path, label: &str) -> Result<(), LpmError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| LpmError::Task(format!("failed to inspect {label}: {error}")))?;
    if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) {
        return Err(LpmError::Task(format!(
            "{label} is not a real directory: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
fn ensure_real_file(path: &Path, label: &str) -> Result<(), LpmError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| LpmError::Task(format!("failed to inspect {label}: {error}")))?;
    if !metadata.is_file() || lpm_common::is_symlink_or_junction(&metadata) {
        return Err(LpmError::Task(format!(
            "{label} is not a real file: {}",
            path.display()
        )));
    }
    Ok(())
}

/// A remote-cache artifact built from the project's outputs, with its
/// metadata after them, as releases before metadata came first wrote it.
#[cfg(test)]
struct RemoteArtifactCreate<'a> {
    pub key: &'a str,
    pub project_dir: &'a Path,
    pub command: &'a str,
    pub output_globs: &'a [String],
    pub stdout: &'a str,
    pub stderr: &'a str,
    pub duration_ms: u64,
    pub artifact_path: &'a Path,
}

#[cfg(test)]
fn create_remote_artifact_with_root(
    root: &LpmRoot,
    args: RemoteArtifactCreate<'_>,
) -> Result<(), LpmError> {
    validate_cache_key(args.key)?;
    validate_cache_log_len("stdout.log", args.stdout.as_bytes())?;
    validate_cache_log_len("stderr.log", args.stderr.as_bytes())?;
    let canonical_project = canonical_project_dir(args.project_dir)?;
    lpm_common::with_shared_lock(root.cache_clean_lock(), || {
        let _project_lock = lpm_common::acquire_single_file_shared_lock(
            canonical_project_restore_lock_path(root, &canonical_project),
        )?;
        create_remote_artifact_locked(RemoteArtifactCreate {
            key: args.key,
            project_dir: &canonical_project,
            command: args.command,
            output_globs: args.output_globs,
            stdout: args.stdout,
            stderr: args.stderr,
            duration_ms: args.duration_ms,
            artifact_path: args.artifact_path,
        })
    })
}

#[cfg(test)]
fn create_remote_artifact_locked(args: RemoteArtifactCreate<'_>) -> Result<(), LpmError> {
    if std::fs::symlink_metadata(args.artifact_path)
        .is_ok_and(|metadata| lpm_common::is_symlink_or_junction(&metadata))
    {
        return Err(LpmError::Task(format!(
            "remote cache artifact destination must not be a symlink or junction: {}",
            args.artifact_path.display()
        )));
    }
    let output_files =
        remote_artifact_output_files(args.project_dir, args.output_globs, args.artifact_path)?;
    lpm_common::write_file_atomic_with(
        args.artifact_path,
        lpm_common::AtomicWriteOptions::new()
            .unix_mode(0o600)
            .sync_file()
            .sync_parent(),
        |file| write_remote_artifact(&args, file, &output_files),
    )
}

#[cfg(test)]
fn remote_artifact_output_files(
    project_dir: &Path,
    output_globs: &[String],
    artifact_path: &Path,
) -> Result<Vec<PathBuf>, LpmError> {
    let mut output_files = collect_output_files(project_dir, output_globs)?;
    let artifact_parent = artifact_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let (Ok(parent), Some(name)) = (artifact_parent.canonicalize(), artifact_path.file_name()) {
        let destination = parent.join(name);
        if let Ok(relative) = destination.strip_prefix(project_dir) {
            output_files.retain(|output| output != relative);
        }
    }
    Ok(output_files)
}

#[cfg(test)]
fn write_remote_artifact(
    args: &RemoteArtifactCreate<'_>,
    artifact: &mut std::fs::File,
    output_files: &[PathBuf],
) -> Result<(), LpmError> {
    artifact.set_len(0)?;
    artifact.rewind()?;
    set_open_file_permissions_restricted(artifact)?;
    let canonical_project = std::fs::canonicalize(args.project_dir)?;
    let project = Dir::open_ambient_dir(&canonical_project, cap_std::ambient_authority())?;
    let buffered = std::io::BufWriter::with_capacity(ARCHIVE_IO_BUFFER_BYTES, artifact);
    let enc = archive_encoder(buffered, "remote cache artifact")?;
    let mut builder = tar::Builder::new(enc);

    append_collected_output_files(
        &mut builder,
        args.project_dir,
        &project,
        output_files,
        Some(Path::new("outputs")),
    )?;
    let output_file_count = output_files.len();

    let meta = CacheMeta {
        version: CACHE_ENTRY_FORMAT_VERSION,
        command: args.command.to_string(),
        cache_key: args.key.to_string(),
        duration_ms: args.duration_ms,
        output_file_count,
        folders_without_env_project: Vec::new(),
    };
    let meta_json = serde_json::to_string_pretty(&meta)
        .map_err(|e| LpmError::Task(format!("failed to serialize remote cache meta: {e}")))?;
    let masked_stdout = lpm_common::secret_mask::mask_active_str(args.stdout);
    let masked_stderr = lpm_common::secret_mask::mask_active_str(args.stderr);

    append_bytes(
        &mut builder,
        Path::new(".lpm-cache/meta.json"),
        meta_json.as_bytes(),
    )?;
    append_bytes(
        &mut builder,
        Path::new(".lpm-cache/stdout.log"),
        masked_stdout.as_bytes(),
    )?;
    append_bytes(
        &mut builder,
        Path::new(".lpm-cache/stderr.log"),
        masked_stderr.as_bytes(),
    )?;

    builder
        .finish()
        .map_err(|e| LpmError::Task(format!("failed to finalize remote cache artifact: {e}")))?;
    let encoder = builder.into_inner().map_err(|e| {
        LpmError::Task(format!(
            "failed to finish remote cache artifact archive: {e}"
        ))
    })?;
    let buffered = encoder
        .finish()
        .map_err(|e| LpmError::Task(format!("failed to finish remote cache zstd stream: {e}")))?;
    let artifact = buffered
        .into_inner()
        .map_err(|error| LpmError::Io(error.into_error()))?;
    sync_file(artifact)?;
    artifact.rewind()?;

    Ok(())
}

/// Restore a portable remote-cache artifact into a project directory.
pub fn restore_remote_artifact(
    expected_key: &str,
    artifact_path: &Path,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<CacheHit, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    let artifact = open_file_path_nofollow(artifact_path, "remote cache artifact")?;
    restore_remote_artifact_file_with_root(&root, expected_key, artifact, project_dir, output_globs)
}

/// Restore a portable remote-cache artifact from an already-verified file.
pub fn restore_remote_artifact_from_file(
    expected_key: &str,
    artifact: std::fs::File,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<CacheHit, LpmError> {
    restore_remote_artifact_from_file_if(
        expected_key,
        artifact,
        project_dir,
        output_globs,
        |_| true,
        |_| Ok(true),
    )?
    .ok_or_else(|| {
        LpmError::Task("unconditional remote cache restore was unexpectedly rejected".into())
    })
}

/// Restore a portable remote-cache artifact from an already-verified file
/// if `applies`, given its metadata, accepts it once that's read, and
/// `validate` still does once the outputs are staged.
pub fn restore_remote_artifact_from_file_if(
    expected_key: &str,
    artifact: std::fs::File,
    project_dir: &Path,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<Option<CacheHit>, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    restore_remote_artifact_file_with_root_if(
        &root,
        expected_key,
        artifact,
        project_dir,
        output_globs,
        applies,
        validate,
    )
}

#[cfg(test)]
fn restore_remote_artifact_with_root(
    root: &LpmRoot,
    expected_key: &str,
    artifact_path: &Path,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<CacheHit, LpmError> {
    let artifact = open_file_path_nofollow(artifact_path, "remote cache artifact")?;
    restore_remote_artifact_file_with_root(root, expected_key, artifact, project_dir, output_globs)
}

fn restore_remote_artifact_file_with_root(
    root: &LpmRoot,
    expected_key: &str,
    artifact: std::fs::File,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<CacheHit, LpmError> {
    restore_remote_artifact_file_with_root_if(
        root,
        expected_key,
        artifact,
        project_dir,
        output_globs,
        |_| true,
        |_| Ok(true),
    )?
    .ok_or_else(|| {
        LpmError::Task("unconditional remote cache restore was unexpectedly rejected".into())
    })
}

fn restore_remote_artifact_file_with_root_if(
    root: &LpmRoot,
    expected_key: &str,
    mut artifact: std::fs::File,
    project_dir: &Path,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<Option<CacheHit>, LpmError> {
    validate_cache_key(expected_key)?;
    artifact.rewind()?;
    let project = open_project(project_dir)?;
    lpm_common::with_shared_lock(root.cache_clean_lock(), || {
        let _project_lock = lpm_common::acquire_single_file_exclusive_lock(
            canonical_project_restore_lock_path(root, &project.path),
        )?;
        verify_open_project(&project)?;
        restore_remote_artifact_locked_if(
            root,
            expected_key,
            artifact,
            &project,
            output_globs,
            applies,
            validate,
        )
    })
}

/// The metadata `json` of a remote artifact for `expected_key`.
fn parse_remote_cache_meta(json: &str, expected_key: &str) -> Result<CacheMeta, LpmError> {
    let meta: CacheMeta = serde_json::from_str(json)
        .map_err(|e| LpmError::Task(format!("failed to parse remote cache meta: {e}")))?;
    if meta.version != CACHE_ENTRY_FORMAT_VERSION {
        return Err(LpmError::Task(format!(
            "remote cache artifact format version mismatch (expected {CACHE_ENTRY_FORMAT_VERSION}, got {})",
            meta.version
        )));
    }
    if meta.cache_key != expected_key {
        return Err(LpmError::Task(format!(
            "remote cache artifact key mismatch (expected {expected_key}, got {})",
            meta.cache_key
        )));
    }
    Ok(meta)
}

fn restore_remote_artifact_locked_if(
    root: &LpmRoot,
    expected_key: &str,
    file: std::fs::File,
    project: &OpenProject,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<Option<CacheHit>, LpmError> {
    let dec = archive_decoder(file, "remote cache artifact")?;
    let mut total_bytes: u64 = 0;
    let mut meta: Option<CacheMeta> = None;
    let mut applies = Some(applies);
    // Staging is made for the first output, so an artifact turned down on
    // its metadata, which comes first, leaves nothing in the project.
    let mut staged: Option<StagedOutputs> = None;
    let mut stdout: Option<String> = None;
    let mut stderr: Option<String> = None;
    let archive_limits = lpm_extractor::TarArchiveLimits {
        max_entry_bytes: MAX_CACHE_ENTRY_BYTES,
        max_total_entry_bytes: MAX_CACHE_ARCHIVE_BYTES,
        ..lpm_extractor::TarArchiveLimits::new(MAX_CACHE_ARCHIVE_ENTRIES)
    };

    // An artifact names its metadata first, so one the check refuses is
    // turned down before any output is staged; an older one, which names it
    // after them, before any is applied.
    let (dec, refused) = lpm_extractor::visit_tar_archive(dec, archive_limits, |mut entry| {
        let path = entry.path().to_path_buf();
        validate_archive_path(&path, "remote cache artifact")?;
        validate_archive_entry_type(entry.header().entry_type(), &path, "remote cache artifact")?;

        let entry_size = entry.header().size().unwrap_or(0);
        check_archive_size_limits(entry_size, &mut total_bytes, &path, "remote cache artifact")?;

        if path == Path::new(".lpm-cache/meta.json") {
            if meta.is_some() {
                return Err(LpmError::Task(
                    "remote cache artifact contains duplicate metadata".into(),
                ));
            }
            validate_text_entry_size(entry_size, lpm_common::STATE_FILE_SIZE_CAP_BYTES, &path)?;
            let read =
                parse_remote_cache_meta(&read_entry_to_string(&mut entry, &path)?, expected_key)?;
            if !applies.take().is_some_and(|applies| applies(&read)) {
                return Ok(std::ops::ControlFlow::Break(()));
            }
            meta = Some(read);
            return Ok(std::ops::ControlFlow::Continue(()));
        }
        if path == Path::new(".lpm-cache/stdout.log") {
            if stdout.is_some() {
                return Err(LpmError::Task(
                    "remote cache artifact contains duplicate stdout.log".into(),
                ));
            }
            validate_text_entry_size(entry_size, MAX_CACHE_LOG_BYTES, &path)?;
            stdout = Some(read_entry_to_string(&mut entry, &path)?);
            return Ok(std::ops::ControlFlow::<()>::Continue(()));
        }
        if path == Path::new(".lpm-cache/stderr.log") {
            if stderr.is_some() {
                return Err(LpmError::Task(
                    "remote cache artifact contains duplicate stderr.log".into(),
                ));
            }
            validate_text_entry_size(entry_size, MAX_CACHE_LOG_BYTES, &path)?;
            stderr = Some(read_entry_to_string(&mut entry, &path)?);
            return Ok(std::ops::ControlFlow::<()>::Continue(()));
        }

        let Ok(rel) = path.strip_prefix("outputs") else {
            return Err(LpmError::Task(format!(
                "remote cache artifact contains unexpected entry: {}",
                path.display()
            )));
        };
        if rel.as_os_str().is_empty() {
            return Err(LpmError::Task(
                "remote cache artifact contains a bare outputs entry".into(),
            ));
        }

        let header = entry.header().clone();
        let staging = match &mut staged {
            Some(staging) => staging,
            None => staged.insert(StagedOutputs::new_with_project(root, project)?),
        };
        staging.append(&mut entry, &header, rel)?;
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    if refused.is_some() {
        return Ok(None);
    }
    finish_archive_stream(dec, "remote cache artifact")?;
    let staged_outputs = match staged {
        Some(staged) => staged,
        None => StagedOutputs::new_with_project(root, project)?,
    };

    let meta = meta.ok_or_else(|| {
        LpmError::Task("remote cache artifact is missing .lpm-cache/meta.json".into())
    })?;
    if meta.output_file_count != staged_outputs.file_count() {
        return Err(LpmError::Task(format!(
            "remote cache artifact output count mismatch (expected {}, found {})",
            meta.output_file_count,
            staged_outputs.file_count()
        )));
    }
    let stdout = stdout.ok_or_else(|| {
        LpmError::Task("remote cache artifact is missing .lpm-cache/stdout.log".into())
    })?;
    let stderr = stderr.ok_or_else(|| {
        LpmError::Task("remote cache artifact is missing .lpm-cache/stderr.log".into())
    })?;

    if !staged_outputs.apply_if(output_globs, || validate(&meta))? {
        return Ok(None);
    }

    Ok(Some(CacheHit {
        meta,
        stdout,
        stderr,
    }))
}

fn open_file_path_nofollow(path: &Path, label: &str) -> Result<std::fs::File, LpmError> {
    let name = path.file_name().ok_or_else(|| {
        LpmError::Task(format!("{label} path has no file name: {}", path.display()))
    })?;
    let parent_path = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = Dir::open_ambient_dir(parent_path, cap_std::ambient_authority())?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let file = parent.open_with(name, &options).map_err(|error| {
        LpmError::Task(format!(
            "failed to open {label} without following links at {}: {error}",
            path.display()
        ))
    })?;
    if !file.metadata()?.is_file() {
        return Err(LpmError::Task(format!(
            "{label} is not a real file: {}",
            path.display()
        )));
    }
    Ok(file.into_std())
}

/// Clean the entire task cache.
pub fn clean_cache() -> Result<u64, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    clean_cache_with_root(&root)
}

fn clean_cache_with_root(root: &LpmRoot) -> Result<u64, LpmError> {
    let Some(cache) = open_task_cache_raw(root, false)? else {
        return Ok(0);
    };
    lpm_common::with_exclusive_lock(root.cache_clean_lock(), || {
        let removed = clean_open_cache(&cache.tasks)?;
        VERIFIED_FORMAT_VERSION_DIRS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&cache.path);
        Ok(removed)
    })
}

#[cfg(all(test, unix))]
fn clean_cache_locked(dir: &Path) -> Result<u64, LpmError> {
    ensure_real_directory(dir, "task cache directory")?;
    let cache = Dir::open_ambient_dir(dir, cap_std::ambient_authority())?;
    clean_open_cache(&cache)
}

fn clean_open_cache(dir: &Dir) -> Result<u64, LpmError> {
    clear_open_directory(dir, true)
}

fn clean_open_cache_ephemeral(dir: &Dir) -> Result<u64, LpmError> {
    clear_open_directory(dir, false)
}

fn clear_open_directory(dir: &Dir, durable: bool) -> Result<u64, LpmError> {
    let mut count = 0u64;
    for entry in dir.entries()? {
        let entry = entry?;
        remove_open_directory_entry_inner(dir, &entry.file_name(), durable)?;
        count += 1;
    }
    if durable {
        sync_open_directory(dir)?;
    }
    Ok(count)
}

fn remove_open_directory_entry(dir: &Dir, name: &std::ffi::OsStr) -> Result<(), LpmError> {
    remove_open_directory_entry_inner(dir, name, true)?;
    sync_open_directory(dir)?;
    Ok(())
}

fn remove_open_directory_entry_inner(
    dir: &Dir,
    name: &std::ffi::OsStr,
    durable: bool,
) -> Result<(), LpmError> {
    let metadata = match dir.symlink_metadata(name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.is_dir() && !cap_metadata_is_link_or_reparse(&metadata) {
        let child = dir.open_dir_nofollow(name)?;
        clear_open_directory(&child, durable)?;
        drop(child);
        match dir.remove_dir(name) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    } else {
        match dir.remove_file_or_symlink(name) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn cap_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
fn cap_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;

    metadata.file_attributes() & 0x400 != 0
}

/// Cache hit result.
#[derive(Debug)]
pub struct CacheHit {
    pub meta: CacheMeta,
    pub stdout: String,
    pub stderr: String,
}

fn is_legacy_cache_version(version: &u32) -> bool {
    *version == 0
}

/// Cache entry metadata.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct CacheMeta {
    #[serde(default, skip_serializing_if = "is_legacy_cache_version")]
    pub version: u32,
    pub command: String,
    pub cache_key: String,
    pub duration_ms: u64,
    /// Number of output files archived (for integrity check on restore).
    #[serde(default)]
    pub output_file_count: usize,
    /// The folders an `lpm` the task started found no env project for,
    /// sorted. The entry is used only while each still has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders_without_env_project: Vec<FolderWithoutEnvProject>,
}

/// A folder an `lpm` a cached task started found no env project for, named
/// from the task's own folder: `.`, or names, each after any `..`, joined
/// with `/` on every platform.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct FolderWithoutEnvProject {
    pub folder: String,
    /// The folder the `lpm` started in, when that's `folder` or a folder
    /// below it, which a look up for a project passed from there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The manifests each folder of that look held, from `from` up, one
    /// character a folder (see `lpm_vault::override_marker::Walk`). Present
    /// with `from` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifests: Option<String>,
}

/// Create a .tar.zst archive of files matching output globs.
/// Returns the number of files archived.
#[cfg(test)]
fn create_archive(
    project_dir: &Path,
    output_globs: &[String],
    archive_path: &Path,
) -> Result<usize, LpmError> {
    let mut file = std::fs::File::create(archive_path)?;
    let file_count = create_archive_in_file(project_dir, output_globs, &mut file)?;
    tracing::debug!("archived {file_count} files to {}", archive_path.display());
    Ok(file_count)
}

#[cfg(test)]
fn create_archive_in_file(
    project_dir: &Path,
    output_globs: &[String],
    file: &mut std::fs::File,
) -> Result<usize, LpmError> {
    create_archive_in_file_with_manifest("0", project_dir, output_globs, file)
        .map(|(count, _)| count)
}

fn create_archive_in_file_with_manifest(
    cache_key: &str,
    project_dir: &Path,
    output_globs: &[String],
    file: &mut std::fs::File,
) -> Result<(usize, manifest::OutputManifest), LpmError> {
    #[cfg(test)]
    ARCHIVES_BUILT.set(ARCHIVES_BUILT.get() + 1);
    file.set_len(0)?;
    file.rewind()?;
    let buffered = std::io::BufWriter::with_capacity(ARCHIVE_IO_BUFFER_BYTES, file);
    let hashing = manifest::HashingWriter::new(buffered);
    let enc = local_archive_encoder(hashing, "task cache archive")?;
    let mut builder = tar::Builder::new(enc);

    let mut manifest_entries = Vec::new();
    let file_count = append_output_files_with_manifest(
        &mut builder,
        project_dir,
        output_globs,
        None,
        Some(&mut manifest_entries),
    )?;

    builder
        .finish()
        .map_err(|e| LpmError::Task(format!("failed to finalize archive: {e}")))?;
    let encoder = builder
        .into_inner()
        .map_err(|e| LpmError::Task(format!("failed to finish task cache archive: {e}")))?;
    let hashing = encoder
        .finish()
        .map_err(|e| LpmError::Task(format!("failed to finish task cache zstd stream: {e}")))?;
    let (buffered, archive_blake3, archive_size) = hashing.into_inner_and_summary();
    let file = buffered
        .into_inner()
        .map_err(|error| LpmError::Io(error.into_error()))?;
    sync_file(file)?;
    file.rewind()?;
    Ok((
        file_count,
        manifest::OutputManifest {
            cache_key: cache_key.to_owned(),
            archive_size,
            archive_blake3,
            entries: manifest_entries,
        },
    ))
}

fn append_output_files_with_manifest<W: Write>(
    builder: &mut tar::Builder<W>,
    project_dir: &Path,
    output_globs: &[String],
    archive_prefix: Option<&Path>,
    manifest_entries: Option<&mut Vec<manifest::OutputManifestEntry>>,
) -> Result<usize, LpmError> {
    let canonical_project = std::fs::canonicalize(project_dir).map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task output project directory {}: {error}",
            project_dir.display()
        ))
    })?;
    let project = Dir::open_ambient_dir(&canonical_project, cap_std::ambient_authority())?;
    let output_files = collect_output_files(project_dir, output_globs)?;

    append_collected_output_files_with_manifest(
        builder,
        project_dir,
        &project,
        &output_files,
        archive_prefix,
        manifest_entries,
    )?;

    Ok(output_files.len())
}

#[cfg(test)]
fn append_collected_output_files<W: Write>(
    builder: &mut tar::Builder<W>,
    project_dir: &Path,
    project: &Dir,
    output_files: &[PathBuf],
    archive_prefix: Option<&Path>,
) -> Result<(), LpmError> {
    append_collected_output_files_with_manifest(
        builder,
        project_dir,
        project,
        output_files,
        archive_prefix,
        None,
    )
}

fn append_collected_output_files_with_manifest<W: Write>(
    builder: &mut tar::Builder<W>,
    project_dir: &Path,
    project: &Dir,
    output_files: &[PathBuf],
    archive_prefix: Option<&Path>,
    mut manifest_entries: Option<&mut Vec<manifest::OutputManifestEntry>>,
) -> Result<(), LpmError> {
    let mut total_bytes = 0;
    let mut cached_parent: Option<(PathBuf, Dir)> = None;
    if let Some(entries) = manifest_entries.as_mut() {
        entries.reserve(output_files.len());
    }

    for relative in output_files {
        let archive_name =
            archive_prefix.map_or_else(|| relative.clone(), |prefix| prefix.join(relative));
        #[cfg(test)]
        wait_for_cache_race_barrier(&SNAPSHOT_RACE_BARRIER, &project_dir.join(relative));
        let (mut source, metadata) = open_project_file_nofollow_cached(
            project,
            &mut cached_parent,
            relative,
            "task output",
        )?;
        let size = metadata.len();
        let identity = crate::hasher::archive_metadata_identity_bytes(&source, &metadata);
        check_archive_size_limits(size, &mut total_bytes, relative, "task output archive")?;
        #[cfg(test)]
        wait_for_cache_race_barrier(&ARCHIVE_SIZE_RACE_BARRIER, &project_dir.join(relative));
        let mut header = tar::Header::new_gnu();
        header.set_metadata(&metadata);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(size);
        header.set_cksum();
        let archived_mtime = header.mtime().unwrap_or(0);
        let archived_mode = header.mode().unwrap_or(0o644);
        let blake3 = {
            let buffered_source = std::io::BufReader::with_capacity(
                ARCHIVE_IO_BUFFER_BYTES.min(
                    usize::try_from(size)
                        .unwrap_or(ARCHIVE_IO_BUFFER_BYTES)
                        .max(1),
                ),
                (&mut source).take(size),
            );
            let mut reader = manifest::HashingReader::new(buffered_source);
            builder
                .append_data(&mut header, &archive_name, &mut reader)
                .map_err(|error| {
                    LpmError::Task(format!(
                        "failed to add {} to archive: {error}",
                        project_dir.join(relative).display()
                    ))
                })?;
            let (buffered_source, digest) = reader.into_inner_and_hash();
            let limited = buffered_source.into_inner();
            if limited.limit() != 0 {
                return Err(LpmError::Task(format!(
                    "task output became shorter while archiving: {}",
                    project_dir.join(relative).display()
                )));
            }
            digest
        };
        let mut extra = [0u8; 1];
        let final_metadata = source.metadata()?;
        if source.read(&mut extra)? != 0
            || crate::hasher::archive_metadata_identity_bytes(&source, &final_metadata) != identity
        {
            return Err(LpmError::Task(format!(
                "task output changed while archiving: {}",
                project_dir.join(relative).display()
            )));
        }
        if let Some(entries) = manifest_entries.as_mut() {
            entries.push(manifest::OutputManifestEntry {
                relative: relative.clone(),
                size,
                mtime_secs: archived_mtime,
                mode: archived_mode,
                blake3,
            });
        }
    }

    Ok(())
}

pub(crate) fn collect_output_files(
    project_dir: &Path,
    output_globs: &[String],
) -> Result<Vec<PathBuf>, LpmError> {
    let mut files = HashSet::new();
    let mut short_named = ShortNamedDirectories::default();
    let mut git_directories = GitDirectories::default();
    let glob_root = lpm_common::project_glob::project_glob_root(project_dir);

    for pattern in output_globs {
        lpm_common::validate_project_glob(pattern).map_err(|reason| {
            LpmError::Task(format!("invalid output glob {pattern:?}: {reason}"))
        })?;
        let expanded = expand_glob_pattern(pattern);
        let rooted = lpm_common::rooted_project_glob(&glob_root, &expanded);
        let entries = glob::glob(&rooted)
            .map_err(|error| LpmError::Task(format!("invalid output glob {pattern:?}: {error}")))?;
        for matched in entries {
            let entry = matched.map_err(|error| {
                LpmError::Task(format!("failed to expand output glob {pattern:?}: {error}"))
            })?;
            let relative = entry.strip_prefix(&glob_root).map_err(|_| {
                LpmError::Task(format!(
                    "task output is outside project path: {}",
                    entry.display()
                ))
            })?;
            if relative.as_os_str().is_empty() {
                continue;
            }
            let metadata = std::fs::symlink_metadata(&entry).map_err(|error| {
                LpmError::Task(format!(
                    "failed to inspect task output {}: {error}",
                    entry.display()
                ))
            })?;
            if lpm_common::is_symlink_or_junction(&metadata) {
                return Err(LpmError::Task(format!(
                    "task output must not be a symlink or junction: {}",
                    entry.display()
                )));
            }
            if !metadata.is_file() {
                continue;
            }
            if is_never_an_output(relative)
                || short_named.reaches_withheld(project_dir, relative)
                || git_directories.contain(project_dir, relative)
            {
                continue;
            }
            validate_archive_path(relative, "task output")?;
            if files.insert(relative.to_path_buf()) && files.len() > MAX_CACHE_ARCHIVE_ENTRIES {
                return Err(LpmError::Task(format!(
                    "task output set exceeds entry-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
                )));
            }
        }
    }

    let mut files: Vec<_> = files.into_iter().collect();
    files.sort_unstable();
    Ok(files)
}

fn open_project_file_nofollow_cached(
    project: &Dir,
    cached_parent: &mut Option<(PathBuf, Dir)>,
    relative: &Path,
    label: &str,
) -> Result<(std::fs::File, std::fs::Metadata), LpmError> {
    let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
    let file_name = relative
        .file_name()
        .ok_or_else(|| LpmError::Task(format!("invalid empty {label} path")))?;
    let reuse_cached = cached_parent
        .as_ref()
        .is_some_and(|(cached_path, _)| cached_path == parent_path);
    if !reuse_cached {
        let mut parent = project.try_clone()?;
        for component in parent_path.components() {
            let Component::Normal(name) = component else {
                return Err(LpmError::Task(format!(
                    "invalid {label} path: {}",
                    relative.display()
                )));
            };
            parent = parent.open_dir_nofollow(name).map_err(|error| {
                LpmError::Task(format!(
                    "{label} parent is unsafe or resolves outside project at {}: {error}",
                    relative.display()
                ))
            })?;
        }
        *cached_parent = Some((parent_path.to_path_buf(), parent));
    }
    let parent = &cached_parent
        .as_ref()
        .expect("cached parent was populated")
        .1;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = parent
        .open_with(file_name, &options)
        .map_err(|error| {
            LpmError::Task(format!(
                "failed to open {label} {} without following links: {error}",
                relative.display()
            ))
        })?
        .into_std();
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(LpmError::Task(format!(
            "{label} is not a real file: {}",
            relative.display()
        )));
    }
    Ok((file, metadata))
}

fn append_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    path: &Path,
    bytes: &[u8],
) -> Result<(), LpmError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    builder
        .append_data(&mut header, path, bytes)
        .map_err(|e| LpmError::Task(format!("failed to add {} to artifact: {e}", path.display())))
}

/// Expand a trailing `/**` directory glob into `/**/*` so `glob` yields both
/// direct children and nested files in a single tree walk (the `glob` crate's
/// `dir/**` yields only directories).
fn expand_glob_pattern(pattern: &str) -> std::borrow::Cow<'_, str> {
    if pattern.ends_with("/**") || (cfg!(windows) && pattern.ends_with("\\**")) {
        std::borrow::Cow::Owned(format!("{pattern}/*"))
    } else {
        std::borrow::Cow::Borrowed(pattern)
    }
}

/// Which directories of a project are git directories under a name that
/// doesn't say so, as a bare repository at `vendor/tool.git` is, found once
/// per directory during one pass over a set of paths.
#[derive(Default)]
struct GitDirectories(HashMap<PathBuf, bool>);

impl GitDirectories {
    /// Whether `relative`, a file in `project_dir`, is in a git directory,
    /// where a restored hook would run with the next git command there.
    fn contain(&mut self, project_dir: &Path, relative: &Path) -> bool {
        let mut directory = PathBuf::new();
        for component in relative.parent().into_iter().flat_map(Path::components) {
            directory.push(component);
            let is_git_directory = match self.0.get(&directory) {
                Some(&known) => known,
                None => {
                    let found =
                        lpm_common::git_directory::is_git_directory(&project_dir.join(&directory));
                    self.0.insert(directory.clone(), found);
                    found
                }
            };
            if is_git_directory {
                return true;
            }
        }
        false
    }
}

/// What [`ShortNamedDirectories::reaches_withheld`] found for each path
/// with a `~` in its last name during one pass over a set of paths, so
/// files sharing a directory share one comparison.
#[derive(Default)]
struct ShortNamedDirectories(HashMap<PathBuf, bool>);

impl ShortNamedDirectories {
    /// Whether `relative`, a path in `project_dir`, is or passes through
    /// what the cache never holds ([`is_never_an_output`]) by a short name,
    /// such as `LPM~1` for `.lpm` or `LPM-SO~1.JSO` for `lpm-sources.json`,
    /// which spelling can't tell: a `.lpm` or a `.git` at any depth, and the
    /// project's LPM records at its root.
    fn reaches_withheld(&mut self, project_dir: &Path, relative: &Path) -> bool {
        use lpm_common::project_state::{PROJECT_RECORD_DIRS, PROJECT_RECORD_FILES};
        let mut path = PathBuf::new();
        for (depth, component) in relative.components().enumerate() {
            let parent = project_dir.join(&path);
            path.push(component);
            let Component::Normal(name) = component else {
                continue;
            };
            if !name.to_string_lossy().contains('~') {
                continue;
            }
            let reaches = match self.0.get(&path) {
                Some(&reaches) => reaches,
                None => {
                    let records = PROJECT_RECORD_FILES
                        .iter()
                        .chain(PROJECT_RECORD_DIRS)
                        .filter(|_| depth == 0)
                        .copied();
                    let reaches = lpm_common::project_state::is_short_name_of(
                        &parent,
                        name,
                        [lpm_common::PROJECT_STATE_DIR, ".git"]
                            .into_iter()
                            .chain(records),
                    );
                    self.0.insert(path.clone(), reaches);
                    reaches
                }
            };
            if reaches {
                return true;
            }
        }
        false
    }
}

/// Whether `path`, relative to the project, is something the cache never
/// holds: anything in a `.lpm` directory at any depth, a nested project's
/// included, the restore staging earlier versions kept at the root, a git
/// directory under any name git reads as one, where a restored hook would
/// run, and the project's LPM records at its root, which LPM writes itself.
fn is_never_an_output(path: &Path) -> bool {
    use lpm_common::project_state::{PROJECT_RECORD_DIRS, PROJECT_RECORD_FILES};
    let mut components = path.components();
    let first = components.next();
    first.is_some_and(|component| {
        let name = component.as_os_str();
        name.to_string_lossy().starts_with(RESTORE_TEMP_PREFIX)
            || name.to_str().is_some_and(|name| {
                let folded = lpm_common::names::fold_name(name);
                PROJECT_RECORD_FILES
                    .iter()
                    .chain(PROJECT_RECORD_DIRS)
                    .any(|record| folded.eq_ignore_ascii_case(record))
            })
    }) || first.into_iter().chain(components).any(|component| {
        matches!(component, Component::Normal(name)
            if lpm_common::is_project_state_name(name)
                || name.to_str().is_some_and(lpm_common::names::is_git_dir_name))
    })
}

pub(super) const OUTPUTS_ARCHIVE_NAME: &str = "outputs.tar.zst";
const ARCHIVE_IO_BUFFER_BYTES: usize = 64 * 1024;
const ARCHIVE_ZSTD_LEVEL: i32 = 3;
const LOCAL_ARCHIVE_ZSTD_LEVEL: i32 = 1;
// Level 3 uses at most an 8 MiB window; capping prevents oversized window allocations on untrusted remote artifacts.
const ARCHIVE_ZSTD_WINDOW_LOG_MAX: u32 = 23;
const MAX_ARCHIVE_TRAILING_ZERO_BYTES: usize = 16 * 1024;

pub(super) fn archive_encoder<W: Write>(
    writer: W,
    label: &str,
) -> Result<zstd::stream::write::Encoder<'static, W>, LpmError> {
    archive_encoder_with_level(writer, ARCHIVE_ZSTD_LEVEL, label)
}

fn local_archive_encoder<W: Write>(
    writer: W,
    label: &str,
) -> Result<zstd::stream::write::Encoder<'static, W>, LpmError> {
    archive_encoder_with_level(writer, LOCAL_ARCHIVE_ZSTD_LEVEL, label)
}

fn archive_encoder_with_level<W: Write>(
    writer: W,
    level: i32,
    label: &str,
) -> Result<zstd::stream::write::Encoder<'static, W>, LpmError> {
    let mut encoder = zstd::stream::write::Encoder::new(writer, level)
        .map_err(|e| LpmError::Task(format!("failed to initialize {label} zstd encoder: {e}")))?;
    encoder
        .include_checksum(true)
        .map_err(|e| LpmError::Task(format!("failed to configure {label} zstd checksum: {e}")))?;
    Ok(encoder)
}

/// Bounds total decompressed bytes produced by a zstd decoder so PAX metadata
/// bombs or skipped entries in a refused remote artifact cannot exhaust CPU/I/O.
pub(super) struct BoundedDecompressReader<R> {
    inner: R,
    remaining: u64,
    label: String,
}

impl<R: Read> Read for BoundedDecompressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_read = usize::try_from(self.remaining.saturating_add(1).min(buf.len() as u64))
            .unwrap_or(buf.len());
        let n = self.inner.read(&mut buf[..max_read])?;
        if n as u64 > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "{} exceeds maximum decompressed stream size ({MAX_CACHE_ARCHIVE_DECOMPRESSED_BYTES} bytes)",
                    self.label
                ),
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

pub(super) fn archive_decoder<R: Read>(
    reader: R,
    label: &str,
) -> Result<
    std::io::BufReader<
        BoundedDecompressReader<zstd::stream::read::Decoder<'static, std::io::BufReader<R>>>,
    >,
    LpmError,
> {
    let mut decoder = zstd::stream::read::Decoder::with_buffer(std::io::BufReader::with_capacity(
        ARCHIVE_IO_BUFFER_BYTES,
        reader,
    ))
    .map_err(|e| LpmError::Task(format!("failed to initialize {label} zstd decoder: {e}")))?;
    decoder
        .window_log_max(ARCHIVE_ZSTD_WINDOW_LOG_MAX)
        .map_err(|e| {
            LpmError::Task(format!(
                "failed to configure {label} zstd window limit: {e}"
            ))
        })?;
    let bounded = BoundedDecompressReader {
        inner: decoder,
        remaining: MAX_CACHE_ARCHIVE_DECOMPRESSED_BYTES,
        label: label.to_owned(),
    };
    Ok(std::io::BufReader::with_capacity(
        ARCHIVE_IO_BUFFER_BYTES,
        bounded,
    ))
}

/// Drains the decompressed stream to EOF after tar end-of-archive blocks so
/// zstd verifies the frame epilogue and content checksum and rejects truncated
/// frames or unexpected trailing payload.
pub(super) fn finish_archive_stream<R: Read>(mut reader: R, label: &str) -> Result<(), LpmError> {
    let mut trailing_zeros = 0usize;
    let mut buf = [0u8; 4096];
    loop {
        let read = match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(LpmError::Task(format!(
                    "{label} zstd stream failed integrity check: {error}"
                )));
            }
        };
        if buf[..read].iter().any(|&byte| byte != 0) {
            return Err(LpmError::Task(format!(
                "{label} contains unexpected trailing data after end of archive"
            )));
        }
        trailing_zeros = trailing_zeros.saturating_add(read);
        if trailing_zeros > MAX_ARCHIVE_TRAILING_ZERO_BYTES {
            return Err(LpmError::Task(format!(
                "{label} contains excessive trailing padding after end of archive"
            )));
        }
    }
}
const MAX_CACHE_LOG_BYTES: u64 = lpm_common::TASK_OUTPUT_CAPTURE_BYTES as u64 + 64;

/// Hard cap on one restored cache entry.
const MAX_CACHE_ENTRY_BYTES: u64 = 256 * 1024 * 1024;

/// Hard cap on all restored bytes from one cache archive.
const MAX_CACHE_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
/// Aggregate decompressed stream budget covering `MAX_CACHE_ARCHIVE_BYTES`
/// payload plus tar headers, padding, and GNU long-name blocks for up to 100k entries.
const MAX_CACHE_ARCHIVE_DECOMPRESSED_BYTES: u64 = MAX_CACHE_ARCHIVE_BYTES + 512 * 1024 * 1024;

/// Hard cap on entries from one cache archive.
const MAX_CACHE_ARCHIVE_ENTRIES: usize = 100_000;

const RESTORE_TEMP_PREFIX: &str = ".lpm-cache-restore-";
mod artifact;
mod manifest;
mod restore;

pub use artifact::{store_cache_from_remote_artifact, write_remote_artifact_from_local_entry};

#[cfg(test)]
use restore::{
    MAX_RESTORE_JOURNAL_BYTES, RESTORE_JOURNAL_MAGIC, RESTORE_JOURNAL_NAME, RESTORE_OWNER_NAME,
    RestoreTransaction, mark_restore_registration_committed_for_test, register_restore_for_test,
    restore_archive, write_restore_committed_for_test, write_restore_journal,
};
use restore::{StagedOutputs, restore_archive_with_expected_count_if, scan_cache_archive};
fn normalize_archive_path(path: &Path, label: &str) -> Result<PathBuf, LpmError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => normalized.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(LpmError::Task(format!(
                    "path traversal in {label}: {}",
                    path.display()
                )));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(LpmError::Task(format!(
            "empty path in {label}: {}",
            path.display()
        )));
    }
    Ok(normalized)
}

fn validate_text_entry_size(size: u64, cap: u64, path: &Path) -> Result<(), LpmError> {
    if size > cap {
        return Err(LpmError::Task(format!(
            "remote cache artifact entry is oversized ({} > {cap} bytes): {}",
            size,
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn set_staged_file_permissions(file: &std::fs::File, mode: u32) -> Result<(), LpmError> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
    Ok(())
}

#[cfg(unix)]
fn set_open_file_permissions_restricted(file: &std::fs::File) -> Result<(), LpmError> {
    use std::os::unix::fs::PermissionsExt;

    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    #[cfg(target_os = "macos")]
    lpm_common::macos_acl::drop_extended_acl(file)?;
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the file mode"
)]
fn set_open_file_permissions_restricted(_file: &std::fs::File) -> Result<(), LpmError> {
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the file mode"
)]
fn set_staged_file_permissions(_file: &std::fs::File, _mode: u32) -> Result<(), LpmError> {
    Ok(())
}

fn validate_archive_path(path: &Path, label: &str) -> Result<(), LpmError> {
    if path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(LpmError::Task(format!(
            "path traversal in {label}: {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_archive_entry_type(
    header_type: tar::EntryType,
    path: &Path,
    label: &str,
) -> Result<(), LpmError> {
    if !header_type.is_file() {
        return Err(LpmError::Task(format!(
            "{label} contains non-regular entry ({:?}): {}",
            header_type,
            path.display(),
        )));
    }
    Ok(())
}

fn check_archive_size_limits(
    entry_size: u64,
    total_bytes: &mut u64,
    path: &Path,
    label: &str,
) -> Result<(), LpmError> {
    if entry_size > MAX_CACHE_ENTRY_BYTES {
        return Err(LpmError::Task(format!(
            "{label} entry exceeds size cap ({} > {} bytes): {}",
            entry_size,
            MAX_CACHE_ENTRY_BYTES,
            path.display(),
        )));
    }
    *total_bytes = total_bytes.saturating_add(entry_size);
    if *total_bytes > MAX_CACHE_ARCHIVE_BYTES {
        return Err(LpmError::Task(format!(
            "{label} exceeds aggregate cap ({MAX_CACHE_ARCHIVE_BYTES} bytes)"
        )));
    }
    Ok(())
}

fn read_entry_to_string(entry: &mut impl Read, path: &Path) -> Result<String, LpmError> {
    let mut content = String::new();
    entry
        .read_to_string(&mut content)
        .map_err(|e| LpmError::Task(format!("failed to read {}: {e}", path.display())))?;
    Ok(content)
}

/// Validate a glob pattern to prevent directory escape.
///
/// Rejects patterns that start with `../`, `/`, or contain `/../`.
pub fn validate_glob_pattern(pattern: &str) -> bool {
    lpm_common::validate_project_glob(pattern).is_ok()
}

/// Set directory permissions to 0o700 (owner only) on Unix.
#[cfg(all(test, unix))]
fn set_dir_permissions_restricted(path: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(path, perms).map_err(|e| {
        LpmError::Task(format!(
            "failed to set permissions on {}: {e}",
            path.display()
        ))
    })
}

/// No-op on non-Unix platforms.
#[cfg(all(test, not(unix)))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "non-Unix stub keeps the same fallible helper signature"
)]
fn set_dir_permissions_restricted(_path: &Path) -> Result<(), LpmError> {
    Ok(())
}

#[cfg(test)]
mod output_contract_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct TestCache {
        _home: tempfile::TempDir,
        root: LpmRoot,
    }

    impl TestCache {
        fn new() -> Self {
            let home = tempfile::tempdir().unwrap();
            let root = LpmRoot::from_dir(home.path());
            Self { _home: home, root }
        }

        fn entry(&self, key: &str) -> PathBuf {
            cache_entry_dir_with_root(&self.root, key).unwrap()
        }

        fn has_hit(&self, key: &str) -> bool {
            open_task_cache(&self.root, false)
                .unwrap()
                .is_some_and(|cache| open_existing_cache_entry(&cache, key).unwrap().is_some())
        }

        #[expect(
            clippy::too_many_arguments,
            reason = "test helper mirrors the cache publication contract"
        )]
        fn store(
            &self,
            key: &str,
            project_dir: &Path,
            command: &str,
            output_globs: &[String],
            stdout: &str,
            stderr: &str,
            duration_ms: u64,
        ) -> Result<StoredCacheEntry, LpmError> {
            store_cache_with_root(
                &self.root,
                key,
                project_dir,
                command,
                output_globs,
                stdout,
                stderr,
                duration_ms,
                &[],
                &|| true,
            )
        }

        fn restore(
            &self,
            key: &str,
            project_dir: &Path,
            output_globs: &[String],
        ) -> Result<CacheHit, LpmError> {
            restore_cache_with_root(&self.root, key, project_dir, output_globs)
        }

        fn create_remote(&self, args: RemoteArtifactCreate<'_>) -> Result<(), LpmError> {
            create_remote_artifact_with_root(&self.root, args)
        }

        fn restore_remote(
            &self,
            key: &str,
            artifact_path: &Path,
            project_dir: &Path,
            output_globs: &[String],
        ) -> Result<CacheHit, LpmError> {
            restore_remote_artifact_with_root(
                &self.root,
                key,
                artifact_path,
                project_dir,
                output_globs,
            )
        }
    }

    fn unique_key(_prefix: &str) -> String {
        use sha2::{Digest, Sha256};
        use std::time::{SystemTime, UNIX_EPOCH};
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let hash = Sha256::digest(format!("{_prefix}-{ts}").as_bytes());
        // Return hex-only key (satisfies cache_entry_dir validation)
        hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
    }

    fn mark_restore_directory_owned(path: &Path) {
        set_dir_permissions_restricted(path).unwrap();
        let owner = path.join(RESTORE_OWNER_NAME);
        fs::write(&owner, RESTORE_JOURNAL_MAGIC).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&owner, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn install_race_barrier(
        slot: &std::sync::Mutex<Vec<CacheRaceBarrier>>,
        target: PathBuf,
    ) -> CacheRaceBarrier {
        let barrier = CacheRaceBarrier {
            target,
            validated: std::sync::Arc::new(std::sync::Barrier::new(2)),
            resume: std::sync::Arc::new(std::sync::Barrier::new(2)),
        };
        slot.lock().unwrap().push(barrier.clone());
        barrier
    }

    fn clear_race_barrier(
        slot: &std::sync::Mutex<Vec<CacheRaceBarrier>>,
        barrier: &CacheRaceBarrier,
    ) {
        slot.lock()
            .unwrap()
            .retain(|candidate| !std::sync::Arc::ptr_eq(&candidate.validated, &barrier.validated));
    }

    #[test]
    fn outputs_never_include_lpm_state_at_any_depth_or_case() {
        let dir = tempfile::tempdir().unwrap();
        for (path, contents) in [
            ("dist/app.js", "built"),
            (".lpm/certs/key.pem", "root key"),
            ("packages/app/index.js", "member"),
            ("packages/app/.lpm/env-sync.json", "member state"),
        ] {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        let files = collect_output_files(dir.path(), &["**/*".into(), ".LPM/**/*".into()]).unwrap();

        assert_eq!(
            files,
            [
                PathBuf::from("dist/app.js"),
                PathBuf::from("packages/app/index.js")
            ]
        );
        assert!(is_never_an_output(Path::new(".Lpm/certs/key.pem")));
        // HFS+ leaves zero-width and directional marks out of names.
        assert!(is_never_an_output(Path::new(".lp\u{200C}m/certs/key.pem")));
        assert!(is_never_an_output(Path::new(
            "pkg/\u{FEFF}.LPM/install-hash"
        )));
        assert!(is_never_an_output(Path::new(
            ".lpm-cache-restore-x/outputs/a"
        )));
        assert!(!is_never_an_output(Path::new("dist/.lpm-cache-restore-x")));
        assert!(!is_never_an_output(Path::new("dist/.lpmrc")));
    }

    #[test]
    fn outputs_never_include_git_directories_or_the_project_s_lpm_records() {
        let dir = tempfile::tempdir().unwrap();
        for path in [
            "dist/a.js",
            ".git/hooks/pre-commit",
            "vendor/.git./HEAD",
            "sub/GIT~1/config",
            "lpm-sources.json",
            "LPM-agent-skills.json",
            "lpm.lock",
            "lpm-changes/next.md",
            ".github/workflows/ci.yml",
            "dist/lpm-sources.json",
        ] {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "placeholder").unwrap();
        }

        let files = collect_output_files(
            dir.path(),
            &["**/*".into(), ".git/**/*".into(), "lpm-sources.json".into()],
        )
        .unwrap();

        assert_eq!(
            files,
            [
                PathBuf::from(".github/workflows/ci.yml"),
                PathBuf::from("dist/a.js"),
                PathBuf::from("dist/lpm-sources.json"),
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn outputs_reached_through_lpm_s_ntfs_short_name_are_never_collected() {
        use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".lpm/certs")).unwrap();
        fs::write(dir.path().join(".lpm/certs/key.pem"), "key").unwrap();
        fs::create_dir(dir.path().join("dist")).unwrap();
        fs::write(dir.path().join("dist/app.js"), "app").unwrap();
        let long: Vec<u16> = dir
            .path()
            .join(".lpm")
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut short = vec![0u16; 1024];
        // SAFETY: both buffers are valid for the lengths passed.
        let length =
            unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), short.len() as u32) };
        let short = std::ffi::OsString::from_wide(&short[..length as usize]);
        let Some(name) = Path::new(&short)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| length > 0 && name.contains('~'))
        else {
            // The volume makes no short names.
            return;
        };

        let files = collect_output_files(dir.path(), &[format!("{name}/**/*"), "dist/**/*".into()])
            .unwrap();

        assert_eq!(files, [PathBuf::from("dist/app.js")]);
        assert!(
            ShortNamedDirectories::default()
                .reaches_withheld(dir.path(), &Path::new(&name).join("certs/key.pem"))
        );
    }

    /// A volume that makes short names, NTFS or FAT, resolves them from any
    /// system (WSL's `/mnt/c`, Linux's ntfs3 and vfat); a second name for
    /// the same file stands in for one here.
    #[cfg(unix)]
    #[test]
    fn outputs_reached_through_a_short_name_are_never_collected_on_any_system() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm-sources.json"), "{}").unwrap();
        fs::hard_link(
            dir.path().join("lpm-sources.json"),
            dir.path().join("LPM-SO~1.JSO"),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join(".lpm/certs")).unwrap();
        fs::write(dir.path().join(".lpm/certs/key.pem"), "key").unwrap();
        std::os::unix::fs::symlink(".lpm", dir.path().join("LPM~1")).unwrap();
        fs::create_dir(dir.path().join("dist")).unwrap();
        fs::write(dir.path().join("dist/app.js"), "app").unwrap();

        let files = collect_output_files(
            dir.path(),
            &[
                "LPM-SO~1.JSO".into(),
                "LPM~1/**/*".into(),
                "dist/**/*".into(),
            ],
        )
        .unwrap();

        assert_eq!(files, [PathBuf::from("dist/app.js")]);
    }

    /// The name NTFS made up for `path`, where its volume makes them.
    #[cfg(windows)]
    fn short_name(path: &Path) -> Option<String> {
        use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let long: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut short = vec![0u16; 1024];
        // SAFETY: both buffers are valid for the lengths passed.
        let length =
            unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), short.len() as u32) };
        let short = std::ffi::OsString::from_wide(&short[..length as usize]);
        Path::new(&short)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| length > 0 && name.contains('~'))
    }

    #[cfg(windows)]
    #[test]
    fn outputs_reached_through_a_record_s_or_git_s_ntfs_short_name_are_never_collected() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("lpm-changes")).unwrap();
        fs::write(dir.path().join("lpm-changes/next.md"), "x").unwrap();
        fs::write(dir.path().join("lpm-sources.json"), "{}").unwrap();
        fs::create_dir_all(dir.path().join("sub/.git/hooks")).unwrap();
        fs::write(dir.path().join("sub/.git/hooks/pre-commit"), "x").unwrap();
        fs::create_dir(dir.path().join("dist")).unwrap();
        fs::write(dir.path().join("dist/app.js"), "app").unwrap();
        let Some(changes) = short_name(&dir.path().join("lpm-changes")) else {
            // The volume makes no short names.
            return;
        };
        let sources = short_name(&dir.path().join("lpm-sources.json")).unwrap();
        let git = short_name(&dir.path().join("sub/.git")).unwrap();
        let withheld = [
            Path::new(&changes).join("next.md"),
            PathBuf::from(&sources),
            Path::new("sub").join(&git).join("hooks/pre-commit"),
        ];

        let files = collect_output_files(
            dir.path(),
            &[
                format!("{changes}/**/*"),
                sources,
                format!("sub/{git}/**/*"),
                "dist/**/*".into(),
            ],
        )
        .unwrap();

        assert_eq!(files, [PathBuf::from("dist/app.js")]);
        let mut short_named = ShortNamedDirectories::default();
        for relative in &withheld {
            assert!(
                short_named.reaches_withheld(dir.path(), relative),
                "{relative:?}"
            );
        }
        // A record's short name is one only at the root.
        fs::create_dir(dir.path().join("nested")).unwrap();
        fs::write(dir.path().join("nested/lpm-sources.json"), "{}").unwrap();
        let nested = short_name(&dir.path().join("nested/lpm-sources.json")).unwrap();
        assert!(!short_named.reaches_withheld(dir.path(), &Path::new("nested").join(nested)));
    }

    #[test]
    fn cache_miss_returns_false() {
        let cache = TestCache::new();
        assert!(!cache.has_hit("deadbeef0123456789abcdef"));
    }

    #[test]
    fn store_and_restore_roundtrip() {
        let cache = TestCache::new();
        let dir = tempfile::tempdir().unwrap();

        fs::create_dir_all(dir.path().join("dist")).unwrap();
        fs::write(dir.path().join("dist/index.js"), "built output").unwrap();
        fs::write(dir.path().join("dist/style.css"), "body {}").unwrap();

        let key = unique_key("roundtrip");

        cache
            .store(
                &key,
                dir.path(),
                "echo build",
                &["dist/**".into()],
                "build output\n",
                "",
                1234,
            )
            .unwrap();

        assert!(cache.has_hit(&key), "cache entry should exist after store");

        // Delete the output files
        fs::remove_dir_all(dir.path().join("dist")).unwrap();
        assert!(!dir.path().join("dist/index.js").exists());

        // Restore
        let hit = cache
            .restore(&key, dir.path(), &["dist/**".into()])
            .unwrap();
        assert_eq!(hit.meta.command, "echo build");
        assert_eq!(hit.meta.duration_ms, 1234);
        assert_eq!(hit.stdout, "build output\n");
        assert!(
            dir.path().join("dist/index.js").exists(),
            "dist/index.js should be restored"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("dist/index.js")).unwrap(),
            "built output"
        );
    }

    #[test]
    fn a_store_waits_for_a_restore_reading_the_same_entry() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.txt"), "built").unwrap();
        let key = unique_key("restore-store-race");
        let outputs = ["dist/**".to_string()];
        cache
            .store(&key, project.path(), "build", &outputs, "", "", 1)
            .unwrap();
        let barrier = install_race_barrier(
            &CACHE_FILE_READ_RACE_BARRIER,
            cache.entry(&key).join("meta.json"),
        );
        let restore = {
            let (root, key, project) = (
                cache.root.clone(),
                key.clone(),
                project.path().to_path_buf(),
            );
            std::thread::spawn(move || {
                restore_cache_with_root(&root, &key, &project, &["dist/**".into()]).is_ok()
            })
        };
        barrier.validated.wait();
        let (stored, store_finished) = std::sync::mpsc::channel();
        let store = {
            let (root, project) = (cache.root, project.path().to_path_buf());
            std::thread::spawn(move || {
                let result = store_cache_with_root(
                    &root,
                    &key,
                    &project,
                    "build",
                    &["dist/**".into()],
                    "",
                    "",
                    1,
                    &[],
                    &|| true,
                );
                stored.send(()).unwrap();
                result
            })
        };

        let replaced_while_read = store_finished
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_ok();
        barrier.resume.wait();
        clear_race_barrier(&CACHE_FILE_READ_RACE_BARRIER, &barrier);

        assert!(restore.join().unwrap());
        store.join().unwrap().unwrap();
        assert!(
            !replaced_while_read,
            "a store replaced the entry while a restore was reading it"
        );
    }

    #[cfg(unix)]
    #[test]
    fn failed_cache_store_does_not_delete_a_replacement_staging_directory() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("value.txt"), "outside").unwrap();
        symlink(
            outside.path().join("value.txt"),
            project.path().join("dist/value.txt"),
        )
        .unwrap();

        let cache_path = cache_dir_with_root(&cache.root);
        let barrier = install_race_barrier(&CACHE_STORE_STAGING_RACE_BARRIER, cache_path.clone());
        let root = cache.root;
        let project_path = project.path().to_path_buf();
        let key = unique_key("replaced-store-staging");
        let worker = std::thread::spawn(move || {
            store_cache_with_root(
                &root,
                &key,
                &project_path,
                "build",
                &["dist/**".into()],
                "",
                "",
                1,
                &[],
                &|| true,
            )
        });

        barrier.validated.wait();
        let staging_name = fs::read_dir(&cache_path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .find(|name| name.to_string_lossy().starts_with(".task-cache-stage-"))
            .expect("cache staging directory");
        let staging_path = cache_path.join(&staging_name);
        fs::rename(&staging_path, cache_path.join("moved-staging")).unwrap();
        fs::create_dir(&staging_path).unwrap();
        fs::write(staging_path.join("sentinel"), "must remain").unwrap();
        barrier.resume.wait();

        assert!(worker.join().unwrap().is_err());
        clear_race_barrier(&CACHE_STORE_STAGING_RACE_BARRIER, &barrier);
        assert_eq!(
            fs::read_to_string(staging_path.join("sentinel")).unwrap(),
            "must remain"
        );
    }

    #[test]
    fn restore_preserves_the_archived_file_modification_time() {
        use std::time::{Duration, SystemTime};

        let project = tempfile::tempdir().unwrap();
        let output = project.path().join("dist/value.txt");
        fs::create_dir_all(output.parent().unwrap()).unwrap();
        fs::write(&output, "built output").unwrap();
        let archived_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        fs::File::options()
            .write(true)
            .open(&output)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(archived_time))
            .unwrap();
        let archive = project.path().join("outputs.tar.zst");
        create_archive(project.path(), &["dist/**".into()], &archive).unwrap();
        fs::remove_dir_all(project.path().join("dist")).unwrap();

        restore_archive(&archive, project.path(), &["dist/**".into()]).unwrap();

        let restored = fs::metadata(output).unwrap().modified().unwrap();
        assert_eq!(
            restored
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            archived_time
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );
    }

    #[test]
    fn remote_artifact_roundtrip_restores_outputs_and_logs() {
        let cache = TestCache::new();
        let dir = tempfile::tempdir().unwrap();

        fs::create_dir_all(dir.path().join("dist")).unwrap();
        fs::write(dir.path().join("dist/index.js"), "remote output").unwrap();

        let key = unique_key("remote-roundtrip");
        let artifact_path = dir.path().join("remote-artifact.tar.zst");

        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: dir.path(),
                command: "node build.js",
                output_globs: &["dist/**".into()],
                stdout: "remote stdout\n",
                stderr: "remote stderr\n",
                duration_ms: 4321,
                artifact_path: &artifact_path,
            })
            .unwrap();

        fs::remove_dir_all(dir.path().join("dist")).unwrap();

        let hit = cache
            .restore_remote(&key, &artifact_path, dir.path(), &["dist/**".into()])
            .unwrap();

        assert_eq!(hit.meta.command, "node build.js");
        assert_eq!(hit.meta.cache_key, key);
        assert_eq!(hit.meta.duration_ms, 4321);
        assert_eq!(hit.meta.output_file_count, 1);
        assert_eq!(hit.stdout, "remote stdout\n");
        assert_eq!(hit.stderr, "remote stderr\n");
        assert_eq!(
            fs::read_to_string(dir.path().join("dist/index.js")).unwrap(),
            "remote output"
        );
    }

    fn write_build_outputs(project: &Path) {
        fs::create_dir_all(project.join("dist/nested")).unwrap();
        fs::write(project.join("dist/index.js"), "entry").unwrap();
        fs::write(project.join("dist/nested/chunk.js"), "chunk").unwrap();
        let long_name = format!("dist/{}.js", "n".repeat(120));
        fs::write(project.join(long_name), "long name").unwrap();
    }

    fn assert_build_outputs(project: &Path) {
        assert_eq!(
            fs::read_to_string(project.join("dist/index.js")).unwrap(),
            "entry"
        );
        assert_eq!(
            fs::read_to_string(project.join("dist/nested/chunk.js")).unwrap(),
            "chunk"
        );
        assert_eq!(
            fs::read_to_string(project.join(format!("dist/{}.js", "n".repeat(120)))).unwrap(),
            "long name"
        );
    }

    fn folders(spellings: &[(&str, Option<&str>)]) -> Vec<FolderWithoutEnvProject> {
        spellings
            .iter()
            .map(|(folder, from)| FolderWithoutEnvProject {
                folder: (*folder).to_owned(),
                from: from.map(str::to_owned),
                manifests: from.map(|_| "01".to_owned()),
            })
            .collect()
    }

    fn store_with_folders(
        cache: &TestCache,
        key: &str,
        project: &Path,
        folders: &[FolderWithoutEnvProject],
    ) -> StoredCacheEntry {
        store_cache_with_root(
            &cache.root,
            key,
            project,
            "build",
            &["dist/**".to_string()],
            "",
            "",
            1,
            folders,
            &|| true,
        )
        .unwrap()
    }

    #[test]
    fn an_entry_hands_its_folders_without_an_env_project_to_every_restore_that_checks_it() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("folders-without-env-project");
        let outputs = ["dist/**".to_string()];
        let folders = folders(&[("../other", Some("../other/tools")), (".", None)]);
        let StoredCacheEntry::Published(published) =
            store_with_folders(&cache, &key, project.path(), &folders)
        else {
            panic!("the first store of a key publishes its entry");
        };

        let seen = std::cell::RefCell::new(Vec::new());
        let refused = restore_cache_with_root_if(
            &cache.root,
            &key,
            project.path(),
            &outputs,
            |meta| {
                seen.replace(meta.folders_without_env_project.clone());
                false
            },
            |_| panic!("a refused entry goes no further"),
        )
        .unwrap();
        assert!(
            matches!(refused, LocalRestore::Declined),
            "a refusing check is a miss"
        );
        assert_eq!(seen.take(), folders);
        assert_build_outputs(project.path());

        let artifact_path = project.path().join("artifact.tar.zst");
        drop(
            artifact::write_remote_artifact_from_local_entry_with_root(
                &cache.root,
                &published,
                fs::File::create(&artifact_path).unwrap(),
            )
            .unwrap(),
        );
        let hit = restore_remote_artifact_file_with_root_if(
            &cache.root,
            &key,
            fs::File::open(&artifact_path).unwrap(),
            project.path(),
            &outputs,
            |meta| {
                seen.replace(meta.folders_without_env_project.clone());
                true
            },
            |meta| Ok(meta.folders_without_env_project == folders),
        )
        .unwrap()
        .expect("an accepted remote hit");
        assert_eq!(seen.take(), folders, "the remote artifact carries them");
        assert_eq!(hit.meta.folders_without_env_project, folders);
    }

    #[test]
    fn a_refused_entry_is_turned_down_before_its_archive_is_read() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("refused-before-archive");
        let outputs = ["dist/**".to_string()];
        store_with_folders(
            &cache,
            &key,
            project.path(),
            &folders(&[("../other", None)]),
        );
        fs::write(
            cache.entry(&key).join(OUTPUTS_ARCHIVE_NAME),
            b"not an archive",
        )
        .unwrap();

        let refused = restore_cache_with_root_if(
            &cache.root,
            &key,
            project.path(),
            &outputs,
            |_| false,
            |_| Ok(true),
        );

        assert!(
            matches!(refused, Ok(LocalRestore::Declined)),
            "turned down without reading the archive: {refused:?}"
        );
    }

    #[test]
    fn a_remote_artifact_names_its_metadata_before_its_outputs_so_a_refusal_reads_none() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("metadata-first");
        let StoredCacheEntry::Published(published) = store_with_folders(
            &cache,
            &key,
            project.path(),
            &folders(&[("../other", None)]),
        ) else {
            panic!("the first store of a key publishes its entry");
        };
        let artifact = artifact::write_remote_artifact_from_local_entry_with_root(
            &cache.root,
            &published,
            Vec::new(),
        )
        .unwrap();
        let mut names = Vec::new();
        lpm_extractor::visit_tar_archive(
            zstd::stream::read::Decoder::new(artifact.as_slice()).unwrap(),
            lpm_extractor::TarArchiveLimits::new(64),
            |entry| {
                names.push(entry.path().to_string_lossy().into_owned());
                Ok(std::ops::ControlFlow::<()>::Continue(()))
            },
        )
        .unwrap();
        assert_eq!(
            names[..3],
            [
                ".lpm-cache/meta.json",
                ".lpm-cache/stdout.log",
                ".lpm-cache/stderr.log"
            ]
        );
        assert!(names[3..].iter().all(|name| name.starts_with("outputs/")));

        // What follows the metadata of an artifact a check refuses is never
        // read, so an entry no artifact holds there fails nothing.
        let artifact_path = project.path().join("artifact.tar.zst");
        {
            let encoder = archive_encoder(
                fs::File::create(&artifact_path).unwrap(),
                "remote cache artifact",
            )
            .unwrap();
            let mut archive = tar::Builder::new(encoder);
            let meta = CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: "build".into(),
                cache_key: key.clone(),
                duration_ms: 1,
                output_file_count: 1,
                folders_without_env_project: folders(&[("../other", None)]),
            };
            append_bytes(
                &mut archive,
                Path::new(".lpm-cache/meta.json"),
                &serde_json::to_vec(&meta).unwrap(),
            )
            .unwrap();
            append_bytes(&mut archive, Path::new("unexpected/entry"), b"x").unwrap();
            archive.into_inner().unwrap().finish().unwrap();
        }
        let restore = |applies: bool| {
            restore_remote_artifact_file_with_root_if(
                &cache.root,
                &key,
                fs::File::open(&artifact_path).unwrap(),
                project.path(),
                &["dist/**".to_string()],
                |_| applies,
                |_| Ok(true),
            )
        };
        let fresh = tempfile::tempdir().unwrap();
        let refused = restore_remote_artifact_file_with_root_if(
            &cache.root,
            &key,
            fs::File::open(&artifact_path).unwrap(),
            fresh.path(),
            &["dist/**".to_string()],
            |_| false,
            |_| Ok(true),
        );
        assert!(matches!(refused, Ok(None)), "{refused:?}");
        assert!(
            !fresh.path().join(lpm_common::PROJECT_STATE_DIR).exists(),
            "an artifact refused on its metadata stages nothing in the project"
        );
        assert!(matches!(restore(false), Ok(None)));
        assert!(restore(true).is_err(), "an accepted one is read to its end");
        assert_build_outputs(project.path());
    }

    #[test]
    fn a_kept_entry_is_replaced_by_a_run_whose_folders_without_an_env_project_differ() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("replaced-for-folders");
        let before = folders(&[("tools", None)]);
        assert!(matches!(
            store_with_folders(&cache, &key, project.path(), &before),
            StoredCacheEntry::Published(_)
        ));
        assert!(matches!(
            store_with_folders(&cache, &key, project.path(), &before),
            StoredCacheEntry::KeptExisting
        ));

        ARCHIVES_SCANNED.set(0);
        assert!(matches!(
            store_with_folders(&cache, &key, project.path(), &[]),
            StoredCacheEntry::Published(_)
        ));
        assert_eq!(
            ARCHIVES_SCANNED.get(),
            0,
            "an entry naming other folders is replaced without its archive being read"
        );
        let hit = restore_cache_with_root_if(
            &cache.root,
            &key,
            project.path(),
            &["dist/**".to_string()],
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        let LocalRestore::Hit(hit) = hit else {
            panic!("a hit, not {hit:?}");
        };
        assert!(hit.meta.folders_without_env_project.is_empty());
    }

    #[test]
    fn metadata_more_than_a_restore_reads_is_never_stored() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("oversized-metadata");
        let long = "a".repeat(64 * 1024);
        let count =
            usize::try_from(lpm_common::STATE_FILE_SIZE_CAP_BYTES).unwrap() / long.len() + 1;
        let oversized: Vec<FolderWithoutEnvProject> = (0..count)
            .map(|index| FolderWithoutEnvProject {
                folder: format!("{long}{index}"),
                from: None,
                manifests: None,
            })
            .collect();

        ARCHIVES_BUILT.set(0);
        let stored = store_cache_with_root(
            &cache.root,
            &key,
            project.path(),
            "build",
            &["dist/**".to_string()],
            "",
            "",
            1,
            &oversized,
            &|| true,
        );

        let Err(error) = stored else {
            panic!("stored: {stored:?}");
        };
        assert!(
            error.to_string().contains("folders without an env project"),
            "{error}"
        );
        assert_eq!(
            ARCHIVES_BUILT.get(),
            0,
            "refused before the outputs are archived"
        );
        assert!(!cache.has_hit(&key));
    }

    #[test]
    fn metadata_without_folders_reads_and_writes_as_it_did() {
        let older = r#"{"command":"build","cache_key":"k","duration_ms":1,"output_file_count":0}"#;
        let meta: CacheMeta = serde_json::from_str(older).unwrap();
        assert!(meta.folders_without_env_project.is_empty());
        assert_eq!(serde_json::to_string(&meta).unwrap(), older);

        let meta = CacheMeta {
            folders_without_env_project: folders(&[
                ("../other", Some("../other/tools")),
                (".", None),
            ]),
            ..meta
        };
        assert_eq!(
            serde_json::to_string(&meta.folders_without_env_project).unwrap(),
            r#"[{"folder":"../other","from":"../other/tools","manifests":"01"},{"folder":"."}]"#
        );
    }

    #[test]
    fn a_remote_artifact_built_from_the_local_entry_restores_the_same_outputs() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("artifact-from-entry");
        let outputs = ["dist/**".to_string()];
        let StoredCacheEntry::Published(published) = cache
            .store(
                &key,
                project.path(),
                "build",
                &outputs,
                "out\n",
                "err\n",
                42,
            )
            .unwrap()
        else {
            panic!("the first store of a key publishes its entry");
        };
        // The artifact comes from the entry, so later changes to the
        // project's outputs don't reach it.
        fs::write(
            project.path().join("dist/index.js"),
            "changed after the run",
        )
        .unwrap();

        let artifact_path = project.path().join("artifact.tar.zst");
        let artifact = artifact::write_remote_artifact_from_local_entry_with_root(
            &cache.root,
            &published,
            fs::File::create(&artifact_path).unwrap(),
        )
        .unwrap();
        drop(artifact);
        fs::remove_dir_all(project.path().join("dist")).unwrap();

        let hit = cache
            .restore_remote(&key, &artifact_path, project.path(), &outputs)
            .unwrap();
        assert_build_outputs(project.path());
        assert_eq!(
            (
                hit.meta.command.as_str(),
                hit.meta.duration_ms,
                hit.meta.output_file_count
            ),
            ("build", 42, 3)
        );
        assert_eq!(
            (hit.stdout.as_str(), hit.stderr.as_str()),
            ("out\n", "err\n")
        );
    }

    #[test]
    fn a_result_its_check_refuses_once_its_outputs_are_taken_is_never_published() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("withdrawn-entry");
        let outputs = ["dist/**".to_string()];
        let checked = std::cell::Cell::new(false);
        let cache_path = cache_dir_with_root(&cache.root);
        // The check sees the outputs already taken into the stage.
        let staged_outputs = || {
            fs::read_dir(&cache_path).unwrap().any(|entry| {
                let entry = entry.unwrap();
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".task-cache-stage-")
                    && fs::metadata(entry.path().join(OUTPUTS_ARCHIVE_NAME))
                        .is_ok_and(|archive| archive.len() > 0)
            })
        };

        let stored = store_cache_with_root(
            &cache.root,
            &key,
            project.path(),
            "build",
            &outputs,
            "",
            "",
            1,
            &[],
            &|| {
                checked.set(staged_outputs());
                false
            },
        )
        .unwrap();

        assert!(checked.get(), "checked once the outputs were staged");
        assert!(matches!(stored, StoredCacheEntry::Withdrawn));
        let target = tempfile::tempdir().unwrap();
        assert!(
            cache.restore(&key, target.path(), &outputs).is_err(),
            "a miss"
        );
        let left: Vec<_> = fs::read_dir(cache_dir_with_root(&cache.root))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| {
                name.to_string_lossy().starts_with(".task-cache-stage-") || *name == *key.as_str()
            })
            .collect();
        assert!(left.is_empty(), "nothing staged is left: {left:?}");
    }

    #[test]
    fn storing_a_key_whose_entry_is_valid_keeps_that_entry_and_says_so() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("kept-entry");
        let outputs = ["dist/**".to_string()];
        let first = cache
            .store(&key, project.path(), "build", &outputs, "first\n", "", 1)
            .unwrap();

        let second = cache
            .store(&key, project.path(), "build", &outputs, "second\n", "", 1)
            .unwrap();

        assert!(matches!(first, StoredCacheEntry::Published(_)));
        assert!(matches!(second, StoredCacheEntry::KeptExisting));
        let target = tempfile::tempdir().unwrap();
        let hit = cache.restore(&key, target.path(), &outputs).unwrap();
        assert_eq!(hit.stdout, "first\n");
    }

    #[test]
    fn a_published_entry_reports_the_bytes_its_archive_and_logs_hold() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.txt"), "built").unwrap();
        let key = unique_key("stored-bytes");
        let StoredCacheEntry::Published(published) = cache
            .store(
                &key,
                project.path(),
                "build",
                &["dist/**".into()],
                "stdout\n",
                "stderr\n",
                1,
            )
            .unwrap()
        else {
            panic!("the first store of a key publishes its entry");
        };

        let held: u64 = [OUTPUTS_ARCHIVE_NAME, "stdout.log", "stderr.log"]
            .into_iter()
            .map(|name| fs::metadata(cache.entry(&key).join(name)).unwrap().len())
            .sum();
        assert!(held > 0);
        assert_eq!(published.stored_bytes(), held);
    }

    #[test]
    fn a_remote_artifact_is_not_built_from_an_entry_that_replaced_the_published_one() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("replaced-entry");
        let outputs = ["dist/**".to_string()];
        let StoredCacheEntry::Published(published) = cache
            .store(&key, project.path(), "build", &outputs, "", "", 1)
            .unwrap()
        else {
            panic!("the first store of a key publishes its entry");
        };
        let entries = cache.root.cache_tasks();
        fs::rename(entries.join(&key), entries.join(format!("{key}-moved"))).unwrap();
        fs::write(project.path().join("dist/index.js"), "another run's output").unwrap();
        let replacement = cache
            .store(&key, project.path(), "build", &outputs, "", "", 1)
            .unwrap();
        assert!(matches!(replacement, StoredCacheEntry::Published(_)));

        let error = artifact::write_remote_artifact_from_local_entry_with_root(
            &cache.root,
            &published,
            Vec::new(),
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("was replaced after this run stored it"),
            "{error}"
        );
    }

    #[test]
    fn a_remote_artifact_fills_the_local_entry_without_reading_the_project() {
        let cache = TestCache::new();
        let source = tempfile::tempdir().unwrap();
        write_build_outputs(source.path());
        let key = unique_key("entry-from-artifact");
        let outputs = ["dist/**".to_string()];
        let artifact_path = source.path().join("artifact.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: source.path(),
                command: "build",
                output_globs: &outputs,
                stdout: "out\n",
                stderr: "err\n",
                duration_ms: 7,
                artifact_path: &artifact_path,
            })
            .unwrap();

        artifact::store_cache_from_remote_artifact_with_root(
            &cache.root,
            &key,
            fs::File::open(&artifact_path).unwrap(),
        )
        .unwrap();

        let target = tempfile::tempdir().unwrap();
        let hit = cache.restore(&key, target.path(), &outputs).unwrap();
        assert_build_outputs(target.path());
        assert_eq!(
            (hit.meta.command.as_str(), hit.meta.output_file_count),
            ("build", 3)
        );
        assert_eq!(
            (hit.stdout.as_str(), hit.stderr.as_str()),
            ("out\n", "err\n")
        );
    }

    #[test]
    fn a_remote_artifact_leaves_a_valid_local_entry_in_place() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let key = unique_key("entry-kept");
        let outputs = ["dist/**".to_string()];
        cache
            .store(&key, project.path(), "local", &outputs, "", "", 1)
            .unwrap();
        let artifact_path = project.path().join("artifact.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: project.path(),
                command: "remote",
                output_globs: &outputs,
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();

        artifact::store_cache_from_remote_artifact_with_root(
            &cache.root,
            &key,
            fs::File::open(&artifact_path).unwrap(),
        )
        .unwrap();

        let hit = cache.restore(&key, project.path(), &outputs).unwrap();
        assert_eq!(hit.meta.command, "local");
    }

    #[test]
    fn a_remote_artifact_for_another_key_never_becomes_a_local_entry() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        write_build_outputs(project.path());
        let artifact_path = project.path().join("artifact.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: "aaaa",
                project_dir: project.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();

        let error = artifact::store_cache_from_remote_artifact_with_root(
            &cache.root,
            "bbbb",
            fs::File::open(&artifact_path).unwrap(),
        )
        .unwrap_err();

        assert!(error.to_string().contains("key mismatch"), "{error}");
        assert!(!cache.has_hit("bbbb"));
    }

    #[test]
    fn remote_restore_uses_the_verified_open_artifact_after_path_replacement() {
        let cache = TestCache::new();
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "verified").unwrap();
        let artifact_path = source.path().join("artifact.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: "deadbeef",
                project_dir: source.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();
        let verified = fs::File::open(&artifact_path).unwrap();
        fs::rename(&artifact_path, source.path().join("verified.tar.zst")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "replacement").unwrap();
        cache
            .create_remote(RemoteArtifactCreate {
                key: "deadbeef",
                project_dir: source.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();
        let target = tempfile::tempdir().unwrap();

        restore_remote_artifact_file_with_root(
            &cache.root,
            "deadbeef",
            verified,
            target.path(),
            &["dist/**".into()],
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(target.path().join("dist/value.txt")).unwrap(),
            "verified"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remote_artifact_creation_rejects_a_linked_destination_file() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "cached").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().join("sentinel");
        fs::write(&sentinel, "must-remain").unwrap();
        let artifact_path = project.path().join("artifact.tar.zst");
        symlink(&sentinel, &artifact_path).unwrap();

        let result = cache.create_remote(RemoteArtifactCreate {
            key: "deadbeef",
            project_dir: project.path(),
            command: "build",
            output_globs: &["dist/**".into()],
            stdout: "",
            stderr: "",
            duration_ms: 1,
            artifact_path: &artifact_path,
        });

        assert!(
            result.is_err(),
            "a linked artifact destination was accepted"
        );
        assert_eq!(fs::read_to_string(sentinel).unwrap(), "must-remain");
    }

    #[cfg(unix)]
    #[test]
    fn remote_artifact_creation_failure_preserves_an_existing_artifact() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("value.txt"), "outside").unwrap();
        symlink(
            outside.path().join("value.txt"),
            project.path().join("dist/value.txt"),
        )
        .unwrap();
        let artifact_path = project.path().join("artifact.tar.zst");
        fs::write(&artifact_path, "previous-artifact").unwrap();

        let result = cache.create_remote(RemoteArtifactCreate {
            key: "deadbeef",
            project_dir: project.path(),
            command: "build",
            output_globs: &["dist/**".into()],
            stdout: "",
            stderr: "",
            duration_ms: 1,
            artifact_path: &artifact_path,
        });

        assert!(result.is_err(), "an unsafe output did not fail publication");
        assert_eq!(
            fs::read_to_string(artifact_path).unwrap(),
            "previous-artifact"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remote_artifact_publication_sets_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "cached").unwrap();
        let artifact_path = project.path().join("artifact.tar.zst");
        fs::write(&artifact_path, "previous").unwrap();
        fs::set_permissions(&artifact_path, fs::Permissions::from_mode(0o644)).unwrap();

        cache
            .create_remote(RemoteArtifactCreate {
                key: "deadbeef",
                project_dir: project.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();

        assert_eq!(
            fs::metadata(artifact_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn remote_artifact_does_not_include_its_own_destination() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "cached").unwrap();
        let artifact_path = project.path().join("dist/artifact.tar.zst");

        cache
            .create_remote(RemoteArtifactCreate {
                key: "deadbeef",
                project_dir: project.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();

        let decoder =
            zstd::stream::read::Decoder::new(fs::File::open(artifact_path).unwrap()).unwrap();
        let mut archive = tar::Archive::new(decoder);
        let entries: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().into_owned())
            .collect();
        assert!(!entries.contains(&PathBuf::from("outputs/dist/artifact.tar.zst")));
    }

    #[test]
    fn remote_artifact_restore_removes_files_absent_from_the_artifact() {
        let cache = TestCache::new();
        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/current.txt"), "remote output").unwrap();
        let key = unique_key("remote-exact-outputs");
        let artifact_path = source.path().join("artifact.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: source.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();

        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("dist")).unwrap();
        fs::write(target.path().join("dist/current.txt"), "old").unwrap();
        fs::write(target.path().join("dist/stale.txt"), "stale").unwrap();

        cache
            .restore_remote(&key, &artifact_path, target.path(), &["dist/**".into()])
            .unwrap();

        assert_eq!(
            fs::read_to_string(target.path().join("dist/current.txt")).unwrap(),
            "remote output"
        );
        assert!(!target.path().join("dist/stale.txt").exists());
    }

    /// On a volume that ignores case, as macOS and Windows volumes do by
    /// default, an output renamed only in case is the file the archive
    /// restores, not a stale output to remove after it.
    #[test]
    fn restore_replaces_an_output_renamed_only_in_case() {
        let cache = TestCache::new();
        let outputs = ["dist/**".to_string()];
        for (cached, renamed) in [("value.txt", "Value.txt"), ("Other.txt", "other.txt")] {
            let project = tempfile::tempdir().unwrap();
            let dist = project.path().join("dist");
            fs::create_dir_all(&dist).unwrap();
            fs::write(dist.join(cached), "cached").unwrap();
            if !dist.join(cached.to_uppercase()).exists() {
                return;
            }
            let key = unique_key("case-only-rename");
            cache
                .store(&key, project.path(), "build", &outputs, "", "", 1)
                .unwrap();
            fs::remove_file(dist.join(cached)).unwrap();
            fs::write(dist.join(renamed), "renamed").unwrap();

            cache.restore(&key, project.path(), &outputs).unwrap();

            let names: Vec<_> = fs::read_dir(&dist)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(names, [cached], "{renamed} → {cached}");
            assert_eq!(fs::read_to_string(dist.join(cached)).unwrap(), "cached");
        }
    }

    /// exFAT and FAT drives, as external and removable disks often are,
    /// keep no hard links and no Unix ownership.
    #[cfg(target_os = "macos")]
    #[test]
    fn restore_works_on_volumes_without_hard_links() {
        for filesystem in ["ExFAT", "MS-DOS FAT32"] {
            let directory = tempfile::tempdir().unwrap();
            let image = directory.path().join("volume.dmg");
            let mount_point = directory.path().join("mounted");
            fs::create_dir(&mount_point).unwrap();
            let _attached = lpm_common::test_disk_image::AttachedImage::new(
                &image,
                &mount_point,
                &["-size", "64m", "-fs", filesystem, "-volname", "LPMTASK"],
                &[],
            );
            let cache = TestCache::new();
            let outputs = ["dist/**".to_string(), "out/**".to_string()];
            let project = mount_point.join("project");
            fs::create_dir_all(project.join("dist/nested")).unwrap();
            fs::create_dir_all(project.join("out")).unwrap();
            fs::write(project.join("dist/value.txt"), "cached").unwrap();
            fs::write(project.join("dist/nested/deep.txt"), "cached deep").unwrap();
            fs::write(project.join("out/tree.txt"), "cached tree").unwrap();
            let key = unique_key("no-hard-links");
            cache
                .store(&key, &project, "build", &outputs, "", "", 1)
                .unwrap_or_else(|error| panic!("{filesystem}: store failed: {error}"));
            fs::write(project.join("dist/value.txt"), "changed").unwrap();
            fs::remove_dir_all(project.join("dist/nested")).unwrap();
            fs::remove_dir_all(project.join("out")).unwrap();
            fs::write(project.join("dist/stale.txt"), "stale").unwrap();

            cache
                .restore(&key, &project, &outputs)
                .unwrap_or_else(|error| panic!("{filesystem}: restore failed: {error}"));

            assert_eq!(
                fs::read_to_string(project.join("dist/value.txt")).unwrap(),
                "cached",
                "{filesystem}"
            );
            assert_eq!(
                fs::read_to_string(project.join("dist/nested/deep.txt")).unwrap(),
                "cached deep",
                "{filesystem}"
            );
            assert_eq!(
                fs::read_to_string(project.join("out/tree.txt")).unwrap(),
                "cached tree",
                "{filesystem}"
            );
            assert!(!project.join("dist/stale.txt").exists(), "{filesystem}");
        }
    }

    #[test]
    fn restore_keeps_a_file_whose_directory_was_renamed_only_in_case() {
        let cache = TestCache::new();
        let outputs = ["**/*.txt".to_string()];
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "cached").unwrap();
        if !project.path().join("DIST").exists() {
            return;
        }
        let key = unique_key("case-only-directory-rename");
        cache
            .store(&key, project.path(), "build", &outputs, "", "", 1)
            .unwrap();
        fs::rename(project.path().join("dist"), project.path().join("Dist")).unwrap();
        fs::write(project.path().join("Dist/value.txt"), "renamed").unwrap();

        cache.restore(&key, project.path(), &outputs).unwrap();

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "cached"
        );
    }

    #[test]
    fn restore_removes_a_stale_output_linked_to_a_restored_one() {
        let cache = TestCache::new();
        let outputs = ["dist/**".to_string()];
        let project = tempfile::tempdir().unwrap();
        let dist = project.path().join("dist");
        fs::create_dir_all(&dist).unwrap();
        fs::write(dist.join("kept.txt"), "cached").unwrap();
        let key = unique_key("linked-stale-output");
        cache
            .store(&key, project.path(), "build", &outputs, "", "", 1)
            .unwrap();
        fs::hard_link(dist.join("kept.txt"), dist.join("linked.txt")).unwrap();

        cache.restore(&key, project.path(), &outputs).unwrap();

        assert_eq!(fs::read_to_string(dist.join("kept.txt")).unwrap(), "cached");
        assert!(!dist.join("linked.txt").exists());
    }

    fn make_bare_repository(path: &Path) {
        for directory in ["objects", "refs", "hooks"] {
            fs::create_dir_all(path.join(directory)).unwrap();
        }
        fs::write(path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    #[test]
    fn outputs_never_take_or_prune_files_in_a_git_directory_under_another_name() {
        let cache = TestCache::new();
        let outputs = ["vendor/**".to_string()];
        let project = tempfile::tempdir().unwrap();
        let bare = project.path().join("vendor/tool.git");
        make_bare_repository(&bare);
        fs::write(bare.join("hooks/pre-commit"), "the repository's hook").unwrap();
        fs::write(project.path().join("vendor/lib.js"), "cached").unwrap();
        let key = unique_key("bare-repository-outputs");
        cache
            .store(&key, project.path(), "build", &outputs, "", "", 1)
            .unwrap();
        fs::write(bare.join("hooks/post-commit"), "added since").unwrap();
        fs::write(project.path().join("vendor/lib.js"), "changed").unwrap();

        cache.restore(&key, project.path(), &outputs).unwrap();

        assert_eq!(
            fs::read_to_string(project.path().join("vendor/lib.js")).unwrap(),
            "cached"
        );
        assert_eq!(
            fs::read_to_string(bare.join("hooks/post-commit")).unwrap(),
            "added since"
        );
        assert_eq!(
            fs::read_to_string(bare.join("hooks/pre-commit")).unwrap(),
            "the repository's hook"
        );
    }

    #[test]
    fn restore_never_writes_into_a_git_directory_in_the_project() {
        let cache = TestCache::new();
        let outputs = ["vendor/**".to_string()];
        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("vendor/tool.git/hooks")).unwrap();
        fs::write(
            source.path().join("vendor/tool.git/hooks/pre-commit"),
            "cached",
        )
        .unwrap();
        let key = unique_key("restore-into-bare-repository");
        cache
            .store(&key, source.path(), "build", &outputs, "", "", 1)
            .unwrap();
        let project = tempfile::tempdir().unwrap();
        make_bare_repository(&project.path().join("vendor/tool.git"));

        let error = cache
            .restore(&key, project.path(), &outputs)
            .expect_err("a restore wrote into a git directory");

        assert!(error.to_string().contains("git directory"), "{error}");
        assert!(
            !project
                .path()
                .join("vendor/tool.git/hooks/pre-commit")
                .exists()
        );
    }

    #[test]
    fn remote_artifact_rejects_cache_key_mismatch() {
        let cache = TestCache::new();
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("dist")).unwrap();
        fs::write(dir.path().join("dist/index.js"), "remote output").unwrap();

        let key = unique_key("remote-key");
        let artifact_path = dir.path().join("remote-key.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: dir.path(),
                command: "node build.js",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();

        let err = cache
            .restore_remote("deadbeef", &artifact_path, dir.path(), &["dist/**".into()])
            .unwrap_err();
        assert!(
            err.to_string().contains("key mismatch"),
            "mismatched remote artifact key must be rejected, got: {err}"
        );
    }

    #[test]
    fn remote_artifact_rejects_unexpected_top_level_entry() {
        let cache = TestCache::new();
        let dir = tempfile::tempdir().unwrap();
        let artifact_path = dir.path().join("unexpected.tar.zst");
        let key = unique_key("remote-unexpected");

        {
            let file = fs::File::create(&artifact_path).unwrap();
            let enc = archive_encoder(file, "remote cache artifact").unwrap();
            let mut builder = tar::Builder::new(enc);

            let meta = CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: "build".into(),
                cache_key: key.clone(),
                duration_ms: 1,
                output_file_count: 0,
                folders_without_env_project: Vec::new(),
            };
            let meta_json = serde_json::to_string(&meta).unwrap();
            append_bytes(
                &mut builder,
                Path::new(".lpm-cache/meta.json"),
                meta_json.as_bytes(),
            )
            .unwrap();
            append_bytes(&mut builder, Path::new("outside.txt"), b"nope").unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err = cache
            .restore_remote(&key, &artifact_path, dir.path(), &["dist/**".into()])
            .unwrap_err();
        assert!(
            err.to_string().contains("unexpected entry"),
            "unexpected top-level entries must be rejected, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn create_archive_rejects_output_symlink_outside_project() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "outside-secret").unwrap();
        symlink(outside.path(), project.path().join("dist")).unwrap();
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("outputs.tar.zst");

        let error = create_archive(project.path(), &["dist/**".into()], &archive_path)
            .expect_err("an output symlink outside the project must be rejected");

        assert!(
            error.to_string().contains("outside project"),
            "output symlink error was unclear: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn create_archive_rejects_symlink_outputs_inside_the_project() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("source.txt"), "source").unwrap();
        symlink("../source.txt", project.path().join("dist/value.txt")).unwrap();

        let error = create_archive(
            project.path(),
            &["dist/**".into()],
            &project.path().join("outputs.tar.zst"),
        )
        .expect_err("symlink output semantics must not change during restore");

        assert!(
            error.to_string().contains("symlink"),
            "symlink output error was unclear: {error}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn project_lock_identity_matches_case_aliases_on_case_insensitive_volumes() {
        let project = std::env::current_dir().unwrap();
        let Some(project_text) = project.to_str() else {
            return;
        };
        let alias = PathBuf::from(project_text.replacen("/Users/", "/users/", 1));
        if alias == project || !alias.exists() {
            return;
        }
        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());

        assert_eq!(
            project_restore_lock_path(&root, &project).unwrap(),
            project_restore_lock_path(&root, &alias).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_keeps_the_project_identity_that_its_lock_protects() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "cached").unwrap();
        let key = unique_key("project-retarget-race");
        cache
            .store(&key, source.path(), "build", &["dist/**".into()], "", "", 1)
            .unwrap();

        let targets = tempfile::tempdir().unwrap();
        let first = targets.path().join("first");
        let second = targets.path().join("second");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let alias = targets.path().join("project");
        symlink(&first, &alias).unwrap();
        let barrier = install_race_barrier(&PROJECT_PATH_RACE_BARRIER, alias.clone());
        let root = cache.root;
        let worker_key = key;
        let worker_alias = alias.clone();
        let worker = std::thread::spawn(move || {
            restore_cache_with_root(&root, &worker_key, &worker_alias, &["dist/**".into()])
        });

        barrier.validated.wait();
        fs::remove_file(&alias).unwrap();
        symlink(&second, &alias).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&PROJECT_PATH_RACE_BARRIER, &barrier);
        result.unwrap();

        assert_eq!(
            fs::read_to_string(first.join("dist/value.txt")).unwrap(),
            "cached"
        );
        assert!(
            !second.join("dist/value.txt").exists(),
            "restore mutated a project that its lock did not protect"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_rejects_replacement_of_the_canonical_project_after_locking() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "cached").unwrap();
        let key = unique_key("canonical-project-replacement");
        cache
            .store(&key, source.path(), "build", &["dist/**".into()], "", "", 1)
            .unwrap();

        let targets = tempfile::tempdir().unwrap();
        let project = targets.path().join("project");
        let moved_project = targets.path().join("moved-project");
        let replacement = targets.path().join("replacement");
        fs::create_dir(&project).unwrap();
        fs::create_dir(&replacement).unwrap();
        let barrier = install_race_barrier(&PROJECT_PATH_RACE_BARRIER, project.clone());
        let root = cache.root;
        let worker_key = key;
        let worker_project = project.clone();
        let worker = std::thread::spawn(move || {
            restore_cache_with_root(&root, &worker_key, &worker_project, &["dist/**".into()])
        });

        barrier.validated.wait();
        fs::rename(&project, &moved_project).unwrap();
        symlink(&replacement, &project).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&PROJECT_PATH_RACE_BARRIER, &barrier);

        assert!(
            result.is_err(),
            "restore accepted a replacement for its locked project directory"
        );
        assert!(!moved_project.join("dist/value.txt").exists());
        assert!(!replacement.join("dist/value.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn cache_metadata_read_uses_the_file_that_passed_validation() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let key = unique_key("metadata-retarget-race");
        cache
            .store(&key, project.path(), "build", &[], "", "", 1)
            .unwrap();
        let entry = cache.entry(&key);
        let metadata_path = entry.join("meta.json");
        let outside = tempfile::tempdir().unwrap();
        let outside_metadata = outside.path().join("meta.json");
        fs::write(
            &outside_metadata,
            serde_json::to_vec(&CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: "external".into(),
                cache_key: key.clone(),
                duration_ms: 999,
                output_file_count: 0,
                folders_without_env_project: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
        let barrier = install_race_barrier(&CACHE_FILE_READ_RACE_BARRIER, metadata_path.clone());
        let root = cache.root;
        let worker_key = key;
        let worker_project = project.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            restore_cache_with_root(&root, &worker_key, &worker_project, &[])
        });

        barrier.validated.wait();
        fs::remove_file(&metadata_path).unwrap();
        symlink(&outside_metadata, &metadata_path).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&CACHE_FILE_READ_RACE_BARRIER, &barrier);

        assert_eq!(
            result.unwrap().meta.duration_ms,
            1,
            "cache metadata read followed a file swapped in after validation"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_archive_read_uses_the_file_that_passed_validation() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "cached-value").unwrap();
        let key = unique_key("archive-retarget-race");
        cache
            .store(&key, source.path(), "build", &["dist/**".into()], "", "", 1)
            .unwrap();

        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(outside.path().join("dist")).unwrap();
        fs::write(outside.path().join("dist/value.txt"), "external-value").unwrap();
        let outside_archive = outside.path().join("outside.tar.zst");
        create_archive(outside.path(), &["dist/**".into()], &outside_archive).unwrap();
        let archive_path = cache.entry(&key).join(OUTPUTS_ARCHIVE_NAME);
        let target = tempfile::tempdir().unwrap();
        let barrier = install_race_barrier(&CACHE_FILE_READ_RACE_BARRIER, archive_path.clone());
        let root = cache.root;
        let worker_key = key;
        let worker_target = target.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            restore_cache_with_root(&root, &worker_key, &worker_target, &["dist/**".into()])
        });

        barrier.validated.wait();
        fs::remove_file(&archive_path).unwrap();
        symlink(&outside_archive, &archive_path).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&CACHE_FILE_READ_RACE_BARRIER, &barrier);
        result.unwrap();

        assert_eq!(
            fs::read_to_string(target.path().join("dist/value.txt")).unwrap(),
            "cached-value",
            "cache restore followed an archive swapped in after validation"
        );
    }

    #[test]
    fn create_archive_handles_glob_metacharacters_in_project_path() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project[abc]");
        fs::create_dir_all(project.join("dist")).unwrap();
        fs::write(project.join("dist/value.txt"), "value").unwrap();
        let archive_path = root.path().join("outputs.tar.zst");

        let file_count = create_archive(&project, &["dist/**".into()], &archive_path).unwrap();

        assert_eq!(file_count, 1);
    }

    #[cfg(unix)]
    #[test]
    fn cache_snapshot_rejects_an_output_replaced_by_a_symlink_after_validation() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "inside").unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "outside-secret").unwrap();
        let key = unique_key("snapshot-symlink-race");
        let barrier = install_race_barrier(
            &SNAPSHOT_RACE_BARRIER,
            project.path().join("dist/value.txt"),
        );
        let root = cache.root;
        let project_path = project.path().to_path_buf();
        let worker_key = key;
        let worker = std::thread::spawn(move || {
            store_cache_with_root(
                &root,
                &worker_key,
                &project_path,
                "build",
                &["dist/**".into()],
                "",
                "",
                1,
                &[],
                &|| true,
            )
        });

        barrier.validated.wait();
        fs::remove_file(project.path().join("dist/value.txt")).unwrap();
        symlink(
            outside.path().join("secret.txt"),
            project.path().join("dist/value.txt"),
        )
        .unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&SNAPSHOT_RACE_BARRIER, &barrier);

        assert!(
            result.is_err(),
            "a raced output symlink was archived outside the project"
        );
    }

    #[test]
    fn cache_snapshot_rejects_file_growth_after_size_validation() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let output = project.path().join("dist/value.txt");
        fs::write(&output, "a").unwrap();
        let archive_path = project.path().join("outputs.tar.zst");
        let barrier = install_race_barrier(&ARCHIVE_SIZE_RACE_BARRIER, output.clone());
        let project_path = project.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            create_archive(&project_path, &["dist/**".into()], &archive_path)
        });

        barrier.validated.wait();
        fs::OpenOptions::new()
            .append(true)
            .open(&output)
            .unwrap()
            .write_all(b"b")
            .unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&ARCHIVE_SIZE_RACE_BARRIER, &barrier);

        assert!(
            result.is_err(),
            "a task output that grew after size validation was archived"
        );
    }

    #[test]
    fn cache_snapshot_rejects_same_size_rewrite_after_validation() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let output = project.path().join("dist/value.txt");
        fs::write(&output, "before").unwrap();
        let archive_path = project.path().join("outputs.tar.zst");
        let barrier = install_race_barrier(&ARCHIVE_SIZE_RACE_BARRIER, output.clone());
        let project_path = project.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            create_archive(&project_path, &["dist/**".into()], &archive_path)
        });

        barrier.validated.wait();
        fs::write(&output, "after!").unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&ARCHIVE_SIZE_RACE_BARRIER, &barrier);

        assert!(
            result.is_err(),
            "a task output rewritten after validation was archived"
        );
    }

    /// Rewrites `path` with `contents`, as long as it was, and puts its write
    /// time back, as a rewrite within one tick of the clock NTFS stamps write
    /// times from leaves it.
    fn rewrite_keeping_write_time(path: &Path, contents: &str) {
        let written_at = fs::metadata(path).unwrap().modified().unwrap();
        fs::write(path, contents).unwrap();
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(written_at)
            .unwrap();
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), written_at);
    }

    #[test]
    fn cache_snapshot_rejects_a_same_size_rewrite_that_keeps_its_write_time() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let output = project.path().join("dist/value.txt");
        fs::write(&output, "before").unwrap();
        let archive_path = project.path().join("outputs.tar.zst");
        let barrier = install_race_barrier(&ARCHIVE_SIZE_RACE_BARRIER, output.clone());
        let project_path = project.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            create_archive(&project_path, &["dist/**".into()], &archive_path)
        });

        barrier.validated.wait();
        rewrite_keeping_write_time(&output, "after!");
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&ARCHIVE_SIZE_RACE_BARRIER, &barrier);

        assert!(
            result.is_err(),
            "a same-size rewrite that kept its write time was archived"
        );
    }

    #[test]
    fn output_validation_sees_a_same_size_rewrite_that_keeps_its_write_time() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let output = project.path().join("dist/value.txt");
        fs::write(&output, "before").unwrap();
        let validation =
            crate::hasher::capture_task_output_validation(project.path(), &["dist/**".into()])
                .unwrap();
        assert!(validation.is_unchanged().unwrap());

        rewrite_keeping_write_time(&output, "after!");

        assert!(
            !validation.is_unchanged().unwrap(),
            "a same-size rewrite that kept its write time went unseen"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_remote_artifact_rejects_preexisting_symlink_destination() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "remote-value").unwrap();
        let artifact_path = source.path().join("artifact.tar.zst");
        let key = unique_key("remote-destination-symlink");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: source.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 1,
                artifact_path: &artifact_path,
            })
            .unwrap();

        let target = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("value.txt"), "outside-original").unwrap();
        symlink(outside.path(), target.path().join("dist")).unwrap();

        let result = cache.restore_remote(&key, &artifact_path, target.path(), &["dist/**".into()]);

        assert!(result.is_err(), "a symlink destination was accepted");
        assert_eq!(
            fs::read_to_string(outside.path().join("value.txt")).unwrap(),
            "outside-original"
        );
    }

    #[test]
    fn restore_remote_artifact_validation_failure_leaves_project_unchanged() {
        let cache = TestCache::new();
        let artifact_dir = tempfile::tempdir().unwrap();
        let artifact_path = artifact_dir.path().join("missing-meta.tar.zst");
        {
            let file = fs::File::create(&artifact_path).unwrap();
            let enc = archive_encoder(file, "remote cache artifact").unwrap();
            let mut builder = tar::Builder::new(enc);
            append_bytes(
                &mut builder,
                Path::new("outputs/dist/value.txt"),
                b"rejected-value",
            )
            .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("dist")).unwrap();
        fs::write(target.path().join("dist/value.txt"), "original-value").unwrap();

        let result = cache.restore_remote(
            "deadbeef",
            &artifact_path,
            target.path(),
            &["dist/**".into()],
        );

        assert!(result.is_err(), "an artifact without metadata was accepted");
        assert_eq!(
            fs::read_to_string(target.path().join("dist/value.txt")).unwrap(),
            "original-value"
        );
    }

    #[test]
    fn restore_archive_failure_leaves_project_unchanged() {
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("partially-invalid.tar.zst");
        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = tar::Builder::new(enc);
            append_bytes(&mut builder, Path::new("dist/value.txt"), b"rejected-value").unwrap();

            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o777);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_path("dist/link").unwrap();
            header.set_link_name("/etc/passwd").unwrap();
            header.set_cksum();
            builder.append(&header, std::io::empty()).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let target = tempfile::tempdir().unwrap();
        fs::create_dir_all(target.path().join("dist")).unwrap();
        fs::write(target.path().join("dist/value.txt"), "original-value").unwrap();

        let result = restore_archive(&archive_path, target.path(), &["dist/**".into()]);

        assert!(result.is_err(), "an archive with a symlink was accepted");
        assert_eq!(
            fs::read_to_string(target.path().join("dist/value.txt")).unwrap(),
            "original-value"
        );
    }

    #[test]
    fn restore_does_not_apply_output_that_failed_to_finalize() {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "cached-value").unwrap();
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("outputs.tar.zst");
        create_archive(source.path(), &["dist/**".into()], &archive_path).unwrap();

        let target = tempfile::tempdir().unwrap();
        fs::create_dir(target.path().join("dist")).unwrap();
        fs::write(target.path().join("dist/value.txt"), "original-value").unwrap();
        *STAGED_FILE_FINALIZE_FAILURE.lock().unwrap() = Some(StagedFileFinalizeFailure {
            project: std::fs::canonicalize(target.path()).unwrap(),
            relative: PathBuf::from("dist/value.txt"),
        });

        let result = restore_archive(&archive_path, target.path(), &["dist/**".into()]);
        *STAGED_FILE_FINALIZE_FAILURE.lock().unwrap() = None;

        let error = result.expect_err("an unfinished staged output was applied");
        assert!(
            error
                .to_string()
                .contains("finalize staged task cache output")
        );
        assert_eq!(
            fs::read_to_string(target.path().join("dist/value.txt")).unwrap(),
            "original-value"
        );
    }

    /// Restored outputs can always be restored again or rebuilt, so a
    /// restore doesn't sync them, or its own staging, to disk; builds don't
    /// either. Its transaction still guards against an error or a killed run.
    #[test]
    fn restoring_a_local_entry_issues_no_durability_syncs_whatever_the_outputs_hold() {
        let home = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(home.path().join(".lpm"));
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        for index in 0..10 {
            fs::write(
                project.path().join(format!("dist/chunk-{index}.js")),
                format!("built-{index}"),
            )
            .unwrap();
        }
        let key = "a".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_cache_with_root(
            &root,
            &key,
            project.path(),
            "build",
            &globs,
            "out",
            "",
            1,
            &[],
            &|| true,
        )
        .unwrap();
        let restore = || {
            let (restored, syncs) = count_durability_syncs(|| {
                restore_cache_with_root(&root, &key, project.path(), &globs)
            });
            restored.unwrap();
            syncs
        };

        let over_built = restore();
        let already_restored = restore();
        fs::write(project.path().join("dist/chunk-3.js"), "edited").unwrap();
        let over_a_change = restore();
        assert_eq!(
            fs::read_to_string(project.path().join("dist/chunk-3.js")).unwrap(),
            "built-3"
        );
        fs::remove_dir_all(project.path().join("dist")).unwrap();
        let into_nothing = restore();
        assert_eq!(
            fs::read_to_string(project.path().join("dist/chunk-9.js")).unwrap(),
            "built-9"
        );

        assert_eq!(
            (over_built, already_restored, over_a_change, into_nothing),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn restoring_many_new_outputs_issues_no_durability_syncs() {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        for index in 0..64 {
            fs::write(
                source.path().join(format!("dist/value-{index:02}.txt")),
                format!("cached-value-{index}"),
            )
            .unwrap();
        }
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("outputs.tar.zst");
        create_archive(source.path(), &["dist/**".into()], &archive_path).unwrap();
        let target = tempfile::tempdir().unwrap();

        let (result, syncs) = count_durability_syncs(|| {
            restore_archive(&archive_path, target.path(), &["dist/**".into()])
        });

        result.unwrap();
        assert_eq!(
            syncs, 0,
            "restoring 64 reconstructible outputs issued {syncs} durability syncs"
        );
    }

    #[test]
    fn restoring_a_deep_new_output_issues_no_durability_syncs() {
        let source = tempfile::tempdir().unwrap();
        let mut relative = PathBuf::from("dist");
        for index in 0..64 {
            relative.push(format!("level-{index:02}"));
        }
        fs::create_dir_all(source.path().join(&relative)).unwrap();
        relative.push("value.txt");
        fs::write(source.path().join(&relative), "cached-value").unwrap();
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("outputs.tar.zst");
        create_archive(source.path(), &["dist/**".into()], &archive_path).unwrap();
        let target = tempfile::tempdir().unwrap();

        let (result, syncs) = count_durability_syncs(|| {
            restore_archive(&archive_path, target.path(), &["dist/**".into()])
        });

        result.unwrap();
        assert_eq!(
            syncs, 0,
            "restoring one deeply nested reconstructible output issued {syncs} durability syncs"
        );
    }

    fn archive_of_dist_outputs(count: usize) -> (tempfile::TempDir, PathBuf) {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        for index in 0..count {
            fs::write(
                source.path().join(format!("dist/value-{index:02}.txt")),
                format!("cached-value-{index}"),
            )
            .unwrap();
        }
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("outputs.tar.zst");
        create_archive(source.path(), &["dist/**".into()], &archive_path).unwrap();
        (archive_dir, archive_path)
    }

    fn set_test_mtime(path: &Path, modified: std::time::SystemTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
    }

    fn file_identity(path: &Path) -> same_file::Handle {
        same_file::Handle::from_path(path).unwrap()
    }

    #[test]
    fn restoring_outputs_that_already_match_leaves_them_in_place_without_syncs() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(64);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let output = target.path().join("dist/value-07.txt");
        let identity_before = file_identity(&output);

        let (result, syncs) = count_durability_syncs(|| {
            restore_archive(&archive_path, target.path(), &["dist/**".into()])
        });

        result.unwrap();
        assert_eq!(
            syncs, 0,
            "restoring 64 outputs that already match issued {syncs} durability syncs"
        );
        assert!(
            file_identity(&output) == identity_before,
            "an output that already matched was replaced"
        );
        assert_eq!(fs::read_to_string(&output).unwrap(), "cached-value-7");
    }

    #[test]
    fn restoring_replaces_an_output_whose_bytes_differ_at_the_same_length() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(4);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let output = target.path().join("dist/value-02.txt");
        let restored_mtime = fs::metadata(&output).unwrap().modified().unwrap();
        fs::write(&output, "cached-value-X").unwrap();
        set_test_mtime(&output, restored_mtime);

        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();

        assert_eq!(fs::read_to_string(&output).unwrap(), "cached-value-2");
    }

    #[test]
    fn restoring_resets_the_mtime_of_an_output_with_matching_bytes() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(4);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let output = target.path().join("dist/value-01.txt");
        let restored_mtime = fs::metadata(&output).unwrap().modified().unwrap();
        let touched = restored_mtime + std::time::Duration::from_secs(3_600);
        set_test_mtime(&output, touched);

        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();

        assert_eq!(
            fs::metadata(&output).unwrap().modified().unwrap(),
            restored_mtime,
            "a restored output carries the archived mtime"
        );
    }

    /// What a build leaves before its first hit: the output's own mtime,
    /// finer than the whole second the archive keeps.
    #[cfg(unix)]
    fn output_written_within_the_archived_second(
        target: &Path,
        name: &str,
    ) -> Option<(PathBuf, std::time::SystemTime, std::time::SystemTime)> {
        let output = target.join("dist").join(name);
        let archived = fs::metadata(&output).unwrap().modified().unwrap();
        let written = archived + std::time::Duration::from_millis(500);
        set_test_mtime(&output, written);
        (fs::metadata(&output).unwrap().modified().unwrap() == written)
            .then_some((output, archived, written))
    }

    #[cfg(unix)]
    #[test]
    fn restoring_sets_the_archived_mtime_in_place_on_an_output_written_within_its_second() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(4);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let Some((output, archived, _)) =
            output_written_within_the_archived_second(target.path(), "value-00.txt")
        else {
            return; // The file system keeps whole seconds only.
        };
        let identity_before = file_identity(&output);

        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();

        assert!(
            file_identity(&output) == identity_before,
            "an output that differed only below the archived second was replaced"
        );
        assert_eq!(fs::metadata(&output).unwrap().modified().unwrap(), archived);
    }

    #[cfg(unix)]
    #[test]
    fn restoring_replaces_a_linked_output_written_within_its_second() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(4);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let Some((output, archived, written)) =
            output_written_within_the_archived_second(target.path(), "value-00.txt")
        else {
            return; // The file system keeps whole seconds only.
        };
        let other_link = target.path().join("other-link.txt");
        fs::hard_link(&output, &other_link).unwrap();

        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();

        assert_eq!(fs::metadata(&output).unwrap().modified().unwrap(), archived);
        assert_eq!(
            fs::metadata(&other_link).unwrap().modified().unwrap(),
            written,
            "the restore changed a file another link shares"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_rolled_back_restore_puts_back_the_mtime_it_set_in_place() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(2);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let Some((output, _, written)) =
            output_written_within_the_archived_second(target.path(), "value-00.txt")
        else {
            return; // The file system keeps whole seconds only.
        };
        fs::write(target.path().join("dist/value-01.txt"), "locally edited").unwrap();
        let injected = InjectedBackupFailure::new(
            std::fs::canonicalize(target.path()).unwrap(),
            "dist/value-01.txt",
        );

        let result = restore_archive(&archive_path, target.path(), &["dist/**".into()]);
        drop(injected);

        assert_injected_backup_failure(result, &Path::new("dist").join("value-01.txt"));
        assert_eq!(fs::metadata(&output).unwrap().modified().unwrap(), written);
    }

    #[test]
    fn restoring_resets_an_output_mtime_that_differs_within_the_same_second() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(4);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let output = target.path().join("dist/value-00.txt");
        let restored_mtime = fs::metadata(&output).unwrap().modified().unwrap();
        let within_second = restored_mtime + std::time::Duration::from_millis(500);
        set_test_mtime(&output, within_second);
        if fs::metadata(&output).unwrap().modified().unwrap() != within_second {
            return; // The file system keeps whole seconds only.
        }

        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();

        assert_eq!(
            fs::metadata(&output).unwrap().modified().unwrap(),
            restored_mtime,
            "an output whose mtime differs from the archive's, even within a second, is restored"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restoring_resets_the_mode_of_an_output_with_matching_bytes() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_archive_dir, archive_path) = archive_of_dist_outputs(4);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let output = target.path().join("dist/value-03.txt");
        let restored_mode = fs::metadata(&output).unwrap().permissions().mode() & 0o7777;
        fs::set_permissions(&output, fs::Permissions::from_mode(0o600)).unwrap();
        assert_ne!(restored_mode, 0o600);

        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();

        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o7777,
            restored_mode
        );
    }

    #[test]
    fn output_comparison_requires_both_files_to_end_at_the_compared_length() {
        let cached = vec![7u8; 70_000];
        let mut buffer = Vec::new();
        let same = |existing: &[u8], staged: &[u8], buffer: &mut Vec<u8>| {
            restore::same_bytes(existing, staged, cached.len() as u64, buffer).unwrap()
        };
        let mut grown = cached.clone();
        grown.push(1);
        let mut changed = cached.clone();
        changed[69_999] = 8;

        assert!(same(&cached, &cached, &mut buffer));
        assert!(
            !same(&grown, &cached, &mut buffer),
            "an output appended to while compared"
        );
        assert!(!same(&cached, &grown, &mut buffer));
        assert!(!same(&cached[..69_000], &cached, &mut buffer));
        assert!(!same(&changed, &cached, &mut buffer));
    }

    #[test]
    fn output_comparison_retries_an_interrupted_end_of_file_check() {
        struct InterruptedAtEnd<'a>(&'a [u8], bool);
        impl std::io::Read for InterruptedAtEnd<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() && !self.1 {
                    self.1 = true;
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let length = self.0.len().min(buffer.len());
                buffer[..length].copy_from_slice(&self.0[..length]);
                self.0 = &self.0[length..];
                Ok(length)
            }
        }
        let cached = vec![3u8; 1000];

        let same = restore::same_bytes(
            InterruptedAtEnd(&cached, false),
            InterruptedAtEnd(&cached, false),
            cached.len() as u64,
            &mut Vec::new(),
        )
        .unwrap();

        assert!(same);
    }

    /// `relative` is the output's path as restore builds it, joined from
    /// its components, so it reads with the platform's separator.
    fn assert_injected_backup_failure<T: std::fmt::Debug>(
        result: Result<T, LpmError>,
        relative: &Path,
    ) {
        let error = result.expect_err("the injected backup failure was not observed");
        assert_eq!(
            error.to_string(),
            LpmError::Task(format!(
                "failed to back up task cache output {}: injected failure",
                relative.display()
            ))
            .to_string()
        );
    }

    #[test]
    fn restore_rollback_leaves_outputs_that_already_matched_in_place() {
        let (_archive_dir, archive_path) = archive_of_dist_outputs(2);
        let target = tempfile::tempdir().unwrap();
        restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap();
        let matching = target.path().join("dist/value-00.txt");
        let changed = target.path().join("dist/value-01.txt");
        let matching_identity = file_identity(&matching);
        fs::write(&changed, "locally edited").unwrap();
        let injected = InjectedBackupFailure::new(
            std::fs::canonicalize(target.path()).unwrap(),
            "dist/value-01.txt",
        );

        let result = restore_archive(&archive_path, target.path(), &["dist/**".into()]);
        drop(injected);

        assert_injected_backup_failure(result, &Path::new("dist").join("value-01.txt"));
        assert!(file_identity(&matching) == matching_identity);
        assert_eq!(fs::read_to_string(&matching).unwrap(), "cached-value-0");
        assert_eq!(fs::read_to_string(&changed).unwrap(), "locally edited");
    }

    #[test]
    fn restore_transaction_rolls_back_files_after_apply_failure() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("existing.txt"), "original").unwrap();
        fs::write(project.path().join("blocked"), "must-remain").unwrap();

        let staging = tempfile::tempdir_in(project.path()).unwrap();
        let outputs = staging.path().join("outputs");
        let backups = staging.path().join("backups");
        fs::create_dir_all(outputs.join("blocked")).unwrap();
        fs::create_dir(&backups).unwrap();
        fs::write(outputs.join("existing.txt"), "replacement").unwrap();
        fs::write(outputs.join("blocked/value.txt"), "rejected").unwrap();

        let mut transaction =
            RestoreTransaction::new(project.path().to_path_buf(), staging.path(), 2).unwrap();
        transaction
            .install(Path::new("existing.txt"), true)
            .unwrap();
        let error = transaction
            .install(Path::new("blocked/value.txt"), false)
            .expect_err("an incompatible parent must fail the restore");
        drop(transaction.rollback_error(error));

        assert_eq!(
            fs::read_to_string(project.path().join("existing.txt")).unwrap(),
            "original"
        );
        assert_eq!(
            fs::read_to_string(project.path().join("blocked")).unwrap(),
            "must-remain"
        );
    }

    #[test]
    fn restore_install_backup_failure_preserves_the_original_output() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("value.txt"), "original").unwrap();
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir(staging.path().join("outputs")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        fs::write(staging.path().join("outputs/value.txt"), "replacement").unwrap();
        let project_path = project.path().to_path_buf();
        let injected = InjectedBackupFailure::new(project_path.clone(), "value.txt");

        let mut transaction = RestoreTransaction::new(project_path, staging.path(), 1).unwrap();
        let result = transaction.install(Path::new("value.txt"), true);
        drop(injected);
        drop(transaction);

        assert_injected_backup_failure(result, Path::new("value.txt"));
        assert_eq!(
            fs::read_to_string(project.path().join("value.txt"))
                .ok()
                .as_deref(),
            Some("original")
        );
    }

    #[test]
    fn stale_output_backup_failure_preserves_the_original_output() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("stale.txt"), "original").unwrap();
        let staged = StagedOutputs::new(&cache.root, project.path()).unwrap();
        let canonical_project = std::fs::canonicalize(project.path()).unwrap();
        let injected = InjectedBackupFailure::new(canonical_project, "stale.txt");

        let result = staged.apply(&["stale.txt".into()]);
        drop(injected);

        assert_injected_backup_failure(result, Path::new("stale.txt"));
        assert_eq!(
            fs::read_to_string(project.path().join("stale.txt"))
                .ok()
                .as_deref(),
            Some("original")
        );
    }

    // Windows refuses to rename the staging directory while the restore
    // holds it open, so there it can't be replaced at all.
    #[cfg(unix)]
    #[test]
    fn restore_rejects_replacement_of_staging_before_output_glob_validation() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let archive_path = project.path().join("staged.tar.zst");
        {
            let file = fs::File::create(&archive_path).unwrap();
            let encoder = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = tar::Builder::new(encoder);
            append_bytes(&mut builder, Path::new("dist/value.txt"), b"verified").unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let file = fs::File::open(&archive_path).unwrap();
        let decoder = zstd::stream::read::Decoder::new(file).unwrap();
        let mut archive = tar::Archive::new(decoder);
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        let mut staged = StagedOutputs::new(&cache.root, project.path()).unwrap();
        let header = entry.header().clone();
        staged
            .append(&mut entry, &header, Path::new("dist/value.txt"))
            .unwrap();

        let staging_path = staged.temp_path().to_path_buf();
        let moved_staging = project.path().join("moved-staging");
        fs::rename(&staging_path, &moved_staging).unwrap();
        fs::create_dir_all(staging_path.join("outputs/dist")).unwrap();
        fs::create_dir(staging_path.join("backups")).unwrap();
        fs::write(staging_path.join("outputs/dist/value.txt"), "attacker").unwrap();

        let error = staged.apply(&["dist/**".into()]).unwrap_err();
        assert!(error.to_string().contains("staged task outputs changed"));
        assert!(!project.path().join("dist/value.txt").exists());
        assert_eq!(
            fs::read_to_string(staging_path.join("outputs/dist/value.txt")).unwrap(),
            "attacker"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_restore_s_staging_directory_cannot_be_replaced_while_it_is_open() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let staged = StagedOutputs::new(&cache.root, project.path()).unwrap();

        let error =
            fs::rename(staged.temp_path(), project.path().join("moved-staging")).unwrap_err();

        // ERROR_SHARING_VIOLATION.
        assert_eq!(error.raw_os_error(), Some(32), "{error}");
    }

    #[test]
    fn restoring_a_missing_entry_answers_without_waiting_for_the_project_s_restores() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let stored = unique_key("stored-beside-the-missing-one");
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.txt"), "built").unwrap();
        cache
            .store(
                &stored,
                project.path(),
                "build",
                &["dist/**".into()],
                "",
                "",
                1,
            )
            .unwrap();
        let _project_restore =
            lpm_common::acquire_single_file_exclusive_lock(canonical_project_restore_lock_path(
                &cache.root,
                &fs::canonicalize(project.path()).unwrap(),
            ))
            .unwrap();

        let (answered, answer) = std::sync::mpsc::channel();
        let missing = unique_key("never-stored");
        let (root, project_path) = (cache.root, project.path().to_path_buf());
        std::thread::spawn(move || {
            let restored = restore_cache_with_root_if(
                &root,
                &missing,
                &project_path,
                &["dist/**".into()],
                |_| true,
                |_| Ok(true),
            );
            answered.send(restored).unwrap();
        });

        let restored = answer
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a missing entry waited for the project's restore lock");
        assert!(
            matches!(restored, Ok(LocalRestore::Missing)),
            "{restored:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_rejects_a_parent_replaced_by_a_symlink_after_validation() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir_all(staging.path().join("outputs/dist")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        fs::write(staging.path().join("outputs/dist/value.txt"), "cached").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let barrier =
            install_race_barrier(&RESTORE_RACE_BARRIER, project.path().join("dist/value.txt"));
        let project_path = project.path().to_path_buf();
        let staging_path = staging.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            let mut transaction = RestoreTransaction::new(project_path, &staging_path, 1).unwrap();
            match transaction.install(Path::new("dist/value.txt"), false) {
                Ok(()) => transaction.commit(),
                Err(error) => Err(error),
            }
        });

        barrier.validated.wait();
        fs::rename(
            project.path().join("dist"),
            project.path().join("original-dist"),
        )
        .unwrap();
        symlink(outside.path(), project.path().join("dist")).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&RESTORE_RACE_BARRIER, &barrier);

        assert!(
            result.is_err(),
            "a raced restore parent redirected output outside the project"
        );
        assert!(
            !outside.path().join("value.txt").exists(),
            "restore wrote through a raced parent symlink"
        );
    }

    #[cfg(unix)]
    #[test]
    fn staged_restore_refuses_to_commit_through_a_parent_replaced_by_a_symlink() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let archive = tempfile::NamedTempFile::new().unwrap();
        {
            let encoder = archive_encoder(archive.reopen().unwrap(), "task cache archive").unwrap();
            let mut builder = tar::Builder::new(encoder);
            append_bytes(&mut builder, Path::new("dist/value.txt"), b"cached").unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let mut archive =
            tar::Archive::new(zstd::stream::read::Decoder::new(archive.reopen().unwrap()).unwrap());
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        let header = entry.header().clone();
        let mut staged = StagedOutputs::new(&cache.root, project.path()).unwrap();
        staged
            .append(&mut entry, &header, Path::new("dist/value.txt"))
            .unwrap();
        let outside = tempfile::tempdir().unwrap();
        let barrier = install_race_barrier(
            &RESTORE_RACE_BARRIER,
            fs::canonicalize(project.path())
                .unwrap()
                .join("dist/value.txt"),
        );
        let worker = std::thread::spawn(move || staged.apply(&["dist/**".into()]));

        barrier.validated.wait();
        fs::rename(
            project.path().join("dist"),
            project.path().join("original-dist"),
        )
        .unwrap();
        symlink(outside.path(), project.path().join("dist")).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&RESTORE_RACE_BARRIER, &barrier);

        assert!(
            result.is_err(),
            "a restore committed through a parent replaced by a symlink"
        );
        assert!(
            !outside.path().join("value.txt").exists(),
            "restore wrote through a raced parent symlink"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_never_publishes_a_staged_output_replaced_after_validation() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir_all(staging.path().join("outputs/dist")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        let staged_output = staging.path().join("outputs/dist/value.txt");
        fs::write(&staged_output, "verified").unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("value.txt"), "attacker").unwrap();
        let barrier = install_race_barrier(
            &STAGED_OUTPUT_RACE_BARRIER,
            project.path().join("dist/value.txt"),
        );
        let project_path = project.path().to_path_buf();
        let staging_path = staging.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            let mut transaction = RestoreTransaction::new(project_path, &staging_path, 1).unwrap();
            transaction.install(Path::new("dist/value.txt"), false)?;
            transaction.commit()
        });
        barrier.validated.wait();
        fs::rename(&staged_output, staging.path().join("verified-away")).unwrap();
        symlink(outside.path().join("value.txt"), &staged_output).unwrap();
        barrier.resume.wait();

        let result = worker.join().unwrap();
        clear_race_barrier(&STAGED_OUTPUT_RACE_BARRIER, &barrier);

        assert!(
            result.is_ok(),
            "restore could not use its verified source: {result:?}"
        );
        let restored = project.path().join("dist/value.txt");
        assert!(
            !fs::symlink_metadata(&restored)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(restored).unwrap(), "verified");
    }

    #[test]
    fn restore_never_replaces_an_output_that_appears_while_it_publishes() {
        let project = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir_all(staging.path().join("outputs/dist")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        fs::write(staging.path().join("outputs/dist/value.txt"), "cached").unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        let destination = project.path().join("dist/value.txt");
        let barrier = install_race_barrier(&STAGED_OUTPUT_RACE_BARRIER, destination.clone());
        let project_path = project.path().to_path_buf();
        let staging_path = staging.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            let mut transaction = RestoreTransaction::new(project_path, &staging_path, 1).unwrap();
            match transaction.install(Path::new("dist/value.txt"), false) {
                Ok(()) => transaction.commit(),
                Err(error) => Err(transaction.rollback_error(error).0),
            }
        });
        barrier.validated.wait();
        fs::write(&destination, "written meanwhile").unwrap();
        barrier.resume.wait();

        let result = worker.join().unwrap();
        clear_race_barrier(&STAGED_OUTPUT_RACE_BARRIER, &barrier);

        assert!(result.is_err(), "restore replaced an output that appeared");
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "written meanwhile"
        );
    }

    /// NTFS gives `.git` the short name `GIT~1` when a volume makes short
    /// names, as `git init` while a restore runs would.
    #[cfg(windows)]
    #[test]
    fn restore_never_descends_into_git_by_a_short_name_it_gained_meanwhile() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join(".git/hooks")).unwrap();
        if !project.path().join("GIT~1").exists() {
            return;
        }
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir_all(staging.path().join("outputs/GIT~1/hooks")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        fs::write(
            staging.path().join("outputs/GIT~1/hooks/pre-commit"),
            "hook",
        )
        .unwrap();
        let mut transaction =
            RestoreTransaction::new(project.path().to_path_buf(), staging.path(), 1).unwrap();

        let error = transaction
            .install(Path::new("GIT~1/hooks/pre-commit"), false)
            .expect_err("a restore wrote into .git by its short name");

        assert!(error.to_string().contains("short name"), "{error}");
        assert!(!project.path().join(".git/hooks/pre-commit").exists());
    }

    #[test]
    fn restore_keeps_an_inode_receipt_for_each_published_file_until_commit() {
        let project = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir_all(staging.path().join("outputs/dist")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        let staged_output = staging.path().join("outputs/dist/value.txt");
        fs::write(&staged_output, "verified").unwrap();
        let destination = project.path().join("dist/value.txt");
        let barrier = install_race_barrier(&PUBLISHED_OUTPUT_RACE_BARRIER, destination.clone());
        let project_path = project.path().to_path_buf();
        let staging_path = staging.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            let mut transaction = RestoreTransaction::new(project_path, &staging_path, 1).unwrap();
            transaction.install(Path::new("dist/value.txt"), false)?;
            transaction.commit()
        });

        barrier.validated.wait();
        let staged_identity = same_file::Handle::from_path(&staged_output).unwrap();
        let destination_identity = same_file::Handle::from_path(&destination).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&PUBLISHED_OUTPUT_RACE_BARRIER, &barrier);

        result.unwrap();
        assert_eq!(staged_identity, destination_identity);
    }

    #[test]
    fn restore_rolls_back_an_atomically_installed_output_tree_after_a_later_failure() {
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("blocked"), "must-remain").unwrap();
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir_all(staging.path().join("outputs/dist")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        fs::write(staging.path().join("outputs/dist/value.txt"), "cached").unwrap();
        let mut transaction =
            RestoreTransaction::new(project.path().to_path_buf(), staging.path(), 2).unwrap();
        transaction
            .install_missing_top_level_trees(&[PathBuf::from("dist/value.txt")])
            .unwrap();

        let error = transaction
            .install(Path::new("blocked/value.txt"), false)
            .expect_err("the incompatible later output was accepted");
        let (_, rollback_failed) = transaction.rollback_error(error);

        assert!(
            !rollback_failed,
            "the installed output tree was not rolled back"
        );
        assert!(!project.path().join("dist").exists());
        assert_eq!(
            fs::read_to_string(project.path().join("blocked")).unwrap(),
            "must-remain"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn restore_rejects_a_top_level_staging_tree_replaced_after_validation() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir_in(project.path()).unwrap();
        fs::create_dir_all(staging.path().join("outputs/dist")).unwrap();
        fs::create_dir(staging.path().join("backups")).unwrap();
        fs::write(staging.path().join("outputs/dist/value.txt"), "verified").unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("sentinel.txt"), "outside").unwrap();
        let barrier = install_race_barrier(&STAGED_TREE_RACE_BARRIER, project.path().join("dist"));
        let project_path = project.path().to_path_buf();
        let staging_path = staging.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            let mut transaction = RestoreTransaction::new(project_path, &staging_path, 1).unwrap();
            transaction.install_missing_top_level_trees(&[PathBuf::from("dist/value.txt")])
        });

        barrier.validated.wait();
        fs::rename(
            staging.path().join("outputs/dist"),
            staging.path().join("verified-away"),
        )
        .unwrap();
        symlink(outside.path(), staging.path().join("outputs/dist")).unwrap();
        barrier.resume.wait();
        let result = worker.join().unwrap();
        clear_race_barrier(&STAGED_TREE_RACE_BARRIER, &barrier);

        assert!(result.is_err(), "a replaced staging tree was published");
        assert!(!project.path().join("dist").exists());
        assert_eq!(
            fs::read_to_string(staging.path().join("verified-away/value.txt")).unwrap(),
            "verified"
        );
        assert_eq!(
            fs::read_to_string(outside.path().join("sentinel.txt")).unwrap(),
            "outside"
        );
    }

    #[test]
    fn a_new_restore_recovers_staging_an_earlier_release_left_at_the_project_root() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project.path().join(".lpm-cache-restore-earlier-release");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "replacement").unwrap();
        fs::write(abandoned.join("backups/dist/value.txt"), "original").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();

        let staged = StagedOutputs::new(&cache.root, project.path()).unwrap();

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "original"
        );
        assert!(
            !abandoned.exists(),
            "recovered restore directory was not removed"
        );
        assert_eq!(
            staged.temp_path().parent(),
            Some(
                fs::canonicalize(project.path())
                    .unwrap()
                    .join(".lpm")
                    .as_path()
            ),
            "new restores stage inside .lpm"
        );
    }

    #[test]
    fn a_new_restore_recovers_an_interrupted_restore_before_staging() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project.path().join(".lpm/.lpm-cache-restore-interrupted");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "replacement").unwrap();
        fs::write(abandoned.join("backups/dist/value.txt"), "original").unwrap();

        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "original"
        );
        assert!(
            !abandoned.exists(),
            "recovered restore directory was not removed"
        );
    }

    #[test]
    fn a_torn_restore_journal_is_abandoned_rather_than_failing_every_later_restore() {
        enum Tear {
            Empty,
            Half,
            Oversized,
        }
        for tear in [Tear::Empty, Tear::Half, Tear::Oversized] {
            let cache = TestCache::new();
            let project = tempfile::tempdir().unwrap();
            let abandoned = project.path().join(".lpm/.lpm-cache-restore-torn-journal");
            fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
            fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
            write_restore_journal(
                &abandoned,
                project.path(),
                &[PathBuf::from("dist/value.txt")],
            )
            .unwrap();
            let journal_path = abandoned.join(RESTORE_JOURNAL_NAME);
            let journal = fs::read(&journal_path).unwrap();
            match tear {
                Tear::Empty => fs::write(&journal_path, []).unwrap(),
                Tear::Half => fs::write(&journal_path, &journal[..journal.len() / 2]).unwrap(),
                Tear::Oversized => fs::File::options()
                    .write(true)
                    .open(&journal_path)
                    .unwrap()
                    .set_len(MAX_RESTORE_JOURNAL_BYTES + 1)
                    .unwrap(),
            }
            register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
            fs::create_dir(project.path().join("dist")).unwrap();
            fs::write(project.path().join("dist/value.txt"), "keep").unwrap();

            drop(StagedOutputs::new(&cache.root, project.path()).unwrap());
            drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

            assert_eq!(
                fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
                "keep"
            );
            assert!(
                !abandoned.exists(),
                "the torn restore's staging directory was left behind"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_restore_uses_the_verified_backup_after_its_path_is_replaced() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-replaced-backup");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "replacement").unwrap();
        let backup = abandoned.join("backups/dist/value.txt");
        fs::write(&backup, "original").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();

        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("value.txt"), "attacker").unwrap();
        let barrier = install_race_barrier(&RECOVERY_BACKUP_RACE_BARRIER, backup.clone());
        let root = cache.root;
        let project_path = project.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            drop(StagedOutputs::new(&root, &project_path).unwrap());
        });

        barrier.validated.wait();
        fs::rename(&backup, abandoned.join("backups/dist/verified-away")).unwrap();
        symlink(outside.path().join("value.txt"), &backup).unwrap();
        barrier.resume.wait();
        worker.join().unwrap();
        clear_race_barrier(&RECOVERY_BACKUP_RACE_BARRIER, &barrier);

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "original"
        );
    }

    #[test]
    fn cache_clean_preserves_interrupted_restore_recovery_records() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-clean-recovery");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "original").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        fs::rename(
            project.path().join("dist/value.txt"),
            abandoned.join("backups/dist/value.txt"),
        )
        .unwrap();

        clean_cache_with_root(&cache.root).unwrap();
        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "original"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_registry_rejection_does_not_chmod_a_link_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let cache = TestCache::new();
        fs::create_dir_all(cache.root.cache_tasks()).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::set_permissions(outside.path(), fs::Permissions::from_mode(0o755)).unwrap();
        symlink(
            outside.path(),
            cache.root.cache_root().join(".task-restores"),
        )
        .unwrap();
        let project = tempfile::tempdir().unwrap();

        let result = StagedOutputs::new(&cache.root, project.path());

        assert!(result.is_err(), "a linked restore registry was accepted");
        assert_eq!(
            fs::metadata(outside.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[test]
    fn interrupted_restore_recovery_removes_a_newly_installed_per_file_output() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-interrupted-new");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        fs::write(abandoned.join("outputs/dist/value.txt"), "installed").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::hard_link(
            abandoned.join("outputs/dist/value.txt"),
            project.path().join("dist/value.txt"),
        )
        .unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert!(
            !project.path().join("dist/value.txt").exists(),
            "recovery kept an output that did not exist before the interrupted restore"
        );
    }

    #[test]
    fn failed_staging_cleanup_remains_discoverable_for_the_next_restore() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let staged = StagedOutputs::new(&cache.root, project.path()).unwrap();
        let abandoned = staged.temp_path().to_path_buf();
        *STAGING_CLEANUP_FAILURE.lock().unwrap() = Some(
            abandoned
                .file_name()
                .expect("restore staging directory name")
                .to_os_string(),
        );

        drop(staged);
        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert!(
            !abandoned.exists(),
            "failed cleanup removed its recovery registration"
        );
    }

    /// Windows keeps a deleted entry, and so its directory, while another
    /// process, as a virus scanner, holds it open.
    #[test]
    fn staging_left_non_empty_by_cleanup_remains_discoverable_for_the_next_restore() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let staged = StagedOutputs::new(&cache.root, project.path()).unwrap();
        let abandoned = staged.temp_path().to_path_buf();
        *STAGING_CLEANUP_LEFTOVER.lock().unwrap() = Some(
            abandoned
                .file_name()
                .expect("restore staging directory name")
                .to_os_string(),
        );

        drop(staged);
        assert!(abandoned.exists());
        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert!(
            !abandoned.exists(),
            "a staging directory cleanup left behind lost its recovery registration"
        );
    }

    #[test]
    fn committed_restore_recovery_preserves_published_outputs() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project.path().join(".lpm/.lpm-cache-restore-committed");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "installed").unwrap();
        fs::write(abandoned.join("backups/dist/value.txt"), "original").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        write_restore_committed_for_test(&abandoned).unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "installed"
        );
        assert!(
            !abandoned.exists(),
            "committed restore staging directory was not removed"
        );
    }

    #[test]
    fn committed_restore_recovery_survives_commit_marker_cleanup() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-committed-cleanup");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "installed").unwrap();
        fs::write(abandoned.join("backups/dist/value.txt"), "original").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        write_restore_committed_for_test(&abandoned).unwrap();
        mark_restore_registration_committed_for_test(&cache.root, project.path(), &abandoned)
            .unwrap();
        fs::remove_file(abandoned.join("committed")).unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "installed"
        );
    }

    #[test]
    fn a_new_restore_removes_an_abandoned_pre_apply_staging_directory() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project.path().join(".lpm/.lpm-cache-restore-staging");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir(abandoned.join("backups")).unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        fs::write(abandoned.join("outputs/dist/value.txt"), "staged").unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert!(
            !abandoned.exists(),
            "abandoned pre-apply staging directory was not removed"
        );
    }

    #[test]
    fn interrupted_restore_recovery_ignores_an_unowned_lookalike_directory() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project.path().join(".lpm/.lpm-cache-restore-user-data");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "keep").unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "keep"
        );
        assert!(abandoned.exists(), "unowned project data was removed");
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_restore_recovery_ignores_a_forged_owner_with_open_permissions() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project.path().join(".lpm/.lpm-cache-restore-forged-owner");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        fs::write(abandoned.join(RESTORE_OWNER_NAME), RESTORE_JOURNAL_MAGIC).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "keep").unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "keep"
        );
        assert!(abandoned.exists(), "forged project data was removed");
    }

    #[test]
    fn interrupted_restore_recovery_ignores_a_forged_owner_with_restricted_permissions() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-forged-private-owner");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        mark_restore_directory_owned(&abandoned);
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "keep").unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "keep"
        );
        assert!(abandoned.exists(), "forged project data was removed");
    }

    #[test]
    fn interrupted_restore_recovery_ignores_an_oversized_owner_marker() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-oversized-owner");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist")).unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();
        mark_restore_directory_owned(&abandoned);
        fs::write(
            abandoned.join(RESTORE_OWNER_NAME),
            [RESTORE_JOURNAL_MAGIC, b"extra"].concat(),
        )
        .unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "keep").unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "keep"
        );
        assert!(abandoned.exists(), "invalid project data was removed");
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_restore_recovery_rejects_a_linked_backup_root() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project.path().join(".lpm/.lpm-cache-restore-linked-backup");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "replacement").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();

        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(outside.path().join("dist")).unwrap();
        fs::write(outside.path().join("dist/value.txt"), "outside").unwrap();
        symlink(outside.path(), abandoned.join("backups")).unwrap();

        let error = match StagedOutputs::new(&cache.root, project.path()) {
            Err(error) => error,
            Ok(_) => panic!("a linked recovery backup root must be rejected"),
        };

        assert!(
            error.to_string().contains("backup"),
            "linked backup diagnostic was unclear: {error}"
        );
        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "replacement"
        );
        assert_eq!(
            fs::read_to_string(outside.path().join("dist/value.txt")).unwrap(),
            "outside"
        );
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_restore_recovery_rejects_a_linked_backup_parent() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-linked-backup-parent");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir(abandoned.join("backups")).unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "replacement").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();

        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(outside.path().join("dist")).unwrap();
        fs::write(outside.path().join("dist/value.txt"), "outside").unwrap();
        symlink(outside.path().join("dist"), abandoned.join("backups/dist")).unwrap();

        let error = match StagedOutputs::new(&cache.root, project.path()) {
            Err(error) => error,
            Ok(_) => panic!("a linked recovery backup parent must be rejected"),
        };

        assert!(
            error.to_string().contains("backup"),
            "linked backup parent diagnostic was unclear: {error}"
        );
        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "replacement"
        );
        assert_eq!(
            fs::read_to_string(outside.path().join("dist/value.txt")).unwrap(),
            "outside"
        );
    }

    #[test]
    fn interrupted_restore_recovery_rejects_a_directory_backup() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-directory-backup");
        fs::create_dir_all(abandoned.join("outputs/dist")).unwrap();
        fs::create_dir_all(abandoned.join("backups/dist/value.txt")).unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "replacement").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/value.txt")],
        )
        .unwrap();

        let error = match StagedOutputs::new(&cache.root, project.path()) {
            Err(error) => error,
            Ok(_) => panic!("a directory recovery backup must be rejected"),
        };

        assert!(
            error.to_string().contains("backup"),
            "directory backup diagnostic was unclear: {error}"
        );
        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "replacement"
        );
        assert!(abandoned.join("backups/dist/value.txt").is_dir());
    }

    #[test]
    fn interrupted_restore_recovery_removes_parent_directories_created_after_the_journal() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let abandoned = project
            .path()
            .join(".lpm/.lpm-cache-restore-created-parent");
        fs::create_dir_all(abandoned.join("outputs/dist/nested")).unwrap();
        fs::create_dir(abandoned.join("backups")).unwrap();
        register_restore_for_test(&cache.root, project.path(), &abandoned).unwrap();
        fs::write(abandoned.join("outputs/dist/nested/value.txt"), "staged").unwrap();
        write_restore_journal(
            &abandoned,
            project.path(),
            &[PathBuf::from("dist/nested/value.txt")],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist/nested")).unwrap();

        drop(StagedOutputs::new(&cache.root, project.path()).unwrap());

        assert!(
            !project.path().join("dist").exists(),
            "recovery left a parent directory that did not predate the restore"
        );
    }

    #[test]
    fn preserve_recovery_data_keeps_the_staging_directory() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let mut staged = StagedOutputs::new(&cache.root, project.path()).unwrap();
        let staging_path = staged.temp_path().to_path_buf();

        let error = staged.preserve_recovery_data(LpmError::Task("rollback failed".into()));

        assert!(staging_path.exists(), "recovery data was deleted");
        assert!(
            error
                .to_string()
                .contains(&staging_path.display().to_string()),
            "recovery path was omitted from the error: {error}"
        );
        fs::remove_dir_all(staging_path).unwrap();
    }

    #[test]
    fn restore_cache_rejects_missing_archive_when_metadata_declares_outputs() {
        let cache = TestCache::new();
        let key = unique_key("missing-archive");
        let entry = cache.entry(&key);
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("stdout.log"), "").unwrap();
        fs::write(entry.join("stderr.log"), "").unwrap();
        fs::write(
            entry.join("meta.json"),
            serde_json::to_vec(&CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: "build".into(),
                cache_key: key.clone(),
                duration_ms: 1,
                output_file_count: 1,
                folders_without_env_project: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();

        let project = tempfile::tempdir().unwrap();
        let error = match cache.restore(&key, project.path(), &["dist/**".into()]) {
            Err(error) => error,
            Ok(_) => panic!("metadata that declares outputs requires an archive"),
        };

        assert!(
            error.to_string().contains("missing outputs archive"),
            "missing archive error was unclear: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_cache_rejects_symlinked_archive_file() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        let key = unique_key("symlinked-archive");
        let entry = cache.entry(&key);
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("stdout.log"), "").unwrap();
        fs::write(entry.join("stderr.log"), "").unwrap();
        fs::write(
            entry.join("meta.json"),
            serde_json::to_vec(&CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: "build".into(),
                cache_key: key.clone(),
                duration_ms: 1,
                output_file_count: 1,
                folders_without_env_project: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();

        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/value.txt"), "outside-cache").unwrap();
        let outside_archive = source.path().join("outside.tar.zst");
        create_archive(source.path(), &["dist/**".into()], &outside_archive).unwrap();
        symlink(&outside_archive, entry.join(OUTPUTS_ARCHIVE_NAME)).unwrap();

        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "original").unwrap();
        let error = cache
            .restore(&key, project.path(), &["dist/**".into()])
            .expect_err("a symlinked local archive must be rejected");

        assert!(
            error.to_string().contains("not a real file"),
            "symlinked archive error was unclear: {error}"
        );
        assert_eq!(
            fs::read_to_string(project.path().join("dist/value.txt")).unwrap(),
            "original"
        );
    }

    #[test]
    fn restore_cache_rejects_metadata_for_a_different_key() {
        let cache = TestCache::new();
        let key = unique_key("metadata-key");
        let entry = cache.entry(&key);
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("stdout.log"), "").unwrap();
        fs::write(entry.join("stderr.log"), "").unwrap();
        fs::write(
            entry.join("meta.json"),
            serde_json::to_vec(&CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: "build".into(),
                cache_key: "deadbeef".into(),
                duration_ms: 1,
                output_file_count: 0,
                folders_without_env_project: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();

        let project = tempfile::tempdir().unwrap();
        let error = match cache.restore(&key, project.path(), &["dist/**".into()]) {
            Err(error) => error,
            Ok(_) => panic!("metadata from a different cache key must be rejected"),
        };

        assert!(
            error.to_string().contains("key mismatch"),
            "cache key mismatch error was unclear: {error}"
        );
    }

    #[test]
    fn restore_cache_rejects_log_larger_than_capture_limit() {
        let cache = TestCache::new();
        let key = unique_key("oversized-log");
        let entry = cache.entry(&key);
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("stdout.log"), vec![b'x'; 10 * 1024 * 1024 + 65]).unwrap();
        fs::write(entry.join("stderr.log"), "").unwrap();
        fs::write(
            entry.join("meta.json"),
            serde_json::to_vec(&CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: "build".into(),
                cache_key: key.clone(),
                duration_ms: 1,
                output_file_count: 0,
                folders_without_env_project: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();

        let project = tempfile::tempdir().unwrap();
        let error = match cache.restore(&key, project.path(), &["dist/**".into()]) {
            Err(error) => error,
            Ok(_) => panic!("an oversized replay log must be rejected"),
        };

        assert!(
            error.to_string().contains("stdout.log") && error.to_string().contains("oversized"),
            "oversized replay log error was unclear: {error}"
        );
    }

    #[test]
    fn concurrent_cache_stores_publish_one_complete_entry() {
        use std::sync::{Arc, Barrier};

        let cache = TestCache::new();
        let key = unique_key("concurrent-store");
        let barrier = Arc::new(Barrier::new(4));
        let mut projects = Vec::with_capacity(4);
        let mut expected = Vec::with_capacity(4);

        for producer in 0..4u8 {
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let mut payload = vec![0u8; 8 * 1024 * 1024];
            let mut state = u64::from(producer) + 1;
            for byte in &mut payload {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *byte = (state >> 32) as u8;
            }
            fs::write(project.path().join("dist/payload.bin"), &payload).unwrap();
            expected.push(payload);
            projects.push(project);
        }

        std::thread::scope(|scope| {
            for (producer, project) in projects.iter().enumerate() {
                let key = &key;
                let cache = &cache;
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    cache
                        .store(
                            key,
                            project.path(),
                            &format!("build-{producer}"),
                            &["dist/**".into()],
                            &format!("stdout-{producer}"),
                            "",
                            producer as u64,
                        )
                        .unwrap();
                });
            }
        });

        let restored = tempfile::tempdir().unwrap();
        let hit = cache
            .restore(&key, restored.path(), &["dist/**".into()])
            .unwrap();
        let producer: usize = hit
            .meta
            .command
            .strip_prefix("build-")
            .unwrap()
            .parse()
            .unwrap();

        assert_eq!(hit.stdout, format!("stdout-{producer}"));
        assert_eq!(
            fs::read(restored.path().join("dist/payload.bin")).unwrap(),
            expected[producer]
        );
    }

    #[test]
    fn existing_cache_entry_does_not_wait_for_the_project_snapshot_lock() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "cached").unwrap();
        let key = unique_key("existing-entry-project-lock");
        cache
            .store(
                &key,
                project.path(),
                "build",
                &["dist/**".into()],
                "",
                "",
                1,
            )
            .unwrap();
        let project_lock = lpm_common::acquire_single_file_exclusive_lock(
            project_restore_lock_path(&cache.root, project.path()).unwrap(),
        )
        .unwrap();
        let (completed_tx, completed_rx) = std::sync::mpsc::channel();
        let root = cache.root;
        let project_path = project.path().to_path_buf();
        let worker_key = key;
        let worker = std::thread::spawn(move || {
            let result = store_cache_with_root(
                &root,
                &worker_key,
                &project_path,
                "build",
                &["dist/**".into()],
                "",
                "",
                1,
                &[],
                &|| true,
            );
            completed_tx.send(()).unwrap();
            result
        });

        let completed = completed_rx.recv_timeout(std::time::Duration::from_secs(1));
        drop(project_lock);
        let result = worker.join().unwrap();

        result.unwrap();
        assert!(
            completed.is_ok(),
            "an existing cache entry waited for an unnecessary project snapshot lock"
        );
    }

    #[test]
    fn store_cache_waits_for_an_active_project_restore() {
        use std::sync::mpsc;
        use std::time::Duration;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "value").unwrap();
        let key = unique_key("store-project-lock");
        let restore_lock = lpm_common::acquire_single_file_exclusive_lock(
            project_restore_lock_path(&cache.root, project.path()).unwrap(),
        )
        .unwrap();
        let (finished_tx, finished_rx) = mpsc::channel();

        std::thread::scope(|scope| {
            scope.spawn(|| {
                let result = cache.store(
                    &key,
                    project.path(),
                    "build",
                    &["dist/**".into()],
                    "",
                    "",
                    1,
                );
                finished_tx.send(result).unwrap();
            });

            assert!(
                finished_rx
                    .recv_timeout(Duration::from_millis(200))
                    .is_err(),
                "cache snapshot did not wait for the active project restore"
            );
            drop(restore_lock);
            finished_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("cache snapshot remained blocked")
                .unwrap();
        });
    }

    #[test]
    fn remote_artifact_creation_waits_for_an_active_project_restore() {
        use std::sync::mpsc;
        use std::time::Duration;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/value.txt"), "value").unwrap();
        let key = unique_key("remote-project-lock");
        let restore_lock = lpm_common::acquire_single_file_exclusive_lock(
            project_restore_lock_path(&cache.root, project.path()).unwrap(),
        )
        .unwrap();
        let artifact_dir = tempfile::tempdir().unwrap();
        let artifact = artifact_dir.path().join("artifact.tar.zst");
        let (finished_tx, finished_rx) = mpsc::channel();

        std::thread::scope(|scope| {
            scope.spawn(|| {
                let result = cache.create_remote(RemoteArtifactCreate {
                    key: &key,
                    project_dir: project.path(),
                    command: "build",
                    output_globs: &["dist/**".into()],
                    stdout: "",
                    stderr: "",
                    duration_ms: 1,
                    artifact_path: &artifact,
                });
                finished_tx.send(result).unwrap();
            });

            assert!(
                finished_rx
                    .recv_timeout(Duration::from_millis(200))
                    .is_err(),
                "remote snapshot did not wait for the active project restore"
            );
            drop(restore_lock);
            finished_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("remote snapshot remained blocked")
                .unwrap();
        });
    }

    // -- zip-slip prevention --

    #[test]
    fn restore_archive_rejects_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("evil.tar.zst");

        // Create a tar.zst with a path-traversal entry by writing raw header bytes.
        // The `tar` crate's `set_path` rejects `..` so we write the header manually.
        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = tar::Builder::new(enc);

            let data = b"pwned";
            let mut header = tar::Header::new_gnu();
            // Use a benign path first, then overwrite the raw name bytes
            header.set_path("placeholder.txt").unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);

            // Overwrite the name field (first 100 bytes) with "../escape.txt"
            let evil_path = b"../escape.txt";
            let raw = header.as_mut_bytes();
            raw[..100].fill(0);
            raw[..evil_path.len()].copy_from_slice(evil_path);
            header.set_cksum();

            builder.append(&header, &data[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let result = restore_archive(&archive_path, dir.path(), &["dist/**".into()]);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("path traversal"),
            "error should mention path traversal, got: {err}"
        );
    }

    #[test]
    fn restore_archive_rejects_absolute_paths() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("absolute.tar.zst");

        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = tar::Builder::new(enc);

            let data = b"pwned";
            let mut header = tar::Header::new_gnu();
            header.set_path("placeholder.txt").unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);

            let raw = header.as_mut_bytes();
            raw[..100].fill(0);
            let absolute_path = b"/absolute-escape.txt";
            raw[..absolute_path.len()].copy_from_slice(absolute_path);
            header.set_cksum();

            builder.append(&header, &data[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let result = restore_archive(&archive_path, dir.path(), &["dist/**".into()]);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("path traversal"),
            "absolute archive paths should be rejected before unpack, got: {err}"
        );
    }

    #[test]
    fn restore_archive_allows_normal_paths() {
        use tar::Builder;

        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("good.tar.zst");

        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = Builder::new(enc);

            let data = b"hello";
            let mut header = tar::Header::new_gnu();
            header.set_path("dist/output.js").unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &data[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        restore_archive(&archive_path, dir.path(), &["dist/**".into()]).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("dist/output.js")).unwrap(),
            "hello"
        );
    }

    /// A symlink entry can disclose arbitrary files after restoration.
    #[test]
    fn restore_archive_refuses_symlink_entry() {
        use tar::Builder;

        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("symlink.tar.zst");

        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = Builder::new(enc);

            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o777);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_path("evil-link").unwrap();
            header.set_link_name("/etc/passwd").unwrap();
            header.set_cksum();
            builder.append(&header, std::io::empty()).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err = restore_archive(&archive_path, dir.path(), &["dist/**".into()]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("non-regular entry"),
            "symlink must be rejected; got: {msg}"
        );
    }

    /// FIFOs and device entries have no legitimate task-output meaning.
    #[test]
    fn restore_archive_refuses_fifo_entry() {
        use tar::Builder;

        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("fifo.tar.zst");

        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = Builder::new(enc);

            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o600);
            header.set_entry_type(tar::EntryType::Fifo);
            header.set_path("evil-fifo").unwrap();
            header.set_cksum();
            builder.append(&header, std::io::empty()).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err = restore_archive(&archive_path, dir.path(), &["dist/**".into()]).unwrap_err();
        assert!(err.to_string().contains("non-regular entry"));
    }

    #[test]
    fn restore_archive_rejects_truncated_zstd_frame() {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/out.js"), "console.log('ok')\n").unwrap();
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("outputs.tar.zst");
        create_archive(source.path(), &["dist/**".into()], &archive_path).unwrap();

        let mut bytes = fs::read(&archive_path).unwrap();
        bytes.truncate(bytes.len() - 2);
        fs::write(&archive_path, bytes).unwrap();

        let target = tempfile::tempdir().unwrap();
        let err = restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap_err();
        assert!(
            err.to_string().contains("integrity") || err.to_string().contains("eof"),
            "truncated zstd frame must be rejected, got: {err}"
        );
        assert!(!target.path().join("dist/out.js").exists());
    }

    #[test]
    fn restore_archive_rejects_corrupted_zstd_checksum() {
        let source = tempfile::tempdir().unwrap();
        fs::create_dir(source.path().join("dist")).unwrap();
        fs::write(source.path().join("dist/out.js"), "console.log('ok')\n").unwrap();
        let archive_dir = tempfile::tempdir().unwrap();
        let archive_path = archive_dir.path().join("outputs.tar.zst");
        create_archive(source.path(), &["dist/**".into()], &archive_path).unwrap();

        let mut bytes = fs::read(&archive_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&archive_path, bytes).unwrap();

        let target = tempfile::tempdir().unwrap();
        let err = restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap_err();
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("checksum") || msg.contains("integrity"),
            "corrupted zstd checksum must be rejected, got: {err}"
        );
        assert!(!target.path().join("dist/out.js").exists());
    }

    #[test]
    fn restore_archive_rejects_oversized_zstd_window_frame() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("wide-window.tar.zst");
        {
            let file = fs::File::create(&archive_path).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(file, 1).unwrap();
            enc.window_log(ARCHIVE_ZSTD_WINDOW_LOG_MAX + 1).unwrap();
            let mut builder = tar::Builder::new(enc);
            append_bytes(&mut builder, Path::new("dist/out.js"), b"hello").unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let target = tempfile::tempdir().unwrap();
        let err = restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap_err();
        assert!(
            !target.path().join("dist/out.js").exists(),
            "oversized zstd window must not restore outputs; err={err}"
        );
    }

    #[test]
    fn restore_archive_rejects_trailing_nonzero_data_after_tar_eof() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("trailing.tar.zst");
        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = archive_encoder(file, "task cache archive").unwrap();
            let mut builder = tar::Builder::new(enc);
            append_bytes(&mut builder, Path::new("dist/out.js"), b"hello").unwrap();
            let mut enc = builder.into_inner().unwrap();
            enc.write_all(b"smuggled trailing bytes").unwrap();
            enc.finish().unwrap();
        }

        let target = tempfile::tempdir().unwrap();
        let err = restore_archive(&archive_path, target.path(), &["dist/**".into()]).unwrap_err();
        assert!(
            err.to_string().contains("trailing data"),
            "trailing non-zero bytes after tar EOF must be rejected, got: {err}"
        );
        assert!(!target.path().join("dist/out.js").exists());
    }

    // -- glob pattern validation --

    #[test]
    fn validate_glob_rejects_parent_traversal() {
        assert!(!validate_glob_pattern("../../etc/passwd"));
        assert!(!validate_glob_pattern("../secret"));
        assert!(!validate_glob_pattern(".."));
        assert!(!validate_glob_pattern("..\\secret"));
        assert!(!validate_glob_pattern("dist\\..\\..\\secret"));
    }

    #[test]
    fn validate_glob_rejects_absolute_paths() {
        assert!(!validate_glob_pattern("/etc/shadow"));
        assert!(!validate_glob_pattern("/tmp/foo"));
        assert!(!validate_glob_pattern("C:\\temp\\foo"));
        assert!(!validate_glob_pattern("\\\\server\\share\\foo"));
    }

    #[test]
    fn validate_glob_rejects_embedded_traversal() {
        assert!(!validate_glob_pattern("src/../../etc/passwd"));
    }

    #[test]
    fn validate_glob_accepts_normal_patterns() {
        assert!(validate_glob_pattern("src/**"));
        assert!(validate_glob_pattern("dist/**/*"));
        assert!(validate_glob_pattern("*.js"));
        assert!(validate_glob_pattern("package.json"));
    }

    // -- cache directory permissions --

    #[cfg(unix)]
    #[test]
    fn cache_dir_permissions_are_700() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("restricted");
        fs::create_dir_all(&sub).unwrap();
        set_dir_permissions_restricted(&sub).unwrap();

        let perms = fs::metadata(&sub).unwrap().permissions();
        assert_eq!(
            perms.mode() & 0o777,
            0o700,
            "directory should have 0o700 permissions"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directory_durability_sync_accepts_a_capability_directory() {
        let directory = tempfile::tempdir().unwrap();
        let opened = Dir::open_ambient_dir(directory.path(), cap_std::ambient_authority()).unwrap();

        sync_open_directory(&opened).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn clean_cache_unlinks_directory_symlinks_without_touching_targets() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("tasks");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("stale-file"), "stale").unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("keep.txt"), "keep").unwrap();
        symlink(outside.path(), cache.join("linked-entry")).unwrap();

        assert_eq!(clean_cache_locked(&cache).unwrap(), 2);
        assert!(fs::read_dir(&cache).unwrap().next().is_none());
        assert_eq!(
            fs::read_to_string(outside.path().join("keep.txt")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_store_rejects_a_linked_task_cache_root() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        fs::create_dir(cache.root.cache_root()).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("sentinel"), "must-remain").unwrap();
        symlink(outside.path(), cache.root.cache_tasks()).unwrap();
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("output.txt"), "output").unwrap();

        let result = cache.store(
            "deadbeef",
            project.path(),
            "build",
            &["output.txt".into()],
            "",
            "",
            1,
        );

        assert!(result.is_err(), "a linked task cache root was accepted");
        assert_eq!(
            fs::read_to_string(outside.path().join("sentinel")).unwrap(),
            "must-remain"
        );
        assert!(!outside.path().join("deadbeef").exists());
    }

    #[cfg(unix)]
    #[test]
    fn cache_clean_rejects_a_linked_task_cache_root() {
        use std::os::unix::fs::symlink;

        let cache = TestCache::new();
        fs::create_dir(cache.root.cache_root()).unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("sentinel"), "must-remain").unwrap();
        symlink(outside.path(), cache.root.cache_tasks()).unwrap();

        let result = clean_cache_with_root(&cache.root);

        assert!(result.is_err(), "a linked task cache root was cleaned");
        assert_eq!(
            fs::read_to_string(outside.path().join("sentinel")).unwrap(),
            "must-remain"
        );
    }

    // -- cache key validation --

    #[test]
    fn cache_entry_dir_rejects_path_traversal_key() {
        let cache = TestCache::new();
        let result = cache_entry_dir_with_root(&cache.root, "../etc/passwd");
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("invalid cache key"),
            "should reject non-hex key, got: {err}"
        );
    }

    #[test]
    fn cache_entry_dir_rejects_empty_key() {
        let cache = TestCache::new();
        assert!(cache_entry_dir_with_root(&cache.root, "").is_err());
    }

    #[test]
    fn cache_entry_dir_accepts_valid_hex_key() {
        let cache = TestCache::new();
        let result = cache_entry_dir_with_root(&cache.root, "abcdef0123456789");
        assert!(result.is_ok());
    }

    #[test]
    fn double_star_glob_collects_direct_and_nested_outputs_without_duplicate_entries() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        fs::create_dir_all(root.join("dist/nested/deep")).unwrap();
        fs::write(root.join("dist/.hidden"), "dot").unwrap();
        fs::write(root.join("dist/top.js"), "top").unwrap();
        fs::write(root.join("dist/nested/mid.js"), "mid").unwrap();
        fs::write(root.join("dist/nested/deep/leaf.js"), "leaf").unwrap();

        assert_eq!(expand_glob_pattern("dist/**").as_ref(), "dist/**/*");
        assert_eq!(expand_glob_pattern("dist/*.js").as_ref(), "dist/*.js");

        let collected = collect_output_files(root, &["dist/**".to_string()]).unwrap();
        assert_eq!(
            collected,
            vec![
                PathBuf::from("dist/.hidden"),
                PathBuf::from("dist/nested/deep/leaf.js"),
                PathBuf::from("dist/nested/mid.js"),
                PathBuf::from("dist/top.js"),
            ]
        );

        let cache = TestCache::new();
        let key = "a1b2c3d4e5f60708";
        let globs = vec!["dist/**".to_string()];
        cache
            .store(key, root, "build", &globs, "ok", "", 5)
            .unwrap();
        fs::remove_dir_all(root.join("dist")).unwrap();
        let hit = cache.restore(key, root, &globs).expect("cache hit");
        assert_eq!(hit.meta.output_file_count, 4);
        assert_eq!(
            fs::read_to_string(root.join("dist/.hidden")).unwrap(),
            "dot"
        );
        assert_eq!(fs::read_to_string(root.join("dist/top.js")).unwrap(), "top");
        assert_eq!(
            fs::read_to_string(root.join("dist/nested/deep/leaf.js")).unwrap(),
            "leaf"
        );
    }

    #[test]
    fn legacy_unversioned_entries_are_purged_once_and_v2_entries_are_preserved() {
        let cache = TestCache::new();
        let legacy_key = unique_key("legacy-unversioned");
        let legacy_dir = cache.entry(&legacy_key);
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("stdout.log"), "leaked-old-secret").unwrap();
        fs::write(legacy_dir.join("stderr.log"), "old-err").unwrap();
        fs::write(legacy_dir.join("outputs.tar.gz"), b"old-archive").unwrap();
        fs::write(
            legacy_dir.join("meta.json"),
            format!(
                r#"{{"command":"build","cache_key":"{legacy_key}","duration_ms":1,"output_file_count":1}}"#
            ),
        )
        .unwrap();

        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/app.js"), "console.log(1)").unwrap();

        // First cache open purges the legacy unversioned entry and stamps `.format-version`.
        let v2_key = unique_key("fresh-v2-entry");
        cache
            .store(
                &v2_key,
                project.path(),
                "build",
                &["dist/**".into()],
                "fresh out",
                "",
                3,
            )
            .unwrap();
        assert!(
            !legacy_dir.exists(),
            "legacy unversioned entry must be purged on first open"
        );
        assert!(
            cache
                .root
                .cache_tasks()
                .join(CACHE_FORMAT_VERSION_FILE)
                .exists(),
            ".format-version marker must be written after one-time purge"
        );

        // Subsequent opens preserve v2 entries and verify version == CACHE_ENTRY_FORMAT_VERSION.
        fs::remove_dir_all(project.path().join("dist")).unwrap();
        let hit = cache
            .restore(&v2_key, project.path(), &["dist/**".into()])
            .expect("v2 entry must restore");
        assert_eq!(hit.meta.version, CACHE_ENTRY_FORMAT_VERSION);
        assert_eq!(hit.stdout, "fresh out");
    }

    #[test]
    fn store_and_remote_artifact_mask_active_secrets_in_logs() {
        let secret = "task-cache-secret-token-554433";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("CACHE_SECRET", secret),
        ]);
        let _guard = lpm_common::secret_mask::register_active_patterns(patterns);

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.txt"), "ok").unwrap();
        let key = unique_key("masked-logs");

        let StoredCacheEntry::Published(published) = cache
            .store(
                &key,
                project.path(),
                "build",
                &["dist/**".into()],
                &format!("stdout has {secret}\n"),
                &format!("stderr has {secret}\n"),
                5,
            )
            .unwrap()
        else {
            panic!("expected published entry");
        };

        let stored_stdout = fs::read_to_string(cache.entry(&key).join("stdout.log")).unwrap();
        let stored_stderr = fs::read_to_string(cache.entry(&key).join("stderr.log")).unwrap();
        assert_eq!(stored_stdout, "stdout has [hidden:CACHE_SECRET]\n");
        assert_eq!(stored_stderr, "stderr has [hidden:CACHE_SECRET]\n");

        // Also verify remote artifact logs are masked even if local files were rewritten.
        fs::write(
            cache.entry(&key).join("stdout.log"),
            format!("rewritten {secret}"),
        )
        .unwrap();
        let artifact_bytes = artifact::write_remote_artifact_from_local_entry_with_root(
            &cache.root,
            &published,
            Vec::new(),
        )
        .unwrap();
        let mut dec =
            archive_decoder(artifact_bytes.as_slice(), "test remote cache artifact").unwrap();
        let mut tar_bytes = Vec::new();
        std::io::Read::read_to_end(&mut dec, &mut tar_bytes).unwrap();
        let tar_text = String::from_utf8_lossy(&tar_bytes);
        assert!(!tar_text.contains(secret));
        assert!(tar_text.contains("[hidden:CACHE_SECRET]"));
    }

    #[test]
    fn masking_expansion_near_max_cache_log_bytes_stays_within_cap_and_restores() {
        let short_secret = "abcd1234";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value(
                "VERY_LONG_SECRET_ENV_VAR_NAME",
                short_secret,
            ),
        ]);
        let _guard = lpm_common::secret_mask::register_active_patterns(patterns);

        // Construct a log just under MAX_CACHE_LOG_BYTES whose masked form
        // expands past MAX_CACHE_LOG_BYTES.
        let unit = format!("{short_secret} ");
        let repeats = (MAX_CACHE_LOG_BYTES as usize - 1024) / unit.len();
        let mut raw_stdout = String::with_capacity(repeats * unit.len());
        for _ in 0..repeats {
            raw_stdout.push_str(&unit);
        }
        assert!((raw_stdout.len() as u64) <= MAX_CACHE_LOG_BYTES);

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.txt"), "ok").unwrap();
        let key = unique_key("masked-log-expansion");

        cache
            .store(
                &key,
                project.path(),
                "build",
                &["dist/**".into()],
                &raw_stdout,
                "",
                1,
            )
            .expect("expanded masked log must store within cap");
        let stored_len = fs::metadata(cache.entry(&key).join("stdout.log"))
            .unwrap()
            .len();
        assert!(stored_len <= MAX_CACHE_LOG_BYTES);

        let restored = cache
            .restore(&key, project.path(), &["dist/**".into()])
            .expect("stored capped masked log must restore cleanly");
        assert!(!restored.stdout.contains(short_secret));
        assert!(
            restored
                .stdout
                .contains("[hidden:VERY_LONG_SECRET_ENV_VAR_NAME]")
        );
    }

    #[test]
    fn concurrent_cache_opens_migrate_legacy_entries_once_without_error() {
        let cache = TestCache::new();
        let legacy_keys: Vec<String> = (0..4)
            .map(|idx| {
                let key = unique_key(&format!("concurrent-legacy-{idx}"));
                let dir = cache.entry(&key);
                fs::create_dir_all(&dir).unwrap();
                fs::write(
                    dir.join("meta.json"),
                    format!(
                        r#"{{"command":"build","cache_key":"{key}","duration_ms":1,"output_file_count":0}}"#
                    ),
                )
                .unwrap();
                key
            })
            .collect();

        let root_path = cache.root.root().to_path_buf();
        let threads = 8usize;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let root_path = root_path.clone();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let root = LpmRoot::from_dir(root_path);
                    barrier.wait();
                    open_task_cache(&root, true)
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().unwrap().unwrap().is_some());
        }
        for key in &legacy_keys {
            assert!(!cache.entry(key).exists());
        }
        assert!(
            cache
                .root
                .cache_tasks()
                .join(CACHE_FORMAT_VERSION_FILE)
                .exists()
        );
    }
}
