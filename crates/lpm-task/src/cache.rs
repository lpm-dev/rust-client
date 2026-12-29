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
                || name == std::ffi::OsStr::new(owned::OWNED_OUTPUTS_DIR_NAME)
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
#[expect(
    clippy::large_enum_variant,
    reason = "Hit is the hot-path variant returned directly by value on cache hits"
)]
pub enum LocalRestore {
    /// The entry's outputs were restored.
    Hit(CacheHit),
    /// Restoring would overwrite one or more files not owned by LPM (or edited
    /// since LPM wrote them); restore was aborted without modifying disk.
    Conflict(Vec<PathBuf>),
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
        LocalRestore::Conflict(paths) => Err(LpmError::Task(format!(
            "task cache restore aborted due to output conflict: {paths:?}"
        ))),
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
    restore_cache_with_root_and_task_if(
        &root,
        key,
        project_dir,
        None,
        output_globs,
        applies,
        validate,
    )
}

/// Restore the entry under `key` enforcing per-task owned-output safety.
pub fn restore_cache_for_task_if(
    key: &str,
    project_dir: &Path,
    task_name: &str,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    restore_cache_with_root_and_task_if(
        &root,
        key,
        project_dir,
        Some(task_name),
        output_globs,
        applies,
        validate,
    )
}

#[cfg(test)]
fn restore_cache_with_root(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    output_globs: &[String],
) -> Result<CacheHit, LpmError> {
    unconditional_hit(restore_cache_with_root_and_task_if(
        root,
        key,
        project_dir,
        None,
        output_globs,
        |_| true,
        |_| Ok(true),
    )?)
}

#[cfg(test)]
fn restore_cache_with_root_if(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
    restore_cache_with_root_and_task_if(
        root,
        key,
        project_dir,
        None,
        output_globs,
        applies,
        validate,
    )
}

/// Restores under the shared locks a store or clean waits for, so neither
/// replaces an entry the restore holds open, which Windows refuses. A
/// missing entry is answered before the project's lock is taken, so it
/// doesn't hold up restores in the project.
fn restore_cache_with_root_and_task_if(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    task_name: Option<&str>,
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
        restore_cache_locked_if(
            root,
            &entry,
            key,
            &project,
            task_name,
            output_globs,
            applies,
            validate,
        )
    })
}

fn validated_empty_dirs_for_project(
    meta: &CacheMeta,
    canonical_project: &Path,
    output_globs: &[String],
) -> Result<Vec<PathBuf>, LpmError> {
    if meta.output_empty_dirs.len() > MAX_CACHE_ARCHIVE_ENTRIES {
        return Err(LpmError::Task(format!(
            "task cache metadata empty directory count exceeds cap ({MAX_CACHE_ARCHIVE_ENTRIES})"
        )));
    }
    let output_matcher = crate::watch::OutputGlobs::new_expanding_bare_dirs_additive_in(
        canonical_project,
        output_globs,
    )
    .map_err(LpmError::Task)?;
    let mut short_named = ShortNamedDirectories::default();
    let mut git_directories = GitDirectories::default();
    let mut seen = HashSet::with_capacity(meta.output_empty_dirs.len());
    let mut dirs = Vec::with_capacity(meta.output_empty_dirs.len());
    for raw in &meta.output_empty_dirs {
        let rel = PathBuf::from(raw);
        validate_archive_path(&rel, "task cache metadata empty directory")?;
        let normalized = normalize_archive_path(&rel, "task cache metadata empty directory")?;
        if normalized != rel {
            return Err(LpmError::Task(format!(
                "task cache metadata contains non-normalized empty directory: {raw}"
            )));
        }
        if !seen.insert(normalized.clone()) {
            return Err(LpmError::Task(format!(
                "task cache metadata contains duplicate empty directory: {raw}"
            )));
        }
        if is_never_an_output(&normalized)
            || short_named.reaches_withheld(canonical_project, &normalized)
            || git_directories.contain(canonical_project, &normalized)
        {
            return Err(LpmError::Task(format!(
                "task cache metadata contains forbidden empty directory: {raw}"
            )));
        }
        if !output_matcher.contains(&normalized) && !output_matcher.contains_tree(&normalized) {
            return Err(LpmError::Task(format!(
                "task cache metadata contains empty directory outside declared outputs: {raw}"
            )));
        }
        dirs.push(normalized);
    }
    Ok(dirs)
}

#[expect(
    clippy::too_many_arguments,
    reason = "restore context requires root, entry, key, project, optional task ownership, globs, and callbacks"
)]
fn restore_cache_locked_if(
    root: &LpmRoot,
    entry: &OpenCacheEntry,
    key: &str,
    project: &OpenProject,
    task_name: Option<&str>,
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
    let empty_dirs = validated_empty_dirs_for_project(&meta, &project.path, output_globs)?;
    if meta.output_file_count > 0 && archive.is_none() {
        return Err(LpmError::Task(
            "cache entry is missing outputs archive".into(),
        ));
    }

    if output_globs.is_empty() && archive.is_none() && empty_dirs.is_empty() {
        verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;
        return if validate(&meta)? {
            if let Some(name) = task_name {
                owned::remove_owned_manifest_if_exists(root, &project.path, name);
            }
            Ok(LocalRestore::Hit(CacheHit {
                meta,
                stdout,
                stderr,
                untracked_outputs: Vec::new(),
                restored_files: Vec::new(),
                restored_empty_dirs: Vec::new(),
            }))
        } else {
            Ok(LocalRestore::Declined)
        };
    }

    let track_owned = !output_globs.is_empty();
    let owned_manifest = if track_owned {
        task_name.map(|name| owned::load_owned_manifest(root, &project.path, name))
    } else {
        None
    };
    let sibling_owned = owned::LazySiblingOwned::new(
        root,
        &project.path,
        track_owned.then_some(task_name).flatten(),
    );

    let mut validate = Some(validate);
    let outcome = if let Some(mut archive) = archive {
        match manifest::try_fast_noop_restore(
            root,
            entry,
            key,
            &mut archive,
            meta.output_file_count,
            project,
            output_globs,
            &empty_dirs,
            owned_manifest.as_ref(),
            &sibling_owned,
            track_owned,
            || validate.take().expect("validate called once")(&meta),
        )? {
            manifest::FastNoopAttempt::Resolved(fast_outcome) => fast_outcome,
            manifest::FastNoopAttempt::Fallback {
                sidecar_hashes,
                expected_archive,
            } => {
                let hash_staged_files = track_owned && sidecar_hashes.is_none();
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
                    &empty_dirs,
                    owned_manifest.as_ref(),
                    &sibling_owned,
                    hash_staged_files,
                    sidecar_hashes,
                    expected_archive,
                    || validate.take().expect("validate called once")(&meta),
                )?
            }
        }
    } else {
        restore::apply_empty_archive_restore_if(
            root,
            project,
            output_globs,
            &empty_dirs,
            owned_manifest.as_ref(),
            &sibling_owned,
            || validate.take().expect("validate called once")(&meta),
        )?
    };
    match outcome {
        restore::ApplyOutcome::Declined => Ok(LocalRestore::Declined),
        restore::ApplyOutcome::Conflict(paths) => Ok(LocalRestore::Conflict(paths)),
        restore::ApplyOutcome::Applied {
            restored_files,
            restored_hashes,
            untracked_outputs,
            precomputed_stamps,
        } => {
            let restored_file_stamps = if track_owned {
                let updated = owned::capture_manifest_for_files(
                    &project.path,
                    &restored_files,
                    &empty_dirs,
                    precomputed_stamps.as_ref(),
                    Some(&restored_hashes),
                );
                if let Some(name) = task_name {
                    owned::save_owned_manifest_if_changed(
                        root,
                        &project.path,
                        name,
                        owned_manifest.as_ref(),
                        &updated,
                    );
                }
                updated.entries.into_iter().collect()
            } else {
                Vec::new()
            };
            Ok(LocalRestore::Hit(CacheHit {
                meta,
                stdout,
                stderr,
                untracked_outputs,
                restored_files: restored_file_stamps,
                restored_empty_dirs: empty_dirs,
            }))
        }
    }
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
    /// The output directory contained pre-existing untouched files not owned by
    /// LPM, so publishing a partial entry was skipped to avoid restoring an
    /// incomplete artifact later.
    SkippedUnowned(Vec<String>),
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
        None,
        command,
        output_globs,
        None,
        stdout,
        stderr,
        duration_ms,
        folders_without_env_project,
        extra_patterns,
        publishable,
    )
}

/// Like [`store_cache_checked_with_patterns`], filtering outputs against
/// `pre_snapshot` and updating the local per-task owned-output manifest so
/// hand-written files never enter the cache archive.
#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload and pre-execution snapshot"
)]
pub fn store_cache_for_task_with_patterns<'a>(
    key: &str,
    project_dir: &Path,
    task_name: &str,
    command: &str,
    output_globs: &[String],
    pre_snapshot: &PreExecutionOutputSnapshot,
    child_claimed: &ChildClaimedOutputs,
    parent_claim_dirs: &[PathBuf],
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
        usize,
    ),
    LpmError,
> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    store_cache_with_root_and_patterns_counted_with_claims(
        &root,
        key,
        project_dir,
        Some(task_name),
        command,
        output_globs,
        Some(pre_snapshot),
        child_claimed,
        parent_claim_dirs,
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
        None,
        command,
        output_globs,
        None,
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
    task_name: Option<&str>,
    command: &str,
    output_globs: &[String],
    pre_snapshot: Option<&PreExecutionOutputSnapshot>,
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
    store_cache_with_root_and_patterns_counted(
        root,
        key,
        project_dir,
        task_name,
        command,
        output_globs,
        pre_snapshot,
        stdout,
        stderr,
        duration_ms,
        folders_without_env_project,
        extra_patterns,
        publishable,
    )
    .map(|(entry, out, err, _)| (entry, out, err))
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload"
)]
fn store_cache_with_root_and_patterns_counted<'a>(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    task_name: Option<&str>,
    command: &str,
    output_globs: &[String],
    pre_snapshot: Option<&PreExecutionOutputSnapshot>,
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
        usize,
    ),
    LpmError,
> {
    store_cache_with_root_and_patterns_counted_with_claims(
        root,
        key,
        project_dir,
        task_name,
        command,
        output_globs,
        pre_snapshot,
        &ChildClaimedOutputs::default(),
        &[],
        stdout,
        stderr,
        duration_ms,
        folders_without_env_project,
        extra_patterns,
        publishable,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "cache publication needs the complete entry payload, pre-execution snapshot, and child claims"
)]
fn store_cache_with_root_and_patterns_counted_with_claims<'a>(
    root: &LpmRoot,
    key: &str,
    project_dir: &Path,
    task_name: Option<&str>,
    command: &str,
    output_globs: &[String],
    pre_snapshot: Option<&PreExecutionOutputSnapshot>,
    child_claimed: &ChildClaimedOutputs,
    parent_claim_dirs: &[PathBuf],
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
        usize,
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
    let (selected_outputs, selected_empty_dirs, mut owned_manifest_update) = if !output_globs
        .is_empty()
        && let (Some(name), Some(snapshot)) = (task_name, pre_snapshot)
    {
        let previous = owned::load_owned_manifest(root, &canonical_project, name);
        let selected = owned::select_owned_outputs_after_run(
            root,
            &canonical_project,
            name,
            output_globs,
            snapshot,
            child_claimed,
        )?;
        let owned_file_stamps: Vec<(PathBuf, owned::OwnedFileStamp)> = selected
            .manifest
            .entries
            .iter()
            .map(|(path, stamp)| (path.clone(), *stamp))
            .collect();
        let empty_dir_paths: Vec<PathBuf> = selected
            .owned_empty_dirs
            .iter()
            .map(PathBuf::from)
            .collect();
        owned::write_child_claimed_outputs(
            parent_claim_dirs,
            &canonical_project,
            &owned_file_stamps,
            &empty_dir_paths,
        );
        if !selected.untouched_unowned_files.is_empty() {
            snapshot.finish_active_run();
            let mut manifest = selected.manifest;
            owned::populate_missing_windows_entry_identities(&canonical_project, &mut manifest);
            owned::save_owned_manifest_if_changed(
                root,
                &canonical_project,
                name,
                Some(&previous),
                &manifest,
            );
            let paths: Vec<String> = selected
                .untouched_unowned_files
                .iter()
                .map(|p| owned::path_display_slash(p))
                .collect();
            let count = selected.owned_files.len() + selected.owned_empty_dirs.len();
            return Ok((
                StoredCacheEntry::SkippedUnowned(paths),
                masked_stdout,
                masked_stderr,
                count,
            ));
        }
        (
            Some(selected.owned_files),
            Some(selected.owned_empty_dirs),
            Some((name, previous, selected.manifest)),
        )
    } else {
        if let Some(snapshot) = pre_snapshot {
            snapshot.finish_active_run();
        }
        if output_globs.is_empty()
            && let Some(name) = task_name
        {
            owned::remove_owned_manifest_if_exists(root, &canonical_project, name);
        }
        (None, None, None)
    };
    let archive_conflicts = std::cell::RefCell::new(Vec::<PathBuf>::new());
    let skip_without_contesting = std::cell::RefCell::new(Vec::<PathBuf>::new());
    let archived_hashes =
        std::cell::RefCell::new(std::collections::BTreeMap::<PathBuf, [u8; 32]>::new());
    let archived_identities = std::cell::RefCell::new(std::collections::BTreeMap::<
        PathBuf,
        owned::OwnedFileIdentity,
    >::new());
    let caller_rejected = std::cell::Cell::new(false);
    let cache = open_task_cache(root, true)?.expect("created task cache directory");
    let (entry, archived_total) = lpm_common::with_shared_lock(root.cache_clean_lock(), || {
        let _entry_lock =
            lpm_common::acquire_single_file_exclusive_lock(cache_entry_lock_path(root, key)?)?;
        let previous_manifest = owned_manifest_update.as_ref().map(|(_, prev, _)| prev);
        let current_entries = owned_manifest_update
            .as_ref()
            .map(|(_, _, manifest)| &manifest.entries);
        let carried_hashes = owned_manifest_update
            .as_ref()
            .map(|(_, _, manifest)| &manifest.content_hashes);
        // An entry another run stored is kept only while it names the same
        // folders: one a hit just turned down for a folder that has an env
        // project now is replaced by a run that names that folder no more,
        // without its archive being read.
        let names_the_same_folders = open_cache_entry(&cache, key)
            .and_then(|entry| read_cache_meta(&entry, key))
            .is_ok_and(|kept| kept.folders_without_env_project == folders_without_env_project);
        if names_the_same_folders && validate_local_cache_entry(&cache, key).is_ok() {
            if let Some(snapshot) = pre_snapshot {
                let final_concurrent = snapshot.collect_concurrent_sibling_state_and_finish();
                let check = owned::find_concurrent_sibling_conflicts(
                    &canonical_project,
                    &final_concurrent,
                    output_globs,
                    selected_outputs.as_deref().unwrap_or(&[]),
                    selected_empty_dirs.as_deref().unwrap_or(&[]),
                    previous_manifest,
                    current_entries,
                    None,
                    snapshot.pre_snapshot_files(),
                    snapshot.pre_run_bang_roots(),
                );
                if check.has_blockers() {
                    archive_conflicts.borrow_mut().extend(check.contested_paths);
                    skip_without_contesting
                        .borrow_mut()
                        .extend(check.skip_without_contesting);
                    let count = selected_outputs.as_ref().map_or(0, Vec::len)
                        + selected_empty_dirs.as_ref().map_or(0, Vec::len);
                    return Ok((StoredCacheEntry::Withdrawn, count));
                }
            }
            let count = selected_outputs.as_ref().map_or(0, Vec::len)
                + selected_empty_dirs.as_ref().map_or(0, Vec::len);
            return Ok((StoredCacheEntry::KeptExisting, count));
        }
        let _project_lock = lpm_common::acquire_single_file_shared_lock(
            canonical_project_restore_lock_path(root, &canonical_project),
        )?;
        let publishable_with_active_check = || {
            let caller_ok = publishable();
            if !caller_ok {
                caller_rejected.set(true);
            }
            if let Some(expected_hashes) = carried_hashes {
                let hashes_ref = archived_hashes.borrow();
                for (rel, &expected_hash) in expected_hashes {
                    if let Some(&archived_hash) = hashes_ref.get(rel)
                        && archived_hash != expected_hash
                    {
                        archive_conflicts.borrow_mut().push(rel.clone());
                    }
                }
            }
            if let Some(snapshot) = pre_snapshot {
                let final_concurrent = snapshot.collect_concurrent_sibling_state_and_finish();
                let hashes_ref = archived_hashes.borrow();
                let check = owned::find_concurrent_sibling_conflicts(
                    &canonical_project,
                    &final_concurrent,
                    output_globs,
                    selected_outputs.as_deref().unwrap_or(&[]),
                    selected_empty_dirs.as_deref().unwrap_or(&[]),
                    previous_manifest,
                    current_entries,
                    Some(&hashes_ref),
                    snapshot.pre_snapshot_files(),
                    snapshot.pre_run_bang_roots(),
                );
                if check.has_blockers() {
                    archive_conflicts.borrow_mut().extend(check.contested_paths);
                    skip_without_contesting
                        .borrow_mut()
                        .extend(check.skip_without_contesting);
                }
            }
            caller_ok
                && archive_conflicts.borrow().is_empty()
                && skip_without_contesting.borrow().is_empty()
        };
        store_cache_locked(
            key,
            &cache,
            &canonical_project,
            command,
            output_globs,
            selected_outputs.as_deref(),
            selected_empty_dirs.as_deref(),
            current_entries,
            &archive_conflicts,
            &archived_hashes,
            &archived_identities,
            &masked_stdout,
            &masked_stderr,
            duration_ms,
            folders_without_env_project,
            &publishable_with_active_check,
        )
        .map(|(published, total)| {
            (
                published.map_or(StoredCacheEntry::Withdrawn, StoredCacheEntry::Published),
                total,
            )
        })
    })?;
    if let Some(snapshot) = pre_snapshot {
        snapshot.finish_active_run();
    }
    let contested_conflicts = archive_conflicts.into_inner();
    let non_contested_skips = skip_without_contesting.into_inner();
    let recorded_hashes = archived_hashes.into_inner();
    let recorded_identities = archived_identities.into_inner();
    if !contested_conflicts.is_empty() || !non_contested_skips.is_empty() {
        if let Some((name, previous, mut manifest)) = owned_manifest_update.take() {
            let empty_pre = std::collections::HashMap::new();
            let pre_files = pre_snapshot.map_or(
                &empty_pre,
                owned::PreExecutionOutputSnapshot::pre_snapshot_files,
            );
            let captured_wall_clock_secs = pre_snapshot.map_or(
                0,
                owned::PreExecutionOutputSnapshot::captured_wall_clock_secs,
            );
            let mut contested_hash_queue = Vec::new();
            for rel in &contested_conflicts {
                manifest.entries.remove(rel);
                manifest.empty_dirs.remove(rel);
                manifest.content_hashes.remove(rel);
                manifest.entry_identities.remove(rel);
                let full = canonical_project.join(rel);
                if let Ok(meta) = std::fs::symlink_metadata(&full)
                    && let Some(stamp) = owned::OwnedFileStamp::from_metadata(&meta)
                {
                    let same_mtime = owned::same_mtime_as_known(
                        rel,
                        stamp,
                        Some(&previous),
                        pre_files,
                        captured_wall_clock_secs,
                    );
                    manifest.contested.insert(rel.clone(), stamp);
                    if let Some(id) =
                        owned::OwnedFileIdentity::from_path_and_metadata(&full, &meta, false)
                    {
                        manifest.contested_identities.insert(rel.clone(), id);
                    }
                    if same_mtime {
                        contested_hash_queue.push(rel.clone());
                    }
                }
            }
            for (rel, result) in
                owned::hash_files_blake3_parallel(&canonical_project, &contested_hash_queue)
            {
                if let Ok((live, open_id)) = result {
                    manifest.contested_hashes.insert(rel.clone(), live);
                    if let Some(id) = open_id {
                        manifest.contested_identities.insert(rel, id);
                    }
                }
            }
            for rel in &non_contested_skips {
                if previous.entries.get(rel) != manifest.entries.get(rel) {
                    manifest.entries.remove(rel);
                    manifest.content_hashes.remove(rel);
                    manifest.entry_identities.remove(rel);
                }
                if !previous.empty_dirs.contains(rel) {
                    manifest.empty_dirs.remove(rel);
                }
            }
            let non_contested_set: HashSet<&Path> =
                non_contested_skips.iter().map(PathBuf::as_path).collect();
            for (rel, digest) in &recorded_hashes {
                if manifest.entries.contains_key(rel) && !non_contested_set.contains(rel.as_path())
                {
                    manifest
                        .content_hashes
                        .entry(rel.clone())
                        .or_insert(*digest);
                }
            }
            for (rel, identity) in &recorded_identities {
                if manifest.entries.contains_key(rel) && !non_contested_set.contains(rel.as_path())
                {
                    manifest
                        .entry_identities
                        .entry(rel.clone())
                        .or_insert(*identity);
                }
            }
            owned::populate_missing_windows_entry_identities(&canonical_project, &mut manifest);
            owned::save_owned_manifest_if_changed(
                root,
                &canonical_project,
                name,
                Some(&previous),
                &manifest,
            );
        }
        if caller_rejected.get() {
            return Ok((entry, masked_stdout, masked_stderr, archived_total));
        }
        let mut paths: Vec<String> = contested_conflicts
            .iter()
            .chain(non_contested_skips.iter())
            .map(|p| owned::path_display_slash(p))
            .collect();
        paths.sort_unstable();
        paths.dedup();
        return Ok((
            StoredCacheEntry::SkippedUnowned(paths),
            masked_stdout,
            masked_stderr,
            archived_total,
        ));
    }
    if let Some((name, previous, mut manifest)) = owned_manifest_update {
        for (rel, digest) in recorded_hashes {
            if manifest.entries.contains_key(&rel) {
                manifest.content_hashes.insert(rel, digest);
            }
        }
        for (rel, identity) in recorded_identities {
            if manifest.entries.contains_key(&rel) {
                manifest.entry_identities.insert(rel, identity);
            }
        }
        owned::populate_missing_windows_entry_identities(&canonical_project, &mut manifest);
        owned::save_owned_manifest_if_changed(
            root,
            &canonical_project,
            name,
            Some(&previous),
            &manifest,
        );
    }
    Ok((entry, masked_stdout, masked_stderr, archived_total))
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
    explicit_files: Option<&[PathBuf]>,
    explicit_empty_dirs: Option<&[String]>,
    expected_stamps: Option<&std::collections::BTreeMap<PathBuf, owned::OwnedFileStamp>>,
    archive_conflicts: &std::cell::RefCell<Vec<PathBuf>>,
    archived_hashes: &std::cell::RefCell<std::collections::BTreeMap<PathBuf, [u8; 32]>>,
    archived_identities: &std::cell::RefCell<
        std::collections::BTreeMap<PathBuf, owned::OwnedFileIdentity>,
    >,
    stdout: &str,
    stderr: &str,
    duration_ms: u64,
    folders_without_env_project: &[FolderWithoutEnvProject],
    publishable: &dyn Fn() -> bool,
) -> Result<(Option<PublishedCacheEntry>, usize), LpmError> {
    let output_empty_dirs = match explicit_empty_dirs {
        Some(dirs) => dirs.to_vec(),
        None if output_globs.is_empty() => Vec::new(),
        None => collect_output_empty_dirs(project_dir, output_globs)?,
    };
    // The metadata is written last, once the outputs are counted, so its
    // largest size is checked before anything is written.
    cache_meta_json(&CacheMeta {
        version: CACHE_ENTRY_FORMAT_VERSION,
        command: command.to_string(),
        cache_key: key.to_string(),
        duration_ms,
        output_file_count: usize::MAX,
        output_empty_dirs: output_empty_dirs.clone(),
        folders_without_env_project: folders_without_env_project.to_vec(),
    })?;
    let mut archived_total = 0usize;
    let published = publish_cache_entry(cache, key, publishable, |open| {
        write_private_cache_file(open, "stdout.log", stdout.as_bytes())?;
        write_private_cache_file(open, "stderr.log", stderr.as_bytes())?;
        let output_file_count = if output_globs.is_empty() {
            0
        } else {
            let mut archive = create_private_cache_file(open, OUTPUTS_ARCHIVE_NAME)?;
            let mut changed = Vec::new();
            let mut identities = std::collections::BTreeMap::new();
            let (count, output_manifest) = create_archive_in_file_with_manifest(
                key,
                project_dir,
                output_globs,
                explicit_files,
                expected_stamps,
                Some(&mut changed),
                Some(&mut identities),
                &mut archive,
            )?;
            if !changed.is_empty() {
                archive_conflicts.borrow_mut().extend(changed);
                return Ok(());
            }
            {
                let mut hashes = archived_hashes.borrow_mut();
                for entry in &output_manifest.entries {
                    hashes.insert(entry.relative.clone(), entry.blake3);
                }
            }
            archived_identities.borrow_mut().extend(identities);
            if let Some(manifest_bytes) = output_manifest.encode() {
                write_private_cache_file(open, manifest::OUTPUTS_MANIFEST_NAME, &manifest_bytes)?;
            }
            count
        };
        archived_total = output_file_count + output_empty_dirs.len();
        write_cache_meta(
            open,
            &CacheMeta {
                version: CACHE_ENTRY_FORMAT_VERSION,
                command: command.to_string(),
                cache_key: key.to_string(),
                duration_ms,
                output_file_count,
                output_empty_dirs,
                folders_without_env_project: folders_without_env_project.to_vec(),
            },
        )
    })?;
    Ok((published, archived_total))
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
    let output_empty_dirs = collect_output_empty_dirs(args.project_dir, args.output_globs)?;

    let meta = CacheMeta {
        version: CACHE_ENTRY_FORMAT_VERSION,
        command: args.command.to_string(),
        cache_key: args.key.to_string(),
        duration_ms: args.duration_ms,
        output_file_count,
        output_empty_dirs,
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

pub fn restore_remote_artifact_for_task_if(
    expected_key: &str,
    artifact: std::fs::File,
    project_dir: &Path,
    task_name: &str,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    restore_remote_artifact_file_with_root_and_task_if(
        &root,
        expected_key,
        artifact,
        project_dir,
        Some(task_name),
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
    unconditional_hit(restore_remote_artifact_file_with_root_and_task_if(
        root,
        expected_key,
        artifact,
        project_dir,
        None,
        output_globs,
        |_| true,
        |_| Ok(true),
    )?)
}

fn restore_remote_artifact_file_with_root_if(
    root: &LpmRoot,
    expected_key: &str,
    artifact: std::fs::File,
    project_dir: &Path,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<Option<CacheHit>, LpmError> {
    match restore_remote_artifact_file_with_root_and_task_if(
        root,
        expected_key,
        artifact,
        project_dir,
        None,
        output_globs,
        applies,
        validate,
    )? {
        LocalRestore::Hit(hit) => Ok(Some(hit)),
        LocalRestore::Declined | LocalRestore::Missing | LocalRestore::Conflict(_) => Ok(None),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "remote restore carries root, key, artifact, project, optional task ownership, globs, and callbacks"
)]
fn restore_remote_artifact_file_with_root_and_task_if(
    root: &LpmRoot,
    expected_key: &str,
    mut artifact: std::fs::File,
    project_dir: &Path,
    task_name: Option<&str>,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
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
            task_name,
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

#[expect(
    clippy::too_many_arguments,
    reason = "remote restore carries root, key, artifact, project, optional task ownership, globs, and callbacks"
)]
fn restore_remote_artifact_locked_if(
    root: &LpmRoot,
    expected_key: &str,
    file: std::fs::File,
    project: &OpenProject,
    task_name: Option<&str>,
    output_globs: &[String],
    applies: impl FnOnce(&CacheMeta) -> bool,
    validate: impl FnOnce(&CacheMeta) -> Result<bool, LpmError>,
) -> Result<LocalRestore, LpmError> {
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
            None => staged.insert(StagedOutputs::new_with_project_and_hashing(
                root,
                project,
                !output_globs.is_empty(),
            )?),
        };
        staging.append(&mut entry, &header, rel)?;
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    if refused.is_some() {
        return Ok(LocalRestore::Declined);
    }
    finish_archive_stream(dec, "remote cache artifact")?;

    let meta = meta.ok_or_else(|| {
        LpmError::Task("remote cache artifact is missing .lpm-cache/meta.json".into())
    })?;
    let staged_file_count = staged.as_ref().map_or(0, StagedOutputs::file_count);
    if meta.output_file_count != staged_file_count {
        return Err(LpmError::Task(format!(
            "remote cache artifact output count mismatch (expected {}, found {staged_file_count})",
            meta.output_file_count,
        )));
    }
    let stdout = stdout.ok_or_else(|| {
        LpmError::Task("remote cache artifact is missing .lpm-cache/stdout.log".into())
    })?;
    let stderr = stderr.ok_or_else(|| {
        LpmError::Task("remote cache artifact is missing .lpm-cache/stderr.log".into())
    })?;

    let empty_dirs = validated_empty_dirs_for_project(&meta, &project.path, output_globs)?;
    if staged.is_none() && output_globs.is_empty() && empty_dirs.is_empty() {
        verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;
        return if validate(&meta)? {
            if let Some(name) = task_name {
                owned::remove_owned_manifest_if_exists(root, &project.path, name);
            }
            Ok(LocalRestore::Hit(CacheHit {
                meta,
                stdout,
                stderr,
                untracked_outputs: Vec::new(),
                restored_files: Vec::new(),
                restored_empty_dirs: Vec::new(),
            }))
        } else {
            Ok(LocalRestore::Declined)
        };
    }

    let track_owned = !output_globs.is_empty();
    let owned_manifest = if track_owned {
        task_name.map(|name| owned::load_owned_manifest(root, &project.path, name))
    } else {
        None
    };
    let sibling_owned = owned::LazySiblingOwned::new(
        root,
        &project.path,
        track_owned.then_some(task_name).flatten(),
    );
    let outcome = match staged {
        Some(staged_outputs) => staged_outputs.apply_if_with_options(
            output_globs,
            &empty_dirs,
            owned_manifest.as_ref(),
            &sibling_owned,
            || validate(&meta),
        )?,
        None => restore::apply_empty_archive_restore_if(
            root,
            project,
            output_globs,
            &empty_dirs,
            owned_manifest.as_ref(),
            &sibling_owned,
            || validate(&meta),
        )?,
    };
    match outcome {
        restore::ApplyOutcome::Declined => Ok(LocalRestore::Declined),
        restore::ApplyOutcome::Conflict(paths) => Ok(LocalRestore::Conflict(paths)),
        restore::ApplyOutcome::Applied {
            restored_files,
            restored_hashes,
            untracked_outputs,
            precomputed_stamps,
        } => {
            let restored_file_stamps = if track_owned {
                let updated = owned::capture_manifest_for_files(
                    &project.path,
                    &restored_files,
                    &empty_dirs,
                    precomputed_stamps.as_ref(),
                    Some(&restored_hashes),
                );
                if let Some(name) = task_name {
                    owned::save_owned_manifest_if_changed(
                        root,
                        &project.path,
                        name,
                        owned_manifest.as_ref(),
                        &updated,
                    );
                }
                updated.entries.into_iter().collect()
            } else {
                Vec::new()
            };
            Ok(LocalRestore::Hit(CacheHit {
                meta,
                stdout,
                stderr,
                untracked_outputs,
                restored_files: restored_file_stamps,
                restored_empty_dirs: empty_dirs,
            }))
        }
    }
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
    let removed = clear_open_directory_preserving(
        dir,
        true,
        Some(std::ffi::OsStr::new(owned::OWNED_OUTPUTS_DIR_NAME)),
    )?;
    owned::prune_stale_owned_manifests(dir)?;
    Ok(removed)
}

fn clean_open_cache_ephemeral(dir: &Dir) -> Result<u64, LpmError> {
    clear_open_directory(dir, false)
}

fn clear_open_directory(dir: &Dir, durable: bool) -> Result<u64, LpmError> {
    clear_open_directory_preserving(dir, durable, None)
}

fn clear_open_directory_preserving(
    dir: &Dir,
    durable: bool,
    preserve_name: Option<&std::ffi::OsStr>,
) -> Result<u64, LpmError> {
    let mut count = 0u64;
    for entry in dir.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        if preserve_name.is_some_and(|keep| name == keep) {
            continue;
        }
        remove_open_directory_entry_inner(dir, &name, durable)?;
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
    /// Untracked or user-modified files present in the output directory that
    /// were preserved untouched on cache hit.
    pub untracked_outputs: Vec<String>,
    /// Files restored or confirmed by this cache hit with their live stamps,
    /// relative to the project.
    pub restored_files: Vec<(PathBuf, owned::OwnedFileStamp)>,
    /// Empty output directories restored or confirmed by this cache hit.
    pub restored_empty_dirs: Vec<PathBuf>,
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
    /// Relative paths of empty output directories produced by the task, stored
    /// with forward slashes and restored alongside output files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_empty_dirs: Vec<String>,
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
    create_archive_in_file_with_manifest(
        "0",
        project_dir,
        output_globs,
        None,
        None,
        None,
        None,
        file,
    )
    .map(|(count, _)| count)
}

#[expect(
    clippy::too_many_arguments,
    reason = "archive builder needs key, project dir, globs, explicit files, expected stamps, conflict sink, identity map, and output file"
)]
fn create_archive_in_file_with_manifest(
    cache_key: &str,
    project_dir: &Path,
    output_globs: &[String],
    explicit_files: Option<&[PathBuf]>,
    expected_stamps: Option<&std::collections::BTreeMap<PathBuf, owned::OwnedFileStamp>>,
    changed_during_archive: Option<&mut Vec<PathBuf>>,
    archived_identities: Option<&mut std::collections::BTreeMap<PathBuf, owned::OwnedFileIdentity>>,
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
        explicit_files,
        expected_stamps,
        changed_during_archive,
        None,
        Some(&mut manifest_entries),
        archived_identities,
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

#[expect(
    clippy::too_many_arguments,
    reason = "archive appender needs builder, project dir, globs, explicit files, expected stamps, conflict sink, prefix, and manifest"
)]
fn append_output_files_with_manifest<W: Write>(
    builder: &mut tar::Builder<W>,
    project_dir: &Path,
    output_globs: &[String],
    explicit_files: Option<&[PathBuf]>,
    expected_stamps: Option<&std::collections::BTreeMap<PathBuf, owned::OwnedFileStamp>>,
    changed_during_archive: Option<&mut Vec<PathBuf>>,
    archive_prefix: Option<&Path>,
    manifest_entries: Option<&mut Vec<manifest::OutputManifestEntry>>,
    archived_identities: Option<&mut std::collections::BTreeMap<PathBuf, owned::OwnedFileIdentity>>,
) -> Result<usize, LpmError> {
    let canonical_project = std::fs::canonicalize(project_dir).map_err(|error| {
        LpmError::Task(format!(
            "failed to resolve task output project directory {}: {error}",
            project_dir.display()
        ))
    })?;
    let project = Dir::open_ambient_dir(&canonical_project, cap_std::ambient_authority())?;
    let collected;
    let output_files: &[PathBuf] = match explicit_files {
        Some(files) => files,
        None => {
            collected = collect_output_files(project_dir, output_globs)?;
            &collected
        }
    };

    append_collected_output_files_with_manifest(
        builder,
        project_dir,
        &project,
        output_files,
        expected_stamps,
        changed_during_archive,
        archive_prefix,
        manifest_entries,
        archived_identities,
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
        None,
        None,
        archive_prefix,
        None,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "archive appender needs builder, project dir, open dir, files, expected stamps, conflict sink, prefix, manifest, and identity map"
)]
fn append_collected_output_files_with_manifest<W: Write>(
    builder: &mut tar::Builder<W>,
    project_dir: &Path,
    project: &Dir,
    output_files: &[PathBuf],
    expected_stamps: Option<&std::collections::BTreeMap<PathBuf, owned::OwnedFileStamp>>,
    mut changed_during_archive: Option<&mut Vec<PathBuf>>,
    archive_prefix: Option<&Path>,
    mut manifest_entries: Option<&mut Vec<manifest::OutputManifestEntry>>,
    mut archived_identities: Option<
        &mut std::collections::BTreeMap<PathBuf, owned::OwnedFileIdentity>,
    >,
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
        let (mut source, metadata) = match open_project_file_nofollow_classified(
            project,
            &mut cached_parent,
            relative,
            "task output",
        ) {
            Ok(opened) => opened,
            Err(OpenProjectFileError::ConcurrentChange(_)) if expected_stamps.is_some() => {
                if let Some(changed) = changed_during_archive.as_deref_mut() {
                    changed.push(relative.clone());
                    return Ok(());
                }
                return Err(LpmError::Task(format!(
                    "task output changed before archiving: {}",
                    project_dir.join(relative).display()
                )));
            }
            Err(
                OpenProjectFileError::ConcurrentChange(error) | OpenProjectFileError::Fatal(error),
            ) => return Err(error),
        };
        if let Some(stamps) = expected_stamps
            && stamps.get(relative) != owned::OwnedFileStamp::from_metadata(&metadata).as_ref()
        {
            if let Some(changed) = changed_during_archive.as_deref_mut() {
                changed.push(relative.clone());
                return Ok(());
            }
            return Err(LpmError::Task(format!(
                "task output changed before archiving: {}",
                project_dir.join(relative).display()
            )));
        }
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
        if let Some(identities) = archived_identities.as_mut()
            && let Some(file_id) =
                owned::OwnedFileIdentity::from_open_file_and_metadata(&source, &final_metadata)
        {
            identities.insert(relative.clone(), file_id);
        }
    }

    Ok(())
}

/// Returns true when a glob pattern names a directory (trailing slash or a
/// literal final path segment with no wildcard characters) so matching a
/// directory expands to its subtree.
pub(crate) fn pattern_targets_directory_tree(pattern: &str) -> bool {
    if pattern.ends_with('/') || (cfg!(windows) && pattern.ends_with('\\')) {
        return true;
    }
    let last = pattern
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("");
    !last.is_empty() && !last.contains(['*', '?', '{'])
}

fn collect_output_subtree(
    project_dir: &Path,
    dir_path: &Path,
    relative_dir: &Path,
    files: &mut HashSet<PathBuf>,
    short_named: &mut ShortNamedDirectories,
    git_directories: &mut GitDirectories,
) -> Result<(), LpmError> {
    let entries = std::fs::read_dir(dir_path).map_err(|error| {
        LpmError::Task(format!(
            "failed to read task output directory {}: {error}",
            dir_path.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            LpmError::Task(format!(
                "failed to read task output directory {}: {error}",
                dir_path.display()
            ))
        })?;
        let path = entry.path();
        let relative = relative_dir.join(entry.file_name());
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            LpmError::Task(format!(
                "failed to inspect task output {}: {error}",
                path.display()
            ))
        })?;
        if lpm_common::is_symlink_or_junction(&metadata) {
            return Err(LpmError::Task(format!(
                "task output must not be a symlink or junction: {}",
                path.display()
            )));
        }
        if is_never_an_output(&relative)
            || short_named.reaches_withheld(project_dir, &relative)
            || git_directories.contain(project_dir, &relative)
        {
            continue;
        }
        if metadata.is_dir() {
            collect_output_subtree(
                project_dir,
                &path,
                &relative,
                files,
                short_named,
                git_directories,
            )?;
        } else if metadata.is_file() {
            validate_archive_path(&relative, "task output")?;
            if files.insert(relative) && files.len() > MAX_CACHE_ARCHIVE_ENTRIES {
                return Err(LpmError::Task(format!(
                    "task output set exceeds entry-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
                )));
            }
        }
    }
    Ok(())
}

fn collect_empty_dirs_in_subtree(
    project_dir: &Path,
    dir_path: &Path,
    relative_dir: &Path,
    empty_dirs: &mut HashSet<String>,
    short_named: &mut ShortNamedDirectories,
    git_directories: &mut GitDirectories,
) -> Result<bool, LpmError> {
    let entries = std::fs::read_dir(dir_path).map_err(|error| {
        LpmError::Task(format!(
            "failed to read task output directory {}: {error}",
            dir_path.display()
        ))
    })?;
    let mut has_any_entry = false;
    for entry in entries {
        let entry = entry.map_err(|error| {
            LpmError::Task(format!(
                "failed to read task output directory {}: {error}",
                dir_path.display()
            ))
        })?;
        has_any_entry = true;
        let path = entry.path();
        let relative = relative_dir.join(entry.file_name());
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            LpmError::Task(format!(
                "failed to inspect task output {}: {error}",
                path.display()
            ))
        })?;
        if lpm_common::is_symlink_or_junction(&metadata) {
            continue;
        }
        if is_never_an_output(&relative)
            || short_named.reaches_withheld(project_dir, &relative)
            || git_directories.contain(project_dir, &relative)
        {
            continue;
        }
        if metadata.is_dir() {
            collect_empty_dirs_in_subtree(
                project_dir,
                &path,
                &relative,
                empty_dirs,
                short_named,
                git_directories,
            )?;
        }
    }
    if !has_any_entry {
        validate_archive_path(relative_dir, "task output directory")?;
        if empty_dirs.insert(owned::path_display_slash(relative_dir))
            && empty_dirs.len() > MAX_CACHE_ARCHIVE_ENTRIES
        {
            return Err(LpmError::Task(format!(
                "task empty output directory set exceeds entry-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
            )));
        }
    }
    Ok(has_any_entry)
}

pub(crate) fn literal_glob_root_prefix(pattern: &str) -> Option<(&str, bool)> {
    let mut stripped = pattern;
    loop {
        if let Some(rest) = stripped.strip_prefix("./") {
            stripped = rest;
        } else if let Some(rest) = stripped.strip_prefix(".\\") {
            stripped = rest;
        } else {
            break;
        }
    }
    let has_trailing_slash = stripped.ends_with('/') || stripped.ends_with('\\');
    let trimmed = stripped.trim_end_matches(['/', '\\']);
    let (prefix, dir_only) = if let Some(prefix) = trimmed
        .strip_suffix("/**/*")
        .or_else(|| trimmed.strip_suffix("\\**\\*"))
    {
        (prefix, true)
    } else if let Some(prefix) = trimmed
        .strip_suffix("/**")
        .or_else(|| trimmed.strip_suffix("\\**"))
    {
        (prefix, true)
    } else {
        (trimmed, has_trailing_slash)
    };
    if prefix.is_empty() || prefix == "." || prefix.contains(['*', '?', '{', '}']) {
        return None;
    }
    Some((prefix, dir_only))
}

fn is_ascii_char_range(left: u8, right: u8) -> bool {
    (left.is_ascii_lowercase() && right.is_ascii_lowercase() && left <= right)
        || (left.is_ascii_uppercase() && right.is_ascii_uppercase() && left <= right)
        || (left.is_ascii_digit() && right.is_ascii_digit() && left <= right)
}

fn is_glob_char_class_range_body(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || !bytes.contains(&b'-') {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return true;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'-' {
            continue;
        }
        let left = bytes[idx - 1];
        let right = bytes[idx + 1];
        if !is_ascii_char_range(left, right) {
            continue;
        }
        if left.is_ascii_digit() && right.is_ascii_digit() {
            return true;
        }
        let left_seg_len = idx
            - bytes[..idx]
                .iter()
                .rposition(|&c| c == b'-')
                .map_or(0, |pos| pos + 1);
        let right_seg_len = bytes[idx + 1..]
            .iter()
            .position(|&c| c == b'-')
            .unwrap_or(bytes.len() - (idx + 1));
        if left_seg_len == 1 || right_seg_len == 1 {
            return true;
        }
    }
    false
}

fn is_route_param_ident(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if let Some((left, right)) = s.split_once('=') {
        return !left.is_empty()
            && !right.is_empty()
            && !is_glob_char_class_range_body(left)
            && left
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && right
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    if is_glob_char_class_range_body(s) {
        return false;
    }
    if s.contains('-') {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() < 2
            || parts.iter().any(|p| p.is_empty())
            || parts.iter().all(|p| p.len() == 1)
        {
            return false;
        }
        return parts
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    }
    s.len() >= 2 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_route_style_bracket_segment(segment: &str) -> bool {
    if !segment.contains('[') || !segment.contains(']') {
        return false;
    }
    if let Some(rest) = segment.strip_prefix("[[")
        && let Some((body, suffix)) = rest.split_once("]]")
        && suffix.is_empty()
        && !body.contains(['[', ']'])
    {
        let inner = body.strip_prefix("...").unwrap_or(body);
        return is_route_param_ident(inner);
    }
    let Some(rest) = segment.strip_prefix('[') else {
        return false;
    };
    let Some((body, suffix)) = rest.split_once(']') else {
        return false;
    };
    if !suffix.is_empty() {
        return false;
    }
    if body.is_empty() || body.contains(['[', ']']) || body.starts_with(['!', '^']) {
        return false;
    }
    if let Some(catch_all) = body.strip_prefix("...") {
        return !catch_all.is_empty()
            && catch_all
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    }
    is_route_param_ident(body)
}

pub(crate) fn is_route_style_literal_brackets(path: &str) -> bool {
    let mut saw_bracket_segment = false;
    for segment in path.split(['/', '\\']) {
        if !segment.contains(['[', ']']) {
            continue;
        }
        if !is_route_style_bracket_segment(segment) {
            return false;
        }
        saw_bracket_segment = true;
    }
    saw_bracket_segment
}

pub(crate) fn collect_output_empty_dirs(
    project_dir: &Path,
    output_globs: &[String],
) -> Result<Vec<String>, LpmError> {
    let mut empty_dirs = HashSet::new();
    let mut short_named = ShortNamedDirectories::default();
    let mut git_directories = GitDirectories::default();
    let glob_root = lpm_common::project_glob::project_glob_root(project_dir);

    for pattern in output_globs {
        lpm_common::validate_project_glob(pattern).map_err(|reason| {
            LpmError::Task(format!("invalid output glob {pattern:?}: {reason}"))
        })?;
        if let Some((root_prefix, _dir_only)) = literal_glob_root_prefix(pattern) {
            let rel_root = Path::new(root_prefix);
            let full_root = project_dir.join(rel_root);
            if let Ok(meta) = std::fs::symlink_metadata(&full_root) {
                if !lpm_common::is_symlink_or_junction(&meta)
                    && meta.is_dir()
                    && !is_never_an_output(rel_root)
                    && !short_named.reaches_withheld(project_dir, rel_root)
                    && !git_directories.contain(project_dir, rel_root)
                {
                    collect_empty_dirs_in_subtree(
                        project_dir,
                        &full_root,
                        rel_root,
                        &mut empty_dirs,
                        &mut short_named,
                        &mut git_directories,
                    )?;
                }
                continue;
            }
            if !root_prefix.contains(['[', ']']) {
                continue;
            }
        }
        let expand_dirs = pattern_targets_directory_tree(pattern);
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
            if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_dir() {
                continue;
            }
            if is_never_an_output(relative)
                || short_named.reaches_withheld(project_dir, relative)
                || git_directories.contain(project_dir, relative)
            {
                continue;
            }
            if expand_dirs {
                collect_empty_dirs_in_subtree(
                    project_dir,
                    &entry,
                    relative,
                    &mut empty_dirs,
                    &mut short_named,
                    &mut git_directories,
                )?;
            } else {
                let is_empty = std::fs::read_dir(&entry)
                    .map_err(|error| {
                        LpmError::Task(format!(
                            "failed to read task output directory {}: {error}",
                            entry.display()
                        ))
                    })?
                    .next()
                    .is_none();
                if is_empty {
                    validate_archive_path(relative, "task output directory")?;
                    if empty_dirs.insert(owned::path_display_slash(relative))
                        && empty_dirs.len() > MAX_CACHE_ARCHIVE_ENTRIES
                    {
                        return Err(LpmError::Task(format!(
                            "task empty output directory set exceeds entry-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
                        )));
                    }
                }
            }
        }
    }

    let mut dirs: Vec<_> = empty_dirs.into_iter().collect();
    dirs.sort_unstable();
    Ok(dirs)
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
        if let Some((root_prefix, dir_only)) = literal_glob_root_prefix(pattern) {
            let rel_root = Path::new(root_prefix);
            let full_root = project_dir.join(rel_root);
            if let Ok(meta) = std::fs::symlink_metadata(&full_root) {
                if is_never_an_output(rel_root)
                    || short_named.reaches_withheld(project_dir, rel_root)
                    || git_directories.contain(project_dir, rel_root)
                {
                    continue;
                }
                if lpm_common::is_symlink_or_junction(&meta) {
                    let escapes_project = std::fs::canonicalize(project_dir)
                        .ok()
                        .zip(std::fs::canonicalize(&full_root).ok())
                        .is_some_and(|(proj, target)| !target.starts_with(&proj));
                    if escapes_project {
                        return Err(LpmError::Task(format!(
                            "task output symlink escapes outside project: {}",
                            full_root.display()
                        )));
                    }
                    return Err(LpmError::Task(format!(
                        "task output must not be a symlink or junction: {}",
                        full_root.display()
                    )));
                }
                if meta.is_dir() {
                    collect_output_subtree(
                        project_dir,
                        &full_root,
                        rel_root,
                        &mut files,
                        &mut short_named,
                        &mut git_directories,
                    )?;
                } else if meta.is_file() && !dir_only {
                    validate_archive_path(rel_root, "task output")?;
                    if files.insert(rel_root.to_path_buf())
                        && files.len() > MAX_CACHE_ARCHIVE_ENTRIES
                    {
                        return Err(LpmError::Task(format!(
                            "task output set exceeds entry-count cap ({MAX_CACHE_ARCHIVE_ENTRIES} entries)"
                        )));
                    }
                }
                continue;
            }
            if !root_prefix.contains(['[', ']']) {
                continue;
            }
        }
        let expand_dirs = pattern_targets_directory_tree(pattern);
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
            if metadata.is_dir() && expand_dirs {
                if !is_never_an_output(relative)
                    && !short_named.reaches_withheld(project_dir, relative)
                    && !git_directories.contain(project_dir, relative)
                {
                    collect_output_subtree(
                        project_dir,
                        &entry,
                        relative,
                        &mut files,
                        &mut short_named,
                        &mut git_directories,
                    )?;
                }
                continue;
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

enum OpenProjectFileError {
    ConcurrentChange(LpmError),
    Fatal(LpmError),
}

fn is_concurrent_output_open_error(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        return false;
    }
    if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::NotADirectory
            | std::io::ErrorKind::IsADirectory
    ) {
        return true;
    }
    #[cfg(target_os = "macos")]
    if error.raw_os_error() == Some(62) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if error.raw_os_error() == Some(40) {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(32 | 33 | 681 | 1920 | 1921)) {
        return true;
    }
    false
}

fn open_project_file_nofollow_cached(
    project: &Dir,
    cached_parent: &mut Option<(PathBuf, Dir)>,
    relative: &Path,
    label: &str,
) -> Result<(std::fs::File, std::fs::Metadata), LpmError> {
    open_project_file_nofollow_classified(project, cached_parent, relative, label).map_err(
        |error| match error {
            OpenProjectFileError::ConcurrentChange(err) | OpenProjectFileError::Fatal(err) => err,
        },
    )
}

fn open_project_file_nofollow_classified(
    project: &Dir,
    cached_parent: &mut Option<(PathBuf, Dir)>,
    relative: &Path,
    label: &str,
) -> Result<(std::fs::File, std::fs::Metadata), OpenProjectFileError> {
    let parent_path = relative.parent().unwrap_or_else(|| Path::new(""));
    let file_name = relative.file_name().ok_or_else(|| {
        OpenProjectFileError::Fatal(LpmError::Task(format!("invalid empty {label} path")))
    })?;
    let reuse_cached = cached_parent
        .as_ref()
        .is_some_and(|(cached_path, _)| cached_path == parent_path);
    if !reuse_cached {
        let mut parent = project
            .try_clone()
            .map_err(|error| OpenProjectFileError::Fatal(LpmError::Io(error)))?;
        for component in parent_path.components() {
            let Component::Normal(name) = component else {
                return Err(OpenProjectFileError::Fatal(LpmError::Task(format!(
                    "invalid {label} path: {}",
                    relative.display()
                ))));
            };
            parent = parent.open_dir_nofollow(name).map_err(|error| {
                let is_concurrent = is_concurrent_output_open_error(&error);
                let lpm_err = LpmError::Task(format!(
                    "{label} parent is unsafe or resolves outside project at {}: {error}",
                    relative.display()
                ));
                if is_concurrent {
                    OpenProjectFileError::ConcurrentChange(lpm_err)
                } else {
                    OpenProjectFileError::Fatal(lpm_err)
                }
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
            let is_concurrent = is_concurrent_output_open_error(&error);
            let lpm_err = LpmError::Task(format!(
                "failed to open {label} {} without following links: {error}",
                relative.display()
            ));
            if is_concurrent {
                OpenProjectFileError::ConcurrentChange(lpm_err)
            } else {
                OpenProjectFileError::Fatal(lpm_err)
            }
        })?
        .into_std();
    let metadata = file
        .metadata()
        .map_err(|error| OpenProjectFileError::Fatal(LpmError::Io(error)))?;
    if !metadata.is_file() {
        return Err(OpenProjectFileError::ConcurrentChange(LpmError::Task(
            format!("{label} is not a real file: {}", relative.display()),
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
    if pattern == "**" || pattern.ends_with("/**") || (cfg!(windows) && pattern.ends_with("\\**")) {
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
mod owned;
mod restore;

pub use artifact::{store_cache_from_remote_artifact, write_remote_artifact_from_local_entry};
pub use owned::{
    ChildClaimedOutputs, PreExecutionOutputSnapshot, read_child_claimed_outputs,
    record_uncached_task_outputs, remove_owned_manifest_if_exists_for_project,
    write_child_claimed_outputs,
};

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
                output_empty_dirs: Vec::new(),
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
                output_empty_dirs: Vec::new(),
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
                output_empty_dirs: Vec::new(),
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
                output_empty_dirs: Vec::new(),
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
                output_empty_dirs: Vec::new(),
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
                output_empty_dirs: Vec::new(),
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
                output_empty_dirs: Vec::new(),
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

    #[test]
    fn bare_folder_name_in_outputs_collects_descendant_files() {
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist/nested")).unwrap();
        fs::write(project.path().join("dist/a.txt"), "one").unwrap();
        fs::write(project.path().join("dist/nested/b.txt"), "two").unwrap();

        let bare = collect_output_files(project.path(), &["dist".to_string()]).unwrap();
        assert_eq!(
            bare,
            vec![
                PathBuf::from("dist/a.txt"),
                PathBuf::from("dist/nested/b.txt")
            ],
            "bare folder name in outputs must collect descendant files"
        );

        let slash = collect_output_files(project.path(), &["dist/".to_string()]).unwrap();
        assert_eq!(
            slash,
            vec![
                PathBuf::from("dist/a.txt"),
                PathBuf::from("dist/nested/b.txt")
            ],
            "trailing-slash folder name in outputs must collect descendant files"
        );
    }

    #[test]
    fn empty_output_directories_are_archived_and_restored() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist/uploads")).unwrap();
        fs::create_dir_all(project.path().join("dist/empty/sub")).unwrap();
        fs::write(project.path().join("dist/o"), "ok").unwrap();

        let key = unique_key("empty-output-dirs");
        let globs = vec!["dist/**".to_string()];
        cache
            .store(&key, project.path(), "build", &globs, "", "", 10)
            .unwrap();

        fs::remove_dir_all(project.path().join("dist")).unwrap();
        cache.restore(&key, project.path(), &globs).unwrap();

        assert_eq!(
            fs::read_to_string(project.path().join("dist/o")).unwrap(),
            "ok"
        );
        assert!(
            project.path().join("dist/uploads").is_dir(),
            "empty directory dist/uploads must be restored on cache hit"
        );
        assert!(
            project.path().join("dist/empty/sub").is_dir(),
            "nested empty directory dist/empty/sub must be restored on cache hit"
        );
    }

    #[test]
    fn hand_written_file_before_execution_never_enters_cache_archive() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("generated")).unwrap();
        fs::write(
            project.path().join("generated/helpers.ts"),
            "written by hand",
        )
        .unwrap();

        let globs = vec!["generated/**".to_string()];
        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();

        // Task writes only generated/api.ts and does not touch generated/helpers.ts.
        fs::write(
            project.path().join("generated/api.ts"),
            "export const v = 1;",
        )
        .unwrap();

        let key = unique_key("hand-written-excluded");
        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let StoredCacheEntry::SkippedUnowned(unowned) = stored else {
            panic!(
                "expected SkippedUnowned when untouched hand-written file exists in outputs, got {stored:?}"
            );
        };
        assert_eq!(unowned, vec!["generated/helpers.ts".to_string()]);
        assert!(matches!(
            restore_cache_with_root_and_task_if(
                &cache.root,
                &key,
                project.path(),
                Some("build"),
                &globs,
                |_| true,
                |_| Ok(true),
            )
            .unwrap(),
            LocalRestore::Missing
        ));
    }

    #[test]
    fn content_identical_unowned_output_is_adopted_into_owned_manifest_on_cache_hit() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.js"), "console.log(42);\n").unwrap();
        let key = unique_key("adopt-identical");
        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored, StoredCacheEntry::Published(_)));

        let canonical = canonical_project_dir(project.path()).unwrap();
        let _ = fs::remove_file(owned::manifest_file_path(&cache.root, &canonical, "build"));
        fs::write(project.path().join("dist/out.js"), "console.log(42);\n").unwrap();

        let restored = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        assert!(
            matches!(restored, LocalRestore::Hit(_)),
            "byte-identical unowned output must be adopted instead of triggering output_conflict"
        );
        let manifest_path = owned::manifest_file_path(&cache.root, &canonical, "build");
        let meta_after_first_hit = fs::metadata(&manifest_path).unwrap();

        let second = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        assert!(matches!(second, LocalRestore::Hit(_)));
        let meta_after_second_hit = fs::metadata(&manifest_path).unwrap();
        assert_eq!(
            meta_after_first_hit.modified().unwrap(),
            meta_after_second_hit.modified().unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(meta_after_first_hit.ino(), meta_after_second_hit.ino());
            assert_eq!(meta_after_first_hit.mtime(), meta_after_second_hit.mtime());
            assert_eq!(
                meta_after_first_hit.mtime_nsec(),
                meta_after_second_hit.mtime_nsec()
            );
        }
    }

    #[test]
    fn clean_cache_preserves_owned_outputs_manifests() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.js"), "ok").unwrap();
        let key = unique_key("clean-keeps-owned");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let canonical = canonical_project_dir(project.path()).unwrap();
        let manifest_path = owned::manifest_file_path(&cache.root, &canonical, "build");
        assert!(manifest_path.is_file());

        clean_cache_with_root(&cache.root).unwrap();
        assert!(
            manifest_path.is_file(),
            "cleaning task cache entries must preserve .owned-outputs manifests"
        );
    }

    #[test]
    fn ancestor_file_collision_reports_output_conflict() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist/sub")).unwrap();
        fs::write(project.path().join("dist/sub/out.js"), "ok").unwrap();
        let key = unique_key("ancestor-conflict");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        fs::remove_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist"), "hand-written file").unwrap();

        let restored = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        let LocalRestore::Conflict(paths) = restored else {
            panic!("expected Conflict when ancestor path is a regular file");
        };
        assert_eq!(paths, vec![PathBuf::from("dist")]);
    }

    #[cfg(unix)]
    #[test]
    fn chmod_on_preexisting_user_file_does_not_claim_task_ownership() {
        use std::os::unix::fs::PermissionsExt as _;
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        let user_file = project.path().join("dist/manual.txt");
        fs::write(&user_file, "hand-written").unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::set_permissions(&user_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(project.path().join("dist/built.txt"), "generated").unwrap();

        let key = unique_key("chmod-user-file");
        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let StoredCacheEntry::SkippedUnowned(unowned) = stored else {
            panic!("chmod-only ctime change must not claim ownership of pre-existing file");
        };
        assert_eq!(unowned, vec!["dist/manual.txt".to_string()]);
    }

    #[test]
    fn sibling_task_outputs_are_not_reported_as_untracked_on_cache_hit() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre_types = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/index.d.ts"), "export {};").unwrap();
        let key_types = unique_key("sibling-types");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_types,
            project.path(),
            Some("types"),
            "types",
            &globs,
            Some(&pre_types),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        let pre_build = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::write(project.path().join("dist/index.js"), "module.exports = {};").unwrap();
        let key_build = unique_key("sibling-build");
        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_build,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre_build),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored, StoredCacheEntry::Published(_)));

        let LocalRestore::Hit(hit) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key_build,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected cache hit");
        };
        assert!(
            hit.untracked_outputs.is_empty(),
            "sibling task's owned output must not be reported as untracked: {:?}",
            hit.untracked_outputs
        );
        assert!(project.path().join("dist/index.d.ts").is_file());
    }

    #[test]
    fn cache_hit_preserves_untracked_user_file_and_deletes_owned_stale_file() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["generated/**".to_string()];

        // First run writes generated/api.ts and generated/stale.ts.
        let pre1 = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("generated")).unwrap();
        fs::write(project.path().join("generated/api.ts"), "v1").unwrap();
        fs::write(project.path().join("generated/stale.ts"), "old").unwrap();
        let key1 = unique_key("owned-v1");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key1,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre1),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        // Second run removes stale.ts and writes only generated/api.ts (v2).
        fs::remove_file(project.path().join("generated/stale.ts")).unwrap();
        let pre2 = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::write(project.path().join("generated/api.ts"), "v2").unwrap();
        let key2 = unique_key("owned-v2");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key2,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre2),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        // Restore v1 so both api.ts and stale.ts are on disk and owned by LPM.
        let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key1,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected hit restoring v1");
        };
        assert!(project.path().join("generated/stale.ts").is_file());

        // User adds an untracked hand-written file inside generated/.
        fs::write(project.path().join("generated/helpers.ts"), "hand-written").unwrap();

        // Restore v2: owned stale.ts MUST be removed, untracked helpers.ts MUST survive.
        let LocalRestore::Hit(hit) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key2,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected hit restoring v2 with untracked file");
        };
        assert_eq!(
            fs::read_to_string(project.path().join("generated/api.ts")).unwrap(),
            "v2"
        );
        assert!(
            !project.path().join("generated/stale.ts").exists(),
            "unmodified LPM-owned stale output must be cleaned up on cache hit"
        );
        assert_eq!(
            fs::read_to_string(project.path().join("generated/helpers.ts")).unwrap(),
            "hand-written",
            "untracked hand-written file must be preserved untouched on cache hit"
        );
        assert_eq!(
            hit.untracked_outputs,
            vec!["generated/helpers.ts".to_string()]
        );
    }

    #[test]
    fn cache_hit_aborts_on_overwrite_conflict_with_user_edited_file() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["generated/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("generated")).unwrap();
        fs::write(project.path().join("generated/api.ts"), "generated-v1").unwrap();
        let key = unique_key("conflict-edit");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        // User edits generated/api.ts by hand.
        fs::write(
            project.path().join("generated/api.ts"),
            "hand-edited-by-developer",
        )
        .unwrap();

        let restored = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        match restored {
            LocalRestore::Conflict(paths) => {
                assert_eq!(paths, vec![PathBuf::from("generated/api.ts")]);
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
        assert_eq!(
            fs::read_to_string(project.path().join("generated/api.ts")).unwrap(),
            "hand-edited-by-developer",
            "conflict abort must leave the user's edited file untouched"
        );
    }

    #[test]
    fn consecutive_fast_noop_hits_do_not_rewrite_owned_manifest_file() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/app.js"), "console.log('ok');").unwrap();
        let key = unique_key("fast-noop-manifest-stable");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            10,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        let canonical_project = canonical_project_dir(project.path()).unwrap();
        let manifest_path = owned::manifest_file_path(&cache.root, &canonical_project, "build");
        assert!(
            manifest_path.is_file(),
            "owned manifest file must exist after store"
        );

        // First hit (fast noop)
        let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected first fast-noop hit");
        };
        let meta_after_first = fs::metadata(&manifest_path).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(20));

        // Second consecutive fast-noop hit must skip rewriting the unchanged manifest
        let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected second fast-noop hit");
        };
        let meta_after_second = fs::metadata(&manifest_path).unwrap();

        assert_eq!(
            meta_after_first.modified().unwrap(),
            meta_after_second.modified().unwrap(),
            "consecutive fast-noop hits must not rewrite unchanged owned manifest"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                meta_after_first.ino(),
                meta_after_second.ino(),
                "consecutive fast-noop hits must preserve owned manifest inode"
            );
        }
    }

    #[test]
    fn overlapping_sibling_tasks_do_not_claim_each_others_newly_written_outputs() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        // Both `build` and `types` start concurrently on overlapping `dist/` globs.
        let pre_build = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        let pre_types =
            PreExecutionOutputSnapshot::capture(project.path(), &["dist/*.d.ts".to_string()])
                .unwrap();

        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/index.d.ts"), "export type T = 1;").unwrap();
        fs::write(project.path().join("dist/index.js"), "export const x = 1;").unwrap();

        let key_types = unique_key("overlap-types");
        let (stored_types, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_types,
            project.path(),
            Some("types"),
            "tsc --emitDeclarationOnly",
            &["dist/*.d.ts".to_string()],
            Some(&pre_types),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_types, StoredCacheEntry::SkippedUnowned(_)),
            "concurrently overlapping types must refuse publishing ambiguous outputs: {stored_types:?}"
        );

        let key_build = unique_key("overlap-build");
        let (stored_build, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_build,
            project.path(),
            Some("build"),
            "esbuild",
            &globs,
            Some(&pre_build),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_build, StoredCacheEntry::SkippedUnowned(_)),
            "concurrently overlapping build must refuse publishing ambiguous outputs: {stored_build:?}"
        );

        let canonical_project = canonical_project_dir(project.path()).unwrap();
        let build_owned = owned::load_owned_manifest(&cache.root, &canonical_project, "build");
        assert!(
            build_owned.entries.contains_key(Path::new("dist/index.js")),
            "build must still own non-overlapping dist/index.js"
        );
        assert!(
            !build_owned
                .entries
                .contains_key(Path::new("dist/index.d.ts")),
            "build must not claim overlapping dist/index.d.ts"
        );
        assert!(
            build_owned
                .contested
                .contains_key(Path::new("dist/index.d.ts")),
            "ambiguous overlapping path must be persisted with its contested stamp"
        );

        let pre_types_seq =
            PreExecutionOutputSnapshot::capture(project.path(), &["dist/*.d.ts".to_string()])
                .unwrap();
        fs::write(
            project.path().join("dist/index.d.ts"),
            "export type T = 'fresh-sequential-stamp';",
        )
        .unwrap();
        let (stored_types_seq, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("overlap-types-seq"),
            project.path(),
            Some("types"),
            "tsc --emitDeclarationOnly",
            &["dist/*.d.ts".to_string()],
            Some(&pre_types_seq),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored_types_seq, StoredCacheEntry::Published(_)));

        let pre_build_seq = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::write(project.path().join("dist/index.js"), "export const x = 2;").unwrap();
        let (stored_build_seq, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("overlap-build-seq"),
            project.path(),
            Some("build"),
            "esbuild",
            &globs,
            Some(&pre_build_seq),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_build_seq, StoredCacheEntry::Published(_)),
            "same build task must recover sequentially once sibling refreshes contested file: {stored_build_seq:?}"
        );
    }

    #[test]
    fn disjoint_parallel_output_globs_and_negated_patterns_publish_and_hit_cache() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        fs::write(project.path().join("!notes"), "unrelated bang file").unwrap();

        assert_eq!(
            owned::active_output_globs(&[
                "dist/esm/**".to_string(),
                "!dist/**".to_string(),
                "!**/*.map".to_string(),
            ]),
            vec!["dist/esm/**".to_string(), "!dist/**".to_string()]
        );

        let esm_globs = vec!["dist/esm/**".to_string(), "!dist/*.map".to_string()];
        let cjs_globs = vec!["dist/cjs/**".to_string(), "!dist/*.map".to_string()];
        let pre_esm = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "esm",
            &esm_globs,
            None,
            &[],
        )
        .unwrap();
        let pre_cjs = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "cjs",
            &cjs_globs,
            None,
            &[],
        )
        .unwrap();

        fs::create_dir_all(project.path().join("dist/esm")).unwrap();
        fs::create_dir_all(project.path().join("dist/cjs")).unwrap();
        fs::write(
            project.path().join("dist/esm/index.mjs"),
            "export default 1;",
        )
        .unwrap();
        fs::write(
            project.path().join("dist/cjs/index.cjs"),
            "module.exports = 1;",
        )
        .unwrap();

        let key_esm = unique_key("disjoint-esm");
        let (stored_esm, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_esm,
            project.path(),
            Some("esm"),
            "build-esm",
            &esm_globs,
            Some(&pre_esm),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_esm, StoredCacheEntry::Published(_)),
            "disjoint dist/esm/** with !**/*.map must publish: {stored_esm:?}"
        );

        let key_cjs = unique_key("disjoint-cjs");
        let (stored_cjs, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_cjs,
            project.path(),
            Some("cjs"),
            "build-cjs",
            &cjs_globs,
            Some(&pre_cjs),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_cjs, StoredCacheEntry::Published(_)),
            "disjoint dist/cjs/** with !**/*.map must publish: {stored_cjs:?}"
        );

        let js_globs = vec!["dist/*.js".to_string()];
        let dts_globs = vec!["dist/*.d.ts".to_string()];
        let pre_js = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "js",
            &js_globs,
            None,
            &[],
        )
        .unwrap();
        let pre_dts = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "dts",
            &dts_globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/app.js"), "console.log(1);").unwrap();
        fs::write(
            project.path().join("dist/app.d.ts"),
            "export const a: number;",
        )
        .unwrap();

        let key_js = unique_key("disjoint-js");
        let (stored_js, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_js,
            project.path(),
            Some("js"),
            "build-js",
            &js_globs,
            Some(&pre_js),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_js, StoredCacheEntry::Published(_)),
            "disjoint dist/*.js running beside dist/*.d.ts must publish: {stored_js:?}"
        );

        let key_dts = unique_key("disjoint-dts");
        let (stored_dts, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_dts,
            project.path(),
            Some("dts"),
            "build-dts",
            &dts_globs,
            Some(&pre_dts),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_dts, StoredCacheEntry::Published(_)),
            "disjoint dist/*.d.ts running beside dist/*.js must publish: {stored_dts:?}"
        );

        for (key, name, globs) in [
            (&key_esm, "esm", &esm_globs),
            (&key_cjs, "cjs", &cjs_globs),
            (&key_js, "js", &js_globs),
            (&key_dts, "dts", &dts_globs),
        ] {
            let hit = restore_cache_with_root_and_task_if(
                &cache.root,
                key,
                project.path(),
                Some(name),
                globs,
                |_| true,
                |_| Ok(true),
            )
            .unwrap();
            assert!(
                matches!(hit, LocalRestore::Hit(_)),
                "disjoint task {name} must hit cache: {hit:?}"
            );
        }
    }

    #[test]
    fn overlapping_parallel_empty_output_dir_returns_skipped_unowned_instead_of_empty_archive() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre_a = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        let pre_b = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();

        fs::create_dir_all(project.path().join("dist/empty")).unwrap();

        let key_a = unique_key("overlap-empty-dir-a");
        let (stored_a, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_a,
            project.path(),
            Some("a"),
            "mkdir -p dist/empty",
            &globs,
            Some(&pre_a),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_a, StoredCacheEntry::SkippedUnowned(ref paths) if paths == &vec!["dist/empty".to_string()]),
            "overlapping empty output dir must return SkippedUnowned instead of publishing zero-entry archive: {stored_a:?}"
        );
        drop(pre_b);
    }

    #[test]
    fn character_class_output_glob_archives_and_restores_matching_files() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/[ab].js".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/a.js"), "module.exports = 'a';").unwrap();
        fs::write(project.path().join("dist/c.js"), "module.exports = 'c';").unwrap();

        let key = unique_key("char-class-output-glob");
        let (stored, _, _, count) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored, StoredCacheEntry::Published(_)));
        assert_eq!(count, 1, "only dist/a.js matches dist/[ab].js");

        fs::remove_file(project.path().join("dist/a.js")).unwrap();
        let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected cache hit restoring dist/a.js via dist/[ab].js");
        };
        assert_eq!(
            fs::read_to_string(project.path().join("dist/a.js")).unwrap(),
            "module.exports = 'a';"
        );
    }

    #[test]
    fn parallel_overlapping_dist_tasks_skip_incomplete_publication_so_clean_restore_never_drops_early_output()
     {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre_esm = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        let pre_cjs = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();

        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/index.cjs"), "exports.a = 1;").unwrap();
        fs::write(project.path().join("dist/index.mjs"), "export const a = 1;").unwrap();

        let key_esm = unique_key("parallel-esm");
        let (stored_esm, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_esm,
            project.path(),
            Some("esm"),
            "build-esm",
            &globs,
            Some(&pre_esm),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_esm, StoredCacheEntry::SkippedUnowned(_)),
            "first overlapping task esm must not claim cjs's index.cjs or publish cross-contaminated archive: {stored_esm:?}"
        );

        fs::write(project.path().join("dist/late.cjs"), "exports.b = 2;").unwrap();
        let key_cjs = unique_key("parallel-cjs");
        let (stored_cjs, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_cjs,
            project.path(),
            Some("cjs"),
            "build-cjs",
            &globs,
            Some(&pre_cjs),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_cjs, StoredCacheEntry::SkippedUnowned(_)),
            "overlapping cjs task must refuse publishing partial dist/late.cjs archive: {stored_cjs:?}"
        );

        // Even if a sibling somehow owns dist/index.cjs's live stamp later, a subsequent
        // `cjs` run that does not rewrite `dist/index.cjs` must STILL refuse publishing
        // an incomplete archive because `dist/index.cjs` is persisted as contested.
        let canonical_project = canonical_project_dir(project.path()).unwrap();
        let esm_fake_manifest = owned::capture_manifest_for_files(
            &canonical_project,
            &[
                PathBuf::from("dist/index.cjs"),
                PathBuf::from("dist/index.mjs"),
            ],
            &[],
            None,
            None,
        );
        owned::save_owned_manifest(&cache.root, &canonical_project, "esm", &esm_fake_manifest);

        let pre_cjs_retry = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::write(project.path().join("dist/late.cjs"), "exports.b = 3;").unwrap();
        let key_cjs_retry = unique_key("parallel-cjs-retry");
        let (stored_cjs_retry, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_cjs_retry,
            project.path(),
            Some("cjs"),
            "build-cjs",
            &globs,
            Some(&pre_cjs_retry),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_cjs_retry, StoredCacheEntry::SkippedUnowned(ref paths) if paths.contains(&"dist/index.cjs".to_string())),
            "subsequent cjs run without rewriting contested index.cjs must still skip incomplete publication: {stored_cjs_retry:?}"
        );

        fs::remove_dir_all(project.path().join("dist")).unwrap();
        let restored_esm = restore_cache_with_root_and_task_if(
            &cache.root,
            &key_esm,
            project.path(),
            Some("esm"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        assert!(
            matches!(restored_esm, LocalRestore::Missing),
            "clean restore of esm must miss instead of resurrecting cjs's output"
        );
        let restored_cjs = restore_cache_with_root_and_task_if(
            &cache.root,
            &key_cjs,
            project.path(),
            Some("cjs"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        assert!(
            matches!(restored_cjs, LocalRestore::Missing),
            "clean restore of cjs must miss instead of restoring an incomplete dist/"
        );
    }

    #[test]
    fn outputless_local_and_remote_cache_hits_remove_stale_owned_manifest() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let canonical = canonical_project_dir(project.path()).unwrap();

        // Pre-populate a cached `outputs: []` entry locally and as a remote artifact.
        let empty_key = unique_key("preexisting-outputless-entry");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &empty_key,
            project.path(),
            Some("check"),
            "check-cmd",
            &[],
            None,
            "empty-ok\n",
            "",
            4,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let remote_source = tempfile::tempdir().unwrap();
        let artifact_path = remote_source.path().join("outputless-hit.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &empty_key,
                project_dir: remote_source.path(),
                command: "check-cmd",
                output_globs: &[],
                stdout: "remote-empty-ok\n",
                stderr: "",
                duration_ms: 4,
                artifact_path: &artifact_path,
            })
            .unwrap();

        // Helper to seed a stale owned manifest for task `check`.
        let seed_stale_manifest = || {
            let globs = vec!["dist/**".to_string()];
            let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            fs::write(project.path().join("dist/out.js"), "1").unwrap();
            store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("with-outputs-temp"),
                project.path(),
                Some("check"),
                "check-cmd",
                &globs,
                Some(&pre),
                "",
                "",
                4,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                owned::manifest_file_path(&cache.root, &canonical, "check").is_file(),
                "stale owned manifest should exist before output-less hit"
            );
        };

        // 1. Local cache hit with `outputs: []` removes the stale manifest.
        seed_stale_manifest();
        let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
            &cache.root,
            &empty_key,
            project.path(),
            Some("check"),
            &[],
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected pre-existing local output-less hit");
        };
        assert!(
            !owned::manifest_file_path(&cache.root, &canonical, "check").exists(),
            "local output-less cache hit must remove stale owned manifest"
        );

        // 2. Remote cache hit with `outputs: []` removes the stale manifest.
        seed_stale_manifest();
        let artifact = open_file_path_nofollow(&artifact_path, "remote cache artifact").unwrap();
        let LocalRestore::Hit(_) = restore_remote_artifact_file_with_root_and_task_if(
            &cache.root,
            &empty_key,
            artifact,
            project.path(),
            Some("check"),
            &[],
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected pre-existing remote output-less hit");
        };
        assert!(
            !owned::manifest_file_path(&cache.root, &canonical, "check").exists(),
            "remote output-less cache hit must remove stale owned manifest"
        );
    }

    #[test]
    fn manually_replaced_sibling_output_triggers_skipped_unowned_and_untracked_outputs() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre_types = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/index.d.ts"), "export type T = 1;").unwrap();
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("sibling-types"),
            project.path(),
            Some("types"),
            "tsc",
            &["dist/*.d.ts".to_string()],
            Some(&pre_types),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        let pre_build = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::write(project.path().join("dist/index.js"), "export const x = 1;").unwrap();
        let key_build = unique_key("sibling-build");
        let (stored_build, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_build,
            project.path(),
            Some("build"),
            "esbuild",
            &globs,
            Some(&pre_build),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored_build, StoredCacheEntry::Published(_)));

        // Manually replace the sibling's output so its live stamp no longer matches `types`.
        fs::write(
            project.path().join("dist/index.d.ts"),
            "export type T = 'hand-edited-longer';",
        )
        .unwrap();

        let pre_build_after_edit =
            PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        let (stored_after_edit, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("sibling-build-after-edit"),
            project.path(),
            Some("build"),
            "esbuild",
            &globs,
            Some(&pre_build_after_edit),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_after_edit, StoredCacheEntry::SkippedUnowned(ref paths) if paths == &vec!["dist/index.d.ts".to_string()]),
            "manually replaced sibling output must trigger SkippedUnowned: {stored_after_edit:?}"
        );

        let LocalRestore::Hit(fast_hit) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key_build,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected fast-noop hit with manually replaced sibling output");
        };
        assert_eq!(
            fast_hit.untracked_outputs,
            vec!["dist/index.d.ts".to_string()],
            "fast-noop hit must report manually replaced sibling output as untracked"
        );

        fs::remove_file(project.path().join("dist/index.js")).unwrap();
        let LocalRestore::Hit(full_hit) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key_build,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected full restore hit with manually replaced sibling output");
        };
        assert_eq!(
            full_hit.untracked_outputs,
            vec!["dist/index.d.ts".to_string()],
            "full restore must report manually replaced sibling output as untracked"
        );
    }

    #[test]
    fn empty_output_globs_reject_nonempty_output_empty_dirs_in_local_and_remote_restore() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();
        fs::create_dir_all(project.path().join("dist/empty")).unwrap();
        let key = unique_key("empty-dir-boundary");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        fs::remove_dir_all(project.path().join("dist")).unwrap();
        let local_err = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &[],
            |_| true,
            |_| Ok(true),
        )
        .expect_err(
            "local restore with empty output_globs must reject non-empty output_empty_dirs",
        );
        assert!(
            local_err.to_string().contains("outside declared outputs"),
            "{local_err}"
        );
        assert!(!project.path().join("dist").exists());

        // Remote restore path must enforce the identical boundary check.
        let source = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("dist/empty")).unwrap();
        let artifact_path = source.path().join("artifact.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: source.path(),
                command: "build",
                output_globs: &["dist/**".into()],
                stdout: "",
                stderr: "",
                duration_ms: 5,
                artifact_path: &artifact_path,
            })
            .unwrap();
        let remote_err = cache
            .restore_remote(&key, &artifact_path, project.path(), &[])
            .expect_err(
                "remote restore with empty output_globs must reject non-empty output_empty_dirs",
            );
        assert!(
            remote_err.to_string().contains("outside declared outputs"),
            "{remote_err}"
        );
        assert!(!project.path().join("dist").exists());
    }

    #[test]
    fn outputless_cache_hit_skips_staging_registration_and_owned_manifests() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let key = unique_key("outputless-fast-hit");
        let pre = PreExecutionOutputSnapshot::default();
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("lint"),
            "oxlint",
            &[],
            Some(&pre),
            "ok\n",
            "",
            4,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        let owned_dir = cache.root.cache_tasks().join(owned::OWNED_OUTPUTS_DIR_NAME);
        assert!(
            !owned_dir.exists(),
            "output-less task store must not create .owned-outputs manifests"
        );

        let LocalRestore::Hit(hit) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("lint"),
            &[],
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected output-less cache hit");
        };
        assert_eq!(hit.stdout, "ok\n");
        assert!(hit.untracked_outputs.is_empty());
        assert!(
            !owned_dir.exists(),
            "output-less cache hit must not write .owned-outputs manifests"
        );
        assert!(
            !project.path().join(".lpm").exists(),
            "output-less cache hit must not create project staging directories"
        );
        assert!(
            !restore::has_pending_restore_registration(
                &cache.root,
                &canonical_project_dir(project.path()).unwrap()
            )
            .unwrap(),
            "output-less cache hit must not create restore registrations"
        );

        let remote_source = tempfile::tempdir().unwrap();
        let remote_target = tempfile::tempdir().unwrap();
        let artifact_path = remote_source.path().join("outputless.tar.zst");
        cache
            .create_remote(RemoteArtifactCreate {
                key: &key,
                project_dir: remote_source.path(),
                command: "oxlint",
                output_globs: &[],
                stdout: "remote-ok\n",
                stderr: "",
                duration_ms: 3,
                artifact_path: &artifact_path,
            })
            .unwrap();
        let remote_hit = cache
            .restore_remote(&key, &artifact_path, remote_target.path(), &[])
            .unwrap();
        assert_eq!(remote_hit.stdout, "remote-ok\n");
        assert!(
            !remote_target.path().join(".lpm").exists(),
            "output-less remote cache hit must not create project .lpm staging directory"
        );

        // Switching a task from non-empty `outputs` to `outputs: []` removes its stale manifest.
        let switch_project = tempfile::tempdir().unwrap();
        let switch_globs = vec!["dist/**".to_string()];
        let pre_switch =
            PreExecutionOutputSnapshot::capture(switch_project.path(), &switch_globs).unwrap();
        fs::create_dir_all(switch_project.path().join("dist")).unwrap();
        fs::write(switch_project.path().join("dist/a.js"), "1").unwrap();
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("switch-with-outputs"),
            switch_project.path(),
            Some("switch-task"),
            "build",
            &switch_globs,
            Some(&pre_switch),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let canonical_switch = canonical_project_dir(switch_project.path()).unwrap();
        assert!(
            !owned::load_owned_manifest(&cache.root, &canonical_switch, "switch-task")
                .entries
                .is_empty(),
            "owned manifest should exist while outputs are declared"
        );
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("switch-empty-outputs"),
            switch_project.path(),
            Some("switch-task"),
            "build",
            &[],
            None,
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            owned::load_owned_manifest(&cache.root, &canonical_switch, "switch-task")
                .entries
                .is_empty(),
            "switching task outputs to [] must remove stale owned manifest"
        );
    }

    #[test]
    fn recursive_star_outputs_restore_empty_root_and_bracketed_dir_outputs_store_exclude_and_restore()
     {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();

        let star_globs = vec!["dist/**/*".to_string()];
        let pre1 = PreExecutionOutputSnapshot::capture(project.path(), &star_globs).unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        let key1 = unique_key("recursive-star-empty-root");
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key1,
            project.path(),
            Some("empty-root"),
            "mkdir -p dist",
            &star_globs,
            Some(&pre1),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        fs::remove_dir_all(project.path().join("dist")).unwrap();
        let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key1,
            project.path(),
            Some("empty-root"),
            &star_globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected hit restoring empty root for dist/**/*");
        };
        assert!(
            project.path().join("dist").is_dir(),
            "empty root directory must be restored for outputs: [\"dist/**/*\"]"
        );

        fs::create_dir_all(project.path().join("app/i")).unwrap();
        fs::write(
            project.path().join("app/i/source.js"),
            "export const keep = true;",
        )
        .unwrap();
        fs::write(project.path().join("src.js"), "export const src = 1;").unwrap();

        for (case_idx, pattern) in [
            "app/[id]",
            "app/[id]/**",
            "app/[id]/**/*",
            "app/[id]/out.js",
            "app/[id].js",
        ]
        .into_iter()
        .enumerate()
        {
            let globs = vec![pattern.to_string()];
            let _ = fs::remove_dir_all(project.path().join("app/[id]"));
            let _ = fs::remove_file(project.path().join("app/[id].js"));
            let pre = PreExecutionOutputSnapshot::capture(project.path(), &globs).unwrap();

            if pattern == "app/[id].js" {
                fs::write(
                    project.path().join("app/[id].js"),
                    "export const rootFile = 1;",
                )
                .unwrap();
            } else {
                fs::create_dir_all(project.path().join("app/[id]/empty")).unwrap();
                fs::write(
                    project.path().join("app/[id]/out.js"),
                    "export const id = 1;",
                )
                .unwrap();
            }

            let implicit = crate::package_files::package_files(project.path(), &globs).unwrap();
            if pattern == "app/[id].js" {
                assert!(
                    !implicit.files.iter().any(|p| p == Path::new("app/[id].js")),
                    "implicit package_files must exclude literal bracketed file {pattern}: {:?}",
                    implicit.files
                );
            } else {
                assert!(
                    !implicit
                        .files
                        .iter()
                        .any(|p| p == Path::new("app/[id]/out.js")),
                    "implicit package_files must exclude literal bracketed output {pattern}: {:?}",
                    implicit.files
                );
            }
            assert!(
                implicit
                    .files
                    .iter()
                    .any(|p| p == Path::new("app/i/source.js")),
                "literal bracketed pattern {pattern} must not exclude character-class lookalike app/i/source.js: {:?}",
                implicit.files
            );

            let task_name = format!("bracket-build-{case_idx}");
            let key = unique_key(&task_name);
            store_cache_with_root_and_patterns_counted(
                &cache.root,
                &key,
                project.path(),
                Some(&task_name),
                "build",
                &globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();

            let _ = fs::remove_dir_all(project.path().join("app/[id]"));
            let _ = fs::remove_file(project.path().join("app/[id].js"));
            let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
                &cache.root,
                &key,
                project.path(),
                Some(&task_name),
                &globs,
                |_| true,
                |_| Ok(true),
            )
            .unwrap() else {
                panic!("expected hit restoring literal bracketed output pattern {pattern}");
            };
            if pattern == "app/[id].js" {
                assert_eq!(
                    fs::read_to_string(project.path().join("app/[id].js")).unwrap(),
                    "export const rootFile = 1;"
                );
            } else {
                assert_eq!(
                    fs::read_to_string(project.path().join("app/[id]/out.js")).unwrap(),
                    "export const id = 1;"
                );
                if pattern != "app/[id]/out.js" {
                    assert!(
                        project.path().join("app/[id]/empty").is_dir(),
                        "empty nested dir must be restored for {pattern}"
                    );
                }
            }
        }
    }

    #[test]
    fn sibling_starting_after_script_exit_and_before_output_capture_is_detected() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre_esm = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "esm",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/index.mjs"), "export const a = 1;").unwrap();

        let pre_cjs = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "cjs",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/index.cjs"), "exports.a = 1;").unwrap();

        let key_esm = unique_key("late-sibling-esm");
        let (stored_esm, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_esm,
            project.path(),
            Some("esm"),
            "build-esm",
            &globs,
            Some(&pre_esm),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_esm, StoredCacheEntry::SkippedUnowned(_)),
            "esm must detect sibling that started before output capture: {stored_esm:?}"
        );
        drop(pre_cjs);
    }

    #[test]
    fn concurrent_literal_exclamation_output_paths_detect_overlap() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["!dist/**".to_string()];

        let pre_a = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "a",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let pre_b = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "b",
            &globs,
            None,
            &[],
        )
        .unwrap();

        fs::create_dir_all(project.path().join("!dist")).unwrap();
        fs::write(project.path().join("!dist/a.js"), "a").unwrap();
        fs::write(project.path().join("!dist/b.js"), "b").unwrap();

        let (stored_a, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("excl-a"),
            project.path(),
            Some("a"),
            "build-a",
            &globs,
            Some(&pre_a),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_a, StoredCacheEntry::SkippedUnowned(_)),
            "concurrent !dist/** tasks must detect overlap: {stored_a:?}"
        );

        let (stored_b, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("excl-b"),
            project.path(),
            Some("b"),
            "build-b",
            &globs,
            Some(&pre_b),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_b, StoredCacheEntry::SkippedUnowned(_)),
            "concurrent !dist/** sibling must also detect overlap: {stored_b:?}"
        );
    }

    #[test]
    fn oversized_sibling_output_glob_list_fails_closed() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let big_globs: Vec<String> = (0..4_097).map(|i| format!("other/f{i}.txt")).collect();
        let small_globs = vec!["dist/**".to_string()];

        let pre_small = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "small",
            &small_globs,
            None,
            &[],
        )
        .unwrap();
        let pre_big = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "big",
            &big_globs,
            None,
            &[],
        )
        .unwrap();

        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.js"), "console.log(1);").unwrap();

        let (stored_small, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("oversized-sibling-small"),
            project.path(),
            Some("small"),
            "build-small",
            &small_globs,
            Some(&pre_small),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_small, StoredCacheEntry::SkippedUnowned(_)),
            "4,097-pattern sibling glob list must fail closed for concurrent task: {stored_small:?}"
        );
        drop(pre_big);
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn case_insensitive_output_glob_overlap_detected_on_case_insensitive_platforms() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let lower_globs = vec!["dist/**".to_string()];
        let upper_globs = vec!["Dist/**".to_string()];

        let pre_lower = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "lower",
            &lower_globs,
            None,
            &[],
        )
        .unwrap();
        let pre_upper = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "upper",
            &upper_globs,
            None,
            &[],
        )
        .unwrap();

        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.js"), "1").unwrap();

        let (stored_lower, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("case-overlap-lower"),
            project.path(),
            Some("lower"),
            "build-lower",
            &lower_globs,
            Some(&pre_lower),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_lower, StoredCacheEntry::SkippedUnowned(_)),
            "Dist/** and dist/** must overlap on case-insensitive platforms: {stored_lower:?}"
        );
        drop(pre_upper);
    }

    #[test]
    fn child_claimed_outputs_preserve_multiple_stamps_for_same_path_regardless_of_order() {
        let project = tempfile::tempdir().unwrap();
        let marker_parent = tempfile::tempdir().unwrap();
        let claim_dir = marker_parent.path().join("task-outputs");
        let path = PathBuf::from("dist/out.js");
        let stamp_a = owned::OwnedFileStamp {
            size: 10,
            mtime_secs: 1_700_000_001,
            mtime_nanos: 111,
        };
        let stamp_b = owned::OwnedFileStamp {
            size: 20,
            mtime_secs: 1_700_000_002,
            mtime_nanos: 222,
        };

        write_child_claimed_outputs(
            std::slice::from_ref(&claim_dir),
            project.path(),
            &[(path.clone(), stamp_a)],
            &[],
        );
        write_child_claimed_outputs(
            std::slice::from_ref(&claim_dir),
            project.path(),
            &[(path.clone(), stamp_b)],
            &[],
        );

        let claimed = read_child_claimed_outputs(&claim_dir, project.path());
        assert!(claimed.files.contains(&(path.clone(), stamp_a)));
        assert!(claimed.files.contains(&(path, stamp_b)));
    }

    #[test]
    fn route_param_ident_rejects_multi_range_character_classes_and_character_class_outputs_overlap_and_restore_empty_dirs()
     {
        for char_class in ["a-z0-9", "0-9a-f", "a-zA-Z", "a-f0-9", "0-9", "a-z_"] {
            assert!(
                !is_route_style_literal_brackets(&format!("src/[{char_class}]")),
                "multi-range character class [{char_class}] must not be classified as route param"
            );
        }
        for route in [
            "app/[id]",
            "app/[post-id]",
            "app/[blog-id]",
            "app/[blog-slug]",
            "app/[blog-post-id]",
            "app/[doc-id]",
            "app/[org-id]",
            "app/[item-slug]",
            "app/[user-view]",
            "app/[api-key]",
            "app/[...slug]",
            "app/[id=int]",
            "app/[blog-id=int]",
            "app/[[opt]]",
        ] {
            assert!(
                is_route_style_literal_brackets(route),
                "route segment {route} must be classified as route-style literal brackets"
            );
        }

        let pkg_project = tempfile::tempdir().unwrap();
        let canonical_pkg = canonical_project_dir(pkg_project.path()).unwrap();
        fs::create_dir_all(canonical_pkg.join("app/g")).unwrap();
        fs::write(canonical_pkg.join("app/g/source.ts"), "export const x = 1;").unwrap();
        let pkg_files = crate::package_files::package_files(
            &canonical_pkg,
            &[
                "app/[blog-slug]/**".to_string(),
                "app/[user-view]/**".to_string(),
            ],
        )
        .unwrap();
        assert!(
            pkg_files.files.contains(&PathBuf::from("app/g/source.ts")),
            "hyphenated route outputs must keep app/g/source.ts in implicit package inputs"
        );

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();

        let pre_all = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "all",
            &["dist/**".to_string()],
            None,
            &[],
        )
        .unwrap();
        let pre_ab = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "ab",
            &["dist/[ab].js".to_string()],
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/a.js"), "console.log('a');").unwrap();

        let (stored_all, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("charclass-overlap-all"),
            project.path(),
            Some("all"),
            "build-all",
            &["dist/**".to_string()],
            Some(&pre_all),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_all, StoredCacheEntry::SkippedUnowned(_)),
            "concurrent dist/** and dist/[ab].js must detect overlap on dist/a.js: {stored_all:?}"
        );
        drop(pre_ab);

        let project_empty = tempfile::tempdir().unwrap();
        let empty_globs = vec!["dist/[ab]/**".to_string()];
        let pre_empty =
            PreExecutionOutputSnapshot::capture(project_empty.path(), &empty_globs).unwrap();
        fs::create_dir_all(project_empty.path().join("dist/a/empty")).unwrap();
        let key_empty = unique_key("charclass-empty-dir");
        let (stored_empty, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_empty,
            project_empty.path(),
            Some("ab-empty"),
            "mkdir",
            &empty_globs,
            Some(&pre_empty),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored_empty, StoredCacheEntry::Published(_)));

        fs::remove_dir_all(project_empty.path().join("dist")).unwrap();
        let LocalRestore::Hit(_) = restore_cache_with_root_and_task_if(
            &cache.root,
            &key_empty,
            project_empty.path(),
            Some("ab-empty"),
            &empty_globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("expected hit restoring dist/a/empty under dist/[ab]/**");
        };
        assert!(project_empty.path().join("dist/a/empty").is_dir());
    }

    #[test]
    fn concurrent_runs_of_same_task_and_key_skip_publication_instead_of_archiving_torn_outputs() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];
        let key = unique_key("same-task-same-key");

        let pre_a = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/bundle.js"), "full bundle bytes").unwrap();

        let pre_b = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/bundle.js"), "").unwrap();

        let (stored_a, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre_a),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_a, StoredCacheEntry::SkippedUnowned(_)),
            "concurrent same-task same-key writers must return SkippedUnowned: {stored_a:?}"
        );
        drop(pre_b);
    }

    #[test]
    fn uncached_writer_modifying_output_between_selection_and_archive_read_aborts_publication() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];
        let key = unique_key("mid-archive-overwrite");
        let canonical = canonical_project_dir(project.path()).unwrap();

        let pre_a = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.js"), "valid-task-a").unwrap();

        let target_path = canonical.join("dist/out.js");
        let barrier = install_race_barrier(&SNAPSHOT_RACE_BARRIER, target_path);

        let root_clone = cache.root.clone();
        let project_path = project.path().to_path_buf();
        let globs_clone = globs.clone();
        let key_clone = key.clone();
        let handle = std::thread::spawn(move || {
            store_cache_with_root_and_patterns_counted(
                &root_clone,
                &key_clone,
                &project_path,
                Some("build"),
                "build",
                &globs_clone,
                Some(&pre_a),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap()
        });

        barrier.validated.wait();
        let writer = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "writer",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/out.js"), "corrupted-by-writer").unwrap();
        barrier.resume.wait();

        let (stored, _, _, _) = handle.join().unwrap();
        clear_race_barrier(&SNAPSHOT_RACE_BARRIER, &barrier);
        drop(writer);
        assert!(
            matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
            "mid-archive modification by uncached writer must abort publication: {stored:?}"
        );
        let LocalRestore::Missing = restore_cache_with_root_and_task_if(
            &cache.root,
            &key,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap() else {
            panic!("aborted publication must leave no cache entry on disk");
        };
    }

    #[cfg(unix)]
    #[test]
    fn failed_pre_execution_snapshot_retains_active_writer_registration_for_concurrent_siblings() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("outside.txt"), "target").unwrap();
        std::os::unix::fs::symlink(
            project.path().join("outside.txt"),
            project.path().join("dist/link.txt"),
        )
        .unwrap();

        let (_err, retained_writer) =
            *PreExecutionOutputSnapshot::capture_for_task_retaining_writer(
                &cache.root,
                project.path(),
                "failing-snap",
                &globs,
                None,
                &[],
            )
            .expect_err("symlink in dist/** must fail pre-execution output snapshot");

        fs::remove_file(project.path().join("dist/link.txt")).unwrap();
        let pre_sibling = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "sibling",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/out.js"), "sibling").unwrap();

        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("failed-snap-sibling"),
            project.path(),
            Some("sibling"),
            "build-sibling",
            &globs,
            Some(&pre_sibling),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
            "retained active writer from failed snapshot must block concurrent sibling publication: {stored:?}"
        );
        drop(retained_writer);
    }

    #[test]
    fn solo_oversized_output_glob_list_publishes_cleanly_while_concurrent_sibling_fails_closed() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let mut big_globs: Vec<String> = (0..4_096).map(|i| format!("other/f{i}.txt")).collect();
        big_globs.push("dist/solo.js".to_string());

        let pre_solo = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "solo-big",
            &big_globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(
            project.path().join("dist/solo.js"),
            "export const solo = 1;",
        )
        .unwrap();

        let (stored_solo, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("solo-oversized"),
            project.path(),
            Some("solo-big"),
            "build-solo",
            &big_globs,
            Some(&pre_solo),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_solo, StoredCacheEntry::Published(_)),
            "solo 4,097-pattern task with zero concurrent siblings must still publish cleanly: {stored_solo:?}"
        );

        let pre_oversized = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "solo-big",
            &big_globs,
            None,
            &[],
        )
        .unwrap();
        let canonical = canonical_project_dir(project.path()).unwrap();
        let active_dir = owned::project_manifests_dir_path(&cache.root, &canonical).join(".active");
        let saw_fail_closed_record = fs::read_dir(&active_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".run")))
            .any(|e| {
                fs::read(e.path())
                    .ok()
                    .is_some_and(|bytes| bytes.starts_with(b"LPMACFC1"))
            });
        assert!(
            saw_fail_closed_record,
            "oversized active run must write an LPMACFC1 record on disk"
        );

        let small_globs = vec!["dist/other.js".to_string()];
        let pre_sibling = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "small-sibling",
            &small_globs,
            None,
            &[],
        )
        .unwrap();
        let pre_overlapping = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "overlapping-sibling",
            &["dist/**".to_string()],
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/solo.js"), "solo-v2").unwrap();
        fs::write(project.path().join("dist/other.js"), "other-v1").unwrap();

        let (stored_sibling, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("oversized-concurrent-sibling"),
            project.path(),
            Some("small-sibling"),
            "build-sibling",
            &small_globs,
            Some(&pre_sibling),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_sibling, StoredCacheEntry::SkippedUnowned(_)),
            "concurrent sibling beside 4,097-pattern run must fail closed: {stored_sibling:?}"
        );
        let (stored_big_concurrent, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("oversized-concurrent-self"),
            project.path(),
            Some("solo-big"),
            "build-solo",
            &big_globs,
            Some(&pre_oversized),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(pre_overlapping);
        assert!(
            matches!(stored_big_concurrent, StoredCacheEntry::SkippedUnowned(_)),
            "oversized run with overlapping concurrent sibling must return SkippedUnowned: {stored_big_concurrent:?}"
        );
    }

    #[test]
    fn concurrent_output_wipe_leaving_zero_outputs_skips_publication_instead_of_empty_archive() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre_a = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build-a",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/bundle.js"), "console.log(1);").unwrap();

        let pre_b = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build-b",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::remove_dir_all(project.path().join("dist")).unwrap();

        let key_a = unique_key("concurrent-wipe-zero");
        let (stored_a, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_a,
            project.path(),
            Some("build-a"),
            "build",
            &globs,
            Some(&pre_a),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(pre_b);
        assert!(
            matches!(stored_a, StoredCacheEntry::SkippedUnowned(_)),
            "concurrent output wipe leaving 0 surviving outputs must return SkippedUnowned, not publish an empty archive: {stored_a:?}"
        );

        let project_fc = tempfile::tempdir().unwrap();
        let canonical_fc = canonical_project_dir(project_fc.path()).unwrap();
        let active_dir_fc =
            owned::project_manifests_dir_path(&cache.root, &canonical_fc).join(".active");
        fs::create_dir_all(&active_dir_fc).unwrap();
        fs::write(active_dir_fc.join("ov.overflow.dead.bin"), b"corrupt").unwrap();
        let pre_fc = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project_fc.path(),
            "build-fc",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let (stored_fc, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("fail-closed-zero"),
            project_fc.path(),
            Some("build-fc"),
            "build",
            &globs,
            Some(&pre_fc),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_fc, StoredCacheEntry::SkippedUnowned(_)),
            "fail_closed with 0 surviving outputs must return SkippedUnowned: {stored_fc:?}"
        );
    }

    #[test]
    fn previously_owned_unchanged_output_is_not_poisoned_into_contested_by_sibling_or_fail_closed()
    {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre1 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "tsc",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.js"), "export const v = 1;").unwrap();
        let (stored1, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unchanged-run1"),
            project.path(),
            Some("tsc"),
            "tsc -b",
            &globs,
            Some(&pre1),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored1, StoredCacheEntry::Published(_)));

        let dev_writer = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "dev",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let pre2 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "tsc",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let (stored2, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unchanged-run2"),
            project.path(),
            Some("tsc"),
            "tsc -b",
            &globs,
            Some(&pre2),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(dev_writer);
        assert!(
            matches!(stored2, StoredCacheEntry::SkippedUnowned(_)),
            "overlapping sibling must skip publishing unchanged run without poisoning contested state: {stored2:?}"
        );

        let pre3 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "tsc",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let (stored3, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unchanged-run3"),
            project.path(),
            Some("tsc"),
            "tsc -b",
            &globs,
            Some(&pre3),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored3, StoredCacheEntry::Published(_)),
            "subsequent solo unchanged run must publish cleanly without poisoned contested state: {stored3:?}"
        );

        let canonical = canonical_project_dir(project.path()).unwrap();
        let active_dir = owned::project_manifests_dir_path(&cache.root, &canonical).join(".active");
        fs::create_dir_all(&active_dir).unwrap();
        fs::write(active_dir.join("ov.overflow.dead.bin"), b"overflow").unwrap();
        let pre4 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "tsc",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let (stored4, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unchanged-run4-fail-closed"),
            project.path(),
            Some("tsc"),
            "tsc -b",
            &globs,
            Some(&pre4),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored4, StoredCacheEntry::SkippedUnowned(_)));

        let pre5 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "tsc",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let (stored5, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unchanged-run5-after-fail-closed"),
            project.path(),
            Some("tsc"),
            "tsc -b",
            &globs,
            Some(&pre5),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored5, StoredCacheEntry::Published(_)),
            "fail_closed finalization must not poison previously-owned unchanged output on next solo run: {stored5:?}"
        );
    }

    #[test]
    fn post_archive_empty_dir_conflict_strips_empty_dirs_from_owned_manifest() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];
        let canonical = canonical_project_dir(project.path()).unwrap();

        let pre = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist/empty-sub")).unwrap();
        fs::write(project.path().join("dist/out.js"), "ok").unwrap();

        let barrier = install_race_barrier(&SNAPSHOT_RACE_BARRIER, canonical.join("dist/out.js"));
        let root_clone = cache.root.clone();
        let project_path = project.path().to_path_buf();
        let globs_clone = globs.clone();
        let handle = std::thread::spawn(move || {
            store_cache_with_root_and_patterns_counted(
                &root_clone,
                &unique_key("empty-dir-strip"),
                &project_path,
                Some("build"),
                "build",
                &globs_clone,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap()
        });

        barrier.validated.wait();
        let sibling = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "sibling",
            &globs,
            None,
            &[],
        )
        .unwrap();
        barrier.resume.wait();

        let (stored, _, _, _) = handle.join().unwrap();
        clear_race_barrier(&SNAPSHOT_RACE_BARRIER, &barrier);
        drop(sibling);
        assert!(matches!(stored, StoredCacheEntry::SkippedUnowned(_)));

        let manifest = owned::load_owned_manifest(&cache.root, &canonical, "build");
        assert!(
            !manifest.empty_dirs.contains(Path::new("dist/empty-sub")),
            "conflicting empty dir must be stripped from owned manifest: {manifest:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn permission_denied_opening_output_during_archive_propagates_error_instead_of_skipped_unowned()
    {
        use std::os::unix::fs::PermissionsExt as _;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        let out_file = project.path().join("dist/secret.js");
        fs::write(&out_file, "data").unwrap();
        fs::set_permissions(&out_file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&out_file).is_ok() {
            let _ = fs::set_permissions(&out_file, fs::Permissions::from_mode(0o644));
            return;
        }

        let result = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("eacces-output"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        );
        let _ = fs::set_permissions(&out_file, fs::Permissions::from_mode(0o644));
        assert!(
            result.is_err(),
            "PermissionDenied opening output must return Err instead of SkippedUnowned: {result:?}"
        );
    }

    #[test]
    fn orphaned_active_overlap_notices_exceeding_scan_cap_self_heal_to_published() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];
        let canonical = canonical_project_dir(project.path()).unwrap();
        let active_dir = owned::project_manifests_dir_path(&cache.root, &canonical).join(".active");
        fs::create_dir_all(&active_dir).unwrap();
        for i in 0..1_050 {
            fs::write(
                active_dir.join(format!("ov.deadtarget{i}.deadsender{i}.bin")),
                b"orphan",
            )
            .unwrap();
        }

        fs::create_dir_all(project.path().join("dist")).unwrap();
        let pre1 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/out.js"), "v1").unwrap();
        let (stored1, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("orphan-heal-1"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre1),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored1, StoredCacheEntry::SkippedUnowned(_)));

        let pre2 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/out.js"), "v2-healed").unwrap();
        let (stored2, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("orphan-heal-2"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre2),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored2, StoredCacheEntry::Published(_)),
            "pruning orphaned notices must allow subsequent run to recover to Published: {stored2:?}"
        );
    }

    #[test]
    fn invalid_sibling_glob_fails_closed_and_char_class_bodies_with_standalone_chars_are_not_route_params()
     {
        for char_class in ["0-9abc", "abc0-9", "xa-f", "0-9abcdef"] {
            assert!(
                !is_route_style_literal_brackets(&format!("src/[{char_class}]")),
                "character class with standalone chars [{char_class}] must not be classified as route param"
            );
        }
        assert!(
            !is_route_style_literal_brackets("dist/[ab].js"),
            "filename character class dist/[ab].js must not be classified as route literal"
        );
        assert!(
            !is_route_style_literal_brackets("src/gen/[ab].ts"),
            "filename character class src/gen/[ab].ts must not be classified as route literal"
        );

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let invalid_sibling_globs = vec!["dist/[z-a0-9].js".to_string()];
        let pre_invalid = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "invalid-glob-sibling",
            &invalid_sibling_globs,
            None,
            &[],
        )
        .unwrap();
        let pre_main = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "main",
            &["dist/**".to_string()],
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/out.js"), "ok").unwrap();

        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("invalid-sibling-glob"),
            project.path(),
            Some("main"),
            "build",
            &["dist/**".to_string()],
            Some(&pre_main),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(pre_invalid);
        assert!(
            matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
            "globset-rejected sibling glob dist/[z-a0-9].js must fail closed instead of escaping to literal: {stored:?}"
        );
    }

    #[test]
    fn overlapping_sibling_partial_deletes_and_same_mtime_replacement_skip_without_poisoning() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];

        let pre1 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        fs::write(project.path().join("dist/a.js"), "aaaa").unwrap();
        fs::write(project.path().join("dist/b.js"), "bbbb").unwrap();
        let (stored1, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("partial-del-1"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre1),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored1, StoredCacheEntry::Published(_)));

        let sibling = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "sibling",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let pre2 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::remove_file(project.path().join("dist/b.js")).unwrap();
        let (stored2, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("partial-del-2"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre2),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sibling);
        assert!(
            matches!(stored2, StoredCacheEntry::SkippedUnowned(_)),
            "overlapping sibling deleting previously-owned b.js while a.js is unchanged must skip publication: {stored2:?}"
        );

        let pre3 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let (stored3, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("partial-del-3-solo"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre3),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored3, StoredCacheEntry::Published(_)),
            "solo run after overlapping skip must recover and publish: {stored3:?}"
        );

        let sibling_c = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "sibling-c",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let pre_c = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/c.js"), "cccc").unwrap();
        fs::remove_file(project.path().join("dist/c.js")).unwrap();
        let (stored_c, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("partial-del-new-c"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre_c),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sibling_c);
        assert!(
            matches!(stored_c, StoredCacheEntry::SkippedUnowned(_)),
            "overlapping sibling deleting newly-written c.js while a.js is unchanged must skip publication: {stored_c:?}"
        );

        let a_path = project.path().join("dist/a.js");
        let orig_mtime = fs::metadata(&a_path).unwrap().modified().unwrap();
        let sibling_rep = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "sibling-rep",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let pre_rep = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        // Overwrite in-place (same size, same inode, restored mtime).
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&a_path)
                .unwrap();
            f.write_all(b"zzzz").unwrap();
            f.sync_data().unwrap();
            f.set_modified(orig_mtime).unwrap();
        }
        let (stored_rep, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("same-size-mtime-rep"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre_rep),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sibling_rep);
        assert!(
            matches!(stored_rep, StoredCacheEntry::SkippedUnowned(_)),
            "same-size/same-mtime in-place replacement beside overlapping sibling must skip publication: {stored_rep:?}"
        );

        let pre_solo_after_rep = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let (stored_solo_after_rep, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("solo-after-same-mtime-rep"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre_solo_after_rep),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(
            matches!(stored_solo_after_rep, StoredCacheEntry::SkippedUnowned(_)),
            "subsequent untouched solo run must not publish sibling's same-mtime in-place bytes: {stored_solo_after_rep:?}"
        );

        let proj_multi = tempfile::tempdir().unwrap();
        let multi_globs = vec!["dist/**".to_string(), "types/**".to_string()];
        let pre_multi = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            proj_multi.path(),
            "multi",
            &multi_globs,
            None,
            &[],
        )
        .unwrap();
        let sib_dist = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            proj_multi.path(),
            "sib-dist",
            &["dist/**".to_string()],
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(proj_multi.path().join("dist")).unwrap();
        fs::create_dir_all(proj_multi.path().join("types")).unwrap();
        fs::write(proj_multi.path().join("dist/index.js"), "1").unwrap();
        fs::write(proj_multi.path().join("types/index.d.ts"), "export {};").unwrap();
        fs::remove_dir_all(proj_multi.path().join("dist")).unwrap();
        let (stored_multi, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("multi-pattern-partial-wipe"),
            proj_multi.path(),
            Some("multi"),
            "build",
            &multi_globs,
            Some(&pre_multi),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sib_dist);
        assert!(
            matches!(stored_multi, StoredCacheEntry::SkippedUnowned(_)),
            "wiping dist/** while types/** survives must skip publication: {stored_multi:?}"
        );

        let proj_sub = tempfile::tempdir().unwrap();
        let pre_sub = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            proj_sub.path(),
            "all-dist",
            &["dist/**".to_string()],
            None,
            &[],
        )
        .unwrap();
        let sib_types = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            proj_sub.path(),
            "sib-types",
            &["dist/types/**".to_string()],
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(proj_sub.path().join("dist/types")).unwrap();
        fs::write(proj_sub.path().join("dist/a.js"), "1").unwrap();
        fs::write(proj_sub.path().join("dist/types/a.d.ts"), "export {};").unwrap();
        fs::remove_dir_all(proj_sub.path().join("dist/types")).unwrap();
        let (stored_sub, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("subtree-partial-wipe"),
            proj_sub.path(),
            Some("all-dist"),
            "build",
            &["dist/**".to_string()],
            Some(&pre_sub),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sib_types);
        assert!(
            matches!(stored_sub, StoredCacheEntry::SkippedUnowned(_)),
            "wiping dist/types/** under dist/** while dist/a.js survives must skip publication: {stored_sub:?}"
        );
    }

    #[test]
    fn mid_archive_fail_closed_strips_newly_created_entries_and_empty_dirs_while_preserving_previous_owned()
     {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let globs = vec!["dist/**".to_string()];
        let canonical = canonical_project_dir(project.path()).unwrap();

        let pre1 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist/old-empty")).unwrap();
        fs::write(project.path().join("dist/old.js"), "old").unwrap();
        let (stored1, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("mid-fc-1"),
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre1),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(stored1, StoredCacheEntry::Published(_)));

        let pre2 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist/new-empty")).unwrap();
        fs::write(project.path().join("dist/new.js"), "new").unwrap();

        let barrier = install_race_barrier(&SNAPSHOT_RACE_BARRIER, canonical.join("dist/new.js"));
        let root_clone = cache.root.clone();
        let project_path = project.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            store_cache_with_root_and_patterns_counted(
                &root_clone,
                &unique_key("mid-fc-2"),
                &project_path,
                Some("build"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap()
        });

        barrier.validated.wait();
        let oversized_globs: Vec<String> =
            (0..4_097).map(|i| format!("elsewhere/f{i}.txt")).collect();
        let fc_sibling = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "oversized-fc",
            &oversized_globs,
            None,
            &[],
        )
        .unwrap();
        barrier.resume.wait();

        let (stored2, _, _, _) = handle.join().unwrap();
        clear_race_barrier(&SNAPSHOT_RACE_BARRIER, &barrier);
        drop(fc_sibling);
        assert!(
            matches!(stored2, StoredCacheEntry::SkippedUnowned(_)),
            "mid-archive fail_closed sibling must skip publication: {stored2:?}"
        );

        let manifest = owned::load_owned_manifest(&cache.root, &canonical, "build");
        assert!(
            manifest.entries.contains_key(Path::new("dist/old.js")),
            "previously-owned unchanged file must stay in manifest.entries: {manifest:?}"
        );
        assert!(
            manifest.empty_dirs.contains(Path::new("dist/old-empty")),
            "previously-owned unchanged empty dir must stay in manifest.empty_dirs: {manifest:?}"
        );
        assert!(
            !manifest.entries.contains_key(Path::new("dist/new.js")),
            "newly created file during fail_closed run must be stripped from manifest.entries: {manifest:?}"
        );
        assert!(
            !manifest.empty_dirs.contains(Path::new("dist/new-empty")),
            "newly created empty dir during fail_closed run must be stripped from manifest.empty_dirs: {manifest:?}"
        );
        assert!(
            manifest.contested.is_empty(),
            "fail_closed skip must not poison manifest.contested: {manifest:?}"
        );
    }

    #[test]
    fn globset_rejected_sibling_globs_fail_closed_only_when_prefix_overlaps() {
        let cache = TestCache::new();

        for overlapping_bad in ["dist/[post-id]/**", "dist/[z-a0]/**"] {
            let project = tempfile::tempdir().unwrap();
            let pre_bad = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "bad-sibling",
                &[overlapping_bad.to_string()],
                None,
                &[],
            )
            .unwrap();
            let pre_main = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "main",
                &["dist/**".to_string()],
                None,
                &[],
            )
            .unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            fs::write(project.path().join("dist/out.js"), "ok").unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("bad-overlap-{overlapping_bad}")),
                project.path(),
                Some("main"),
                "build",
                &["dist/**".to_string()],
                Some(&pre_main),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(pre_bad);
            assert!(
                matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                "overlapping globset-rejected sibling {overlapping_bad} must fail closed: {stored:?}"
            );
        }

        for disjoint_bad in ["pages/[user-id].js", "elsewhere/[z-a].js"] {
            let project = tempfile::tempdir().unwrap();
            let pre_bad = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "disjoint-bad",
                &[disjoint_bad.to_string()],
                None,
                &[],
            )
            .unwrap();
            let pre_main = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "main",
                &["dist/**".to_string()],
                None,
                &[],
            )
            .unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            fs::write(project.path().join("dist/out.js"), "ok").unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("bad-disjoint-{disjoint_bad}")),
                project.path(),
                Some("main"),
                "build",
                &["dist/**".to_string()],
                Some(&pre_main),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(pre_bad);
            assert!(
                matches!(stored, StoredCacheEntry::Published(_)),
                "disjoint globset-rejected sibling {disjoint_bad} must not block dist/**: {stored:?}"
            );
        }
    }

    #[test]
    fn oversized_run_and_smaller_sibling_fail_closed_symmetrically_in_both_orders_with_two_writers()
    {
        let cache = TestCache::new();
        let mut big_globs: Vec<String> = (0..4_096).map(|i| format!("other/f{i}.txt")).collect();
        big_globs.push("dist/**".to_string());
        let small_globs = vec!["dist/a.js".to_string()];

        for oversized_first in [true, false] {
            let project = tempfile::tempdir().unwrap();
            let (pre_big, pre_small) = if oversized_first {
                let big = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "big",
                    &big_globs,
                    None,
                    &[],
                )
                .unwrap();
                let small = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "small",
                    &small_globs,
                    None,
                    &[],
                )
                .unwrap();
                (big, small)
            } else {
                let small = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "small",
                    &small_globs,
                    None,
                    &[],
                )
                .unwrap();
                let big = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "big",
                    &big_globs,
                    None,
                    &[],
                )
                .unwrap();
                (big, small)
            };

            fs::create_dir_all(project.path().join("dist")).unwrap();
            fs::write(project.path().join("dist/b.js"), "only-b").unwrap();

            let (stored_small, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("sym-small-{oversized_first}")),
                project.path(),
                Some("small"),
                "build-small",
                &small_globs,
                Some(&pre_small),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            let (stored_big, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("sym-big-{oversized_first}")),
                project.path(),
                Some("big"),
                "build-big",
                &big_globs,
                Some(&pre_big),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(stored_small, StoredCacheEntry::SkippedUnowned(_)),
                "smaller sibling must fail closed (oversized_first={oversized_first}): {stored_small:?}"
            );
            assert!(
                matches!(stored_big, StoredCacheEntry::SkippedUnowned(_)),
                "oversized run must also fail closed symmetrically with exactly 2 writers (oversized_first={oversized_first}): {stored_big:?}"
            );
        }
    }

    #[test]
    fn repeated_overlapping_runs_against_long_lived_writer_deduplicate_notices_and_keep_unrelated_tasks_publishable()
     {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let canonical = canonical_project_dir(project.path()).unwrap();
        let dev_writer = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "dev",
            &["dist/**".to_string()],
            None,
            &[],
        )
        .unwrap();

        let dist_globs = vec!["dist/**".to_string()];
        for _ in 0..1_035 {
            let short_run = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "short",
                &dist_globs,
                None,
                &[],
            )
            .unwrap();
            drop(short_run);
        }

        let active_dir = owned::project_manifests_dir_path(&cache.root, &canonical).join(".active");
        let notice_count = fs::read_dir(&active_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("ov.") && n.ends_with(".bin"))
            })
            .count();
        assert!(
            notice_count <= 2,
            "repeated overlapping runs with identical globs must deduplicate notices, got {notice_count}"
        );

        let other_globs = vec!["other/**".to_string()];
        let pre_other = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "other-task",
            &other_globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("other")).unwrap();
        fs::write(project.path().join("other/out.js"), "ok").unwrap();
        let (stored_other, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("other-after-1035-runs"),
            project.path(),
            Some("other-task"),
            "build-other",
            &other_globs,
            Some(&pre_other),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(dev_writer);
        assert!(
            matches!(stored_other, StoredCacheEntry::Published(_)),
            "unrelated other/** task must still publish after >1,030 short runs against live dev writer: {stored_other:?}"
        );
    }

    #[test]
    fn segment_wise_glob_intersection_distinguishes_disjoint_siblings_from_partial_wipes() {
        let cache = TestCache::new();

        // All disjoint pairs must publish cleanly (both pre-archive and post-archive).
        let disjoint_cases: &[(&str, &[&str], &[&str], &str)] = &[
            (
                "packages-dist-vs-coverage",
                &["packages/*/dist/**"],
                &["packages/*/coverage/**"],
                "packages/app/dist/index.js",
            ),
            (
                "packages-bare-dist-vs-vitepress-cache",
                &["packages/*/dist"],
                &["packages/docs/.vitepress/cache/**"],
                "packages/app/dist/index.js",
            ),
            (
                "dist-star-esm-vs-cjs",
                &["dist/*/esm/**"],
                &["dist/*/cjs/**"],
                "dist/core/esm/index.mjs",
            ),
            (
                "dist-js-css-no-css-vs-dts",
                &["dist/*.js", "dist/*.css"],
                &["dist/*.d.ts"],
                "dist/app.js",
            ),
            (
                "dist-js-meta-no-meta-vs-dts",
                &["dist/*.js", "dist/meta.json"],
                &["dist/*.d.ts"],
                "dist/app.js",
            ),
            (
                "dist-esm-neg-map-vs-cjs-neg-map",
                &["dist/esm/**", "!dist/*.map"],
                &["dist/cjs/**", "!dist/*.map"],
                "dist/esm/index.mjs",
            ),
            (
                "next-neg-cache-vs-tsbuildinfo",
                &[".next/**", "!.next/cache/**"],
                &["*.tsbuildinfo"],
                ".next/build-manifest.json",
            ),
            (
                "bracket-ab-vs-c",
                &["dist/[ab].js"],
                &["dist/c.js"],
                "dist/a.js",
            ),
            (
                "bracket-ab-vs-other-tree",
                &["dist/[ab].js"],
                &["dist/other/**"],
                "dist/a.js",
            ),
        ];

        for (idx, (label, self_raw, sib_raw, written_rel)) in disjoint_cases.iter().enumerate() {
            let project = tempfile::tempdir().unwrap();
            let self_globs: Vec<String> = self_raw.iter().map(|s| (*s).to_string()).collect();
            let sib_globs: Vec<String> = sib_raw.iter().map(|s| (*s).to_string()).collect();

            // Pre-archive overlap check.
            let sibling = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-task",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            let target = project.path().join(written_rel);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, "ok").unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("disjoint-pre-{idx}-{label}")),
                project.path(),
                Some("self-task"),
                "build",
                &self_globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sibling);
            assert!(
                matches!(stored, StoredCacheEntry::Published(_)),
                "disjoint pre-archive case {label} must publish: {stored:?}"
            );

            // Post-archive overlap check (sibling registers mid-archive).
            let canonical = fs::canonicalize(project.path()).unwrap();
            let pre_post = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-post",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            fs::write(&target, "ok-v2").unwrap();
            let barrier = install_race_barrier(&SNAPSHOT_RACE_BARRIER, canonical.join(written_rel));
            let root_clone = cache.root.clone();
            let proj_path = project.path().to_path_buf();
            let self_globs_clone = self_globs.clone();
            let key_post = unique_key(&format!("disjoint-post-{idx}-{label}"));
            let handle = std::thread::spawn(move || {
                store_cache_with_root_and_patterns_counted(
                    &root_clone,
                    &key_post,
                    &proj_path,
                    Some("self-post"),
                    "build",
                    &self_globs_clone,
                    Some(&pre_post),
                    "",
                    "",
                    5,
                    &[],
                    None,
                    &|| true,
                )
                .unwrap()
            });
            barrier.validated.wait();
            let mid_sibling = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "mid-sib",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            barrier.resume.wait();
            let (stored_post, _, _, _) = handle.join().unwrap();
            drop(mid_sibling);
            assert!(
                matches!(stored_post, StoredCacheEntry::Published(_)),
                "disjoint post-archive case {label} must publish: {stored_post:?}"
            );
        }

        // All intersecting partial-wipe pairs must skip publication (pre-archive & post-archive).
        type WipeCase<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a str, &'a str);
        let wipe_cases: &[WipeCase<'_>] = &[
            (
                "dist-tree-vs-starstar-types",
                &["dist/**"],
                &["**/types/**"],
                "dist/a.js",
                "dist/types/foo.js",
            ),
            (
                "dist-recursive-js-vs-dist-types",
                &["dist/**/*.js"],
                &["dist/types/**"],
                "dist/a.js",
                "dist/types/foo.js",
            ),
            (
                "dist-star-js-vs-dist-b-js",
                &["dist/*.js"],
                &["dist/b.js"],
                "dist/a.js",
                "dist/b.js",
            ),
            (
                "dist-star-vs-dist-star-js",
                &["dist/*"],
                &["dist/*.js"],
                "dist/a.txt",
                "dist/b.js",
            ),
            (
                "dist-tree-vs-starstar-map",
                &["dist/**"],
                &["**/*.map"],
                "dist/a.js",
                "dist/a.js.map",
            ),
            (
                "starstar-star-vs-dist-types",
                &["**/*"],
                &["dist/types/**"],
                "root.txt",
                "dist/types/foo.js",
            ),
        ];

        for (idx, (label, self_raw, sib_raw, surviving_rel, wiped_rel)) in
            wipe_cases.iter().enumerate()
        {
            let project = tempfile::tempdir().unwrap();
            let self_globs: Vec<String> = self_raw.iter().map(|s| (*s).to_string()).collect();
            let sib_globs: Vec<String> = sib_raw.iter().map(|s| (*s).to_string()).collect();

            // Pre-archive wipe.
            let sibling = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-task",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            let surviving = project.path().join(surviving_rel);
            let wiped = project.path().join(wiped_rel);
            fs::create_dir_all(surviving.parent().unwrap()).unwrap();
            fs::create_dir_all(wiped.parent().unwrap()).unwrap();
            fs::write(&surviving, "surviving").unwrap();
            fs::write(&wiped, "wiped").unwrap();
            // Sibling wipes its intersecting output before self finishes.
            fs::remove_file(&wiped).unwrap();
            if wiped.parent().unwrap() != project.path()
                && wiped.parent().unwrap() != surviving.parent().unwrap()
            {
                let _ = fs::remove_dir(wiped.parent().unwrap());
            }
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("wipe-pre-{idx}-{label}")),
                project.path(),
                Some("self-task"),
                "build",
                &self_globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sibling);
            assert!(
                matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                "intersecting pre-archive wipe case {label} must skip publication: {stored:?}"
            );

            // Post-archive wipe (sibling registers mid-archive while wiped_rel is absent).
            let canonical = fs::canonicalize(project.path()).unwrap();
            let pre_post = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-post",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            fs::write(&surviving, "surviving-v2").unwrap();
            let barrier =
                install_race_barrier(&SNAPSHOT_RACE_BARRIER, canonical.join(surviving_rel));
            let root_clone = cache.root.clone();
            let proj_path = project.path().to_path_buf();
            let self_globs_clone = self_globs.clone();
            let key_post = unique_key(&format!("wipe-post-{idx}-{label}"));
            let handle = std::thread::spawn(move || {
                store_cache_with_root_and_patterns_counted(
                    &root_clone,
                    &key_post,
                    &proj_path,
                    Some("self-post"),
                    "build",
                    &self_globs_clone,
                    Some(&pre_post),
                    "",
                    "",
                    5,
                    &[],
                    None,
                    &|| true,
                )
                .unwrap()
            });
            barrier.validated.wait();
            let mid_sibling = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "mid-sib",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            barrier.resume.wait();
            let (stored_post, _, _, _) = handle.join().unwrap();
            drop(mid_sibling);
            assert!(
                matches!(stored_post, StoredCacheEntry::SkippedUnowned(_)),
                "intersecting post-archive wipe case {label} must skip publication: {stored_post:?}"
            );
        }
    }

    #[test]
    fn four_thousand_disjoint_sibling_globs_publish_cleanly_without_per_pattern_explosion() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let sib_globs: Vec<String> = (0..4_000).map(|i| format!("gen/p{i}/*.js")).collect();
        let self_globs = vec!["dist/**".to_string()];

        let sibling = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "many-globs",
            &sib_globs,
            None,
            &[],
        )
        .unwrap();
        let pre = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &self_globs,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project.path().join("dist")).unwrap();
        for i in 0..200 {
            fs::write(project.path().join(format!("dist/f{i}.js")), "ok").unwrap();
        }
        let _ = owned::take_sibling_per_pattern_compiles();
        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("4000-disjoint-sibs"),
            project.path(),
            Some("build"),
            "build",
            &self_globs,
            Some(&pre),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let per_pattern_compiles = owned::take_sibling_per_pattern_compiles();
        drop(sibling);
        assert!(
            matches!(stored, StoredCacheEntry::Published(_)),
            "4,000 disjoint sibling globs must allow dist/** to publish: {stored:?}"
        );
        assert_eq!(
            per_pattern_compiles, 0,
            "disjoint sibling globs must compile zero per-pattern matchers"
        );

        let project_grid = tempfile::tempdir().unwrap();
        let grid_self: Vec<String> = (0..400).map(|i| format!("pkg_a/m{i}/dist/**")).collect();
        let grid_sib: Vec<String> = (0..400).map(|i| format!("pkg_b/m{i}/dist/**")).collect();
        let sib_grid = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project_grid.path(),
            "grid-sib",
            &grid_sib,
            None,
            &[],
        )
        .unwrap();
        let pre_grid = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project_grid.path(),
            "grid-self",
            &grid_self,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(project_grid.path().join("pkg_a/m0/dist")).unwrap();
        fs::write(project_grid.path().join("pkg_a/m0/dist/out.js"), "ok").unwrap();
        let _ = owned::take_sibling_per_pattern_compiles();
        let (stored_grid, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("400x400-disjoint-grid"),
            project_grid.path(),
            Some("grid-self"),
            "build",
            &grid_self,
            Some(&pre_grid),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let grid_compiles = owned::take_sibling_per_pattern_compiles();
        drop(sib_grid);
        assert!(
            matches!(stored_grid, StoredCacheEntry::Published(_)),
            "400x400 disjoint globs must publish cleanly: {stored_grid:?}"
        );
        assert_eq!(grid_compiles, 0);
    }

    #[test]
    fn glob_intersection_supports_unicode_dotted_dirs_char_classes_route_brackets_and_literal_bang()
    {
        let cache = TestCache::new();

        // Non-ASCII bare names on both sides must never panic and must detect disjointness/overlap.
        let unicode_project = tempfile::tempdir().unwrap();
        let unicode_self = vec![
            "出力".to_string(),
            "dist/über.js".to_string(),
            "dist/é.js".to_string(),
        ];
        let unicode_sib = vec!["données-out".to_string(), "other/日本語.js".to_string()];
        let sib_u = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            unicode_project.path(),
            "sib-unicode",
            &unicode_sib,
            None,
            &[],
        )
        .unwrap();
        let pre_u = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            unicode_project.path(),
            "self-unicode",
            &unicode_self,
            None,
            &[],
        )
        .unwrap();
        fs::create_dir_all(unicode_project.path().join("出力")).unwrap();
        fs::create_dir_all(unicode_project.path().join("dist")).unwrap();
        fs::write(unicode_project.path().join("出力/out.js"), "ok").unwrap();
        fs::write(unicode_project.path().join("dist/über.js"), "ok").unwrap();
        fs::write(unicode_project.path().join("dist/é.js"), "ok").unwrap();
        let (stored_u, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unicode-disjoint"),
            unicode_project.path(),
            Some("self-unicode"),
            "build",
            &unicode_self,
            Some(&pre_u),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sib_u);
        assert!(
            matches!(stored_u, StoredCacheEntry::Published(_)),
            "disjoint non-ASCII globs must publish without panicking: {stored_u:?}"
        );

        type IntersectCase<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a str, &'a str);
        let intersect_cases: &[IntersectCase<'_>] = &[
            (
                "dotted-dir-myapp-app",
                &["build/MyApp.app"],
                &["build/MyApp.app/Contents/Info.plist"],
                "build/MyApp.app/Contents/bin",
                "build/MyApp.app/Contents/Info.plist",
            ),
            (
                "dotted-dir-net8",
                &["bin/Release/net8.0"],
                &["bin/Release/net8.0/app.dll"],
                "bin/Release/net8.0/main.dll",
                "bin/Release/net8.0/app.dll",
            ),
            (
                "dotted-dir-v12",
                &["dist/v1.2"],
                &["dist/v1.2/wiped.js"],
                "dist/v1.2/kept.js",
                "dist/v1.2/wiped.js",
            ),
            (
                "route-catchall-bare-dir",
                &["app/[...slug]"],
                &["app/[...slug]/wiped.js"],
                "app/[...slug]/kept.js",
                "app/[...slug]/wiped.js",
            ),
            (
                "trailing-dot-dir-pattern",
                &["dist/*/."],
                &["dist/sub/wiped.js"],
                "dist/sub/kept.js",
                "dist/sub/wiped.js",
            ),
            (
                "caret-char-class-is-positive",
                &["dist/[^a].js"],
                &["dist/a.js"],
                "dist/^.js",
                "dist/a.js",
            ),
            (
                "leading-right-bracket-char-class",
                &["dist/[]ab].js"],
                &["dist/a.js"],
                "dist/b.js",
                "dist/a.js",
            ),
            (
                "route-bracket-dir-vs-escaped-class",
                &["dist/[id]/page.js", "dist/kept.js"],
                &["dist/[[]id[]]/page.js"],
                "dist/kept.js",
                "dist/[id]/page.js",
            ),
            (
                "route-bracket-file-vs-question-marks",
                &["dist/[id].js", "dist/kept.js"],
                &["dist/????.js"],
                "dist/kept.js",
                "dist/[id].js",
            ),
        ];

        for (idx, (label, self_raw, sib_raw, surviving_rel, wiped_rel)) in
            intersect_cases.iter().enumerate()
        {
            let project = tempfile::tempdir().unwrap();
            let self_globs: Vec<String> = self_raw.iter().map(|s| (*s).to_string()).collect();
            let sib_globs: Vec<String> = sib_raw.iter().map(|s| (*s).to_string()).collect();

            let sibling = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-task",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            let surviving = project.path().join(surviving_rel);
            let wiped = project.path().join(wiped_rel);
            fs::create_dir_all(surviving.parent().unwrap()).unwrap();
            fs::create_dir_all(wiped.parent().unwrap()).unwrap();
            fs::write(&surviving, "surviving").unwrap();
            fs::write(&wiped, "wiped").unwrap();
            fs::remove_file(&wiped).unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("edge-intersect-{idx}-{label}")),
                project.path(),
                Some("self-task"),
                "build",
                &self_globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sibling);
            assert!(
                matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                "intersecting edge case {label} must skip publication: {stored:?}"
            );
        }

        // Literal `!dist/**` with real `!dist/` directory on disk must detect sibling wipe,
        // while `!dist/*.map` with no `!dist` on disk still publishes.
        let bang_proj = tempfile::tempdir().unwrap();
        let bang_self = vec!["!dist/**".to_string(), "other/**".to_string()];
        let bang_sib = vec!["!dist/wiped.js".to_string()];
        fs::create_dir_all(bang_proj.path().join("!dist")).unwrap();
        fs::create_dir_all(bang_proj.path().join("other")).unwrap();
        let sib_bang = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            bang_proj.path(),
            "sib-bang",
            &bang_sib,
            None,
            &[],
        )
        .unwrap();
        let pre_bang = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            bang_proj.path(),
            "self-bang",
            &bang_self,
            None,
            &[],
        )
        .unwrap();
        fs::write(bang_proj.path().join("other/ok.js"), "ok").unwrap();
        fs::write(bang_proj.path().join("!dist/wiped.js"), "x").unwrap();
        fs::remove_file(bang_proj.path().join("!dist/wiped.js")).unwrap();
        let (stored_bang, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("literal-bang-wipe"),
            bang_proj.path(),
            Some("self-bang"),
            "build",
            &bang_self,
            Some(&pre_bang),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sib_bang);
        assert!(
            matches!(stored_bang, StoredCacheEntry::SkippedUnowned(_)),
            "literal !dist/** with real !dist directory on disk must detect sibling wipe: {stored_bang:?}"
        );
    }

    #[test]
    fn content_hash_catches_in_place_overwrite_during_publishable_and_after_overlap_while_missing_hash_recovers()
     {
        let cache = TestCache::new();
        let globs = vec!["dist/**".to_string()];

        let overwrite_in_place_same_mtime = |path: &Path, bytes: &[u8]| {
            use std::io::Write as _;
            let orig_mtime = fs::metadata(path).unwrap().modified().unwrap();
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            f.write_all(bytes).unwrap();
            f.sync_data().unwrap();
            f.set_modified(orig_mtime).unwrap();
        };

        // (a) In-place same-mtime overwrite inside publishable() beside mid-archive sibling ->
        // subsequent untouched solo run must skip.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            fs::write(&a_path, b"aaaa").unwrap();
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("pub-ov-1"),
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let root_for_cb = cache.root.clone();
            let globs_for_cb = globs.clone();
            let mut held_writer = std::cell::RefCell::new(None);
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("pub-ov-2"),
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| {
                    let w = PreExecutionOutputSnapshot::register_active_writer(
                        &root_for_cb,
                        &canonical,
                        "late-sib",
                        &globs_for_cb,
                        None,
                        &[],
                    )
                    .unwrap();
                    overwrite_in_place_same_mtime(&a_path, b"zzzz");
                    *held_writer.borrow_mut() = Some(w);
                    true
                },
            )
            .unwrap();
            drop(held_writer.get_mut().take());
            assert!(
                matches!(s2, StoredCacheEntry::SkippedUnowned(_)),
                "late sibling during publishable must skip: {s2:?}"
            );

            let pre3 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s3, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("pub-ov-3"),
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre3),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s3, StoredCacheEntry::SkippedUnowned(_)),
                "solo run after in-place overwrite inside publishable must skip instead of publishing zzzz: {s3:?}"
            );
        }

        // (b) In-place same-mtime overwrite AFTER an overlapping run finished ->
        // subsequent untouched solo run must abort publish as SkippedUnowned.
        {
            let project = tempfile::tempdir().unwrap();
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            fs::write(&a_path, b"aaaa").unwrap();
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("after-ov-1"),
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            // Overwrite in-place with identical size & mtime when no sibling is active.
            overwrite_in_place_same_mtime(&a_path, b"zzzz");

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("after-ov-2"),
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::SkippedUnowned(_)),
                "solo publish must catch in-place same-mtime content divergence without extra reads: {s2:?}"
            );
        }

        // (c) Missing hash (V1-V3 manifest / uncached record) followed by overlapping run ->
        // next solo run must STILL publish and hydrate content_hashes.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            fs::write(&a_path, b"aaaa").unwrap();
            let manifest_without_hashes = owned::capture_manifest_for_files(
                &canonical,
                &[PathBuf::from("dist/a.js")],
                &[],
                None,
                None,
            );
            assert!(manifest_without_hashes.content_hashes.is_empty());
            owned::save_owned_manifest(&cache.root, &canonical, "build", &manifest_without_hashes);

            let sibling = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre_ov = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s_ov, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("missing-hash-ov"),
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre_ov),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sibling);
            assert!(matches!(s_ov, StoredCacheEntry::SkippedUnowned(_)));

            let pre_solo = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s_solo, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("missing-hash-solo"),
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre_solo),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s_solo, StoredCacheEntry::Published(_)),
                "missing hash under overlapping sibling must not permanently poison solo recovery: {s_solo:?}"
            );
            let hydrated = owned::load_owned_manifest(&cache.root, &canonical, "build");
            assert_eq!(
                hydrated.content_hashes.get(Path::new("dist/a.js")),
                Some(blake3::hash(b"aaaa").as_bytes())
            );
        }

        // (d) Restoring `bbbb` over same-size/same-mtime `aaaa` saves `bbbb`'s digest.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            let fixed_mtime =
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

            // Publish entry B with content "bbbb" and fixed whole-second mtime.
            let pre_b = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            fs::write(&a_path, b"bbbb").unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&a_path)
                .unwrap()
                .set_modified(fixed_mtime)
                .unwrap();
            let key_b = unique_key("restore-digest-b");
            let (sb, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &key_b,
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre_b),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(sb, StoredCacheEntry::Published(_)));

            // Now publish entry A with content "aaaa" and the EXACT same size & whole-second mtime.
            let pre_a = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "build",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let tmp_a = project.path().join("dist/.a.new");
            fs::write(&tmp_a, b"aaaa").unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&tmp_a)
                .unwrap()
                .set_modified(fixed_mtime)
                .unwrap();
            fs::rename(&tmp_a, &a_path).unwrap();
            let key_a = unique_key("restore-digest-a");
            let (sa, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &key_a,
                project.path(),
                Some("build"),
                "build",
                &globs,
                Some(&pre_a),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(sa, StoredCacheEntry::Published(_)));

            // Restore entry B over same-size/same-mtime A.
            let restored = restore_cache_with_root_and_task_if(
                &cache.root,
                &key_b,
                project.path(),
                Some("build"),
                &globs,
                |_| true,
                |_| Ok(true),
            )
            .unwrap();
            assert!(matches!(restored, LocalRestore::Hit(_)));
            assert_eq!(fs::read(&a_path).unwrap(), b"bbbb");
            let after_restore = owned::load_owned_manifest(&cache.root, &canonical, "build");
            assert_eq!(
                after_restore.content_hashes.get(Path::new("dist/a.js")),
                Some(blake3::hash(b"bbbb").as_bytes()),
                "restoring bbbb over same-size/same-mtime aaaa must record bbbb's blake3 digest"
            );
        }
    }

    #[test]
    fn owned_manifest_v4_inlines_hashes_for_hundred_thousand_entries_and_removes_stale_on_overflow()
    {
        let mut entries = std::collections::BTreeMap::new();
        let mut content_hashes = std::collections::BTreeMap::new();
        let mut entry_identities = std::collections::BTreeMap::new();
        let stamp = owned::OwnedFileStamp {
            size: 1024,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 123_456_789,
        };
        let digest = *blake3::hash(b"sample-output-payload").as_bytes();
        let identity = owned::OwnedFileIdentity {
            ctime_secs: 1_700_000_000,
            ctime_nanos: 987_654_321,
            inode: 42_000,
        };
        for i in 0..100_000usize {
            let rel = PathBuf::from(format!(
                "packages/service-alpha/dist/chunks/bundle-segment-{i:06}.mjs"
            ));
            entries.insert(rel.clone(), stamp);
            content_hashes.insert(rel.clone(), digest);
            entry_identities.insert(rel, identity);
        }
        let manifest = owned::OwnedOutputsManifest {
            entries,
            empty_dirs: std::collections::BTreeSet::new(),
            contested: std::collections::BTreeMap::new(),
            content_hashes,
            contested_hashes: std::collections::BTreeMap::new(),
            entry_identities,
            contested_identities: std::collections::BTreeMap::new(),
        };
        let encoded = manifest
            .encode()
            .expect("100,000-entry V5 manifest with 60-byte paths, hashes, and identities must fit under cap");
        let decoded = owned::OwnedOutputsManifest::decode(&encoded)
            .expect("100,000-entry V5 manifest must decode cleanly");
        assert_eq!(decoded.entries.len(), 100_000);
        assert_eq!(decoded.content_hashes.len(), 100_000);
        assert_eq!(decoded.entry_identities.len(), 100_000);
        assert_eq!(decoded, manifest);

        // Overflowing manifest (> MAX_CACHE_ARCHIVE_ENTRIES) must remove any stale on-disk file.
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(project.path()).unwrap();
        let mut small = owned::OwnedOutputsManifest::default();
        small.entries.insert(PathBuf::from("dist/a.js"), stamp);
        owned::save_owned_manifest(&cache.root, &canonical, "overflow-task", &small);
        let manifest_path = owned::manifest_file_path(&cache.root, &canonical, "overflow-task");
        assert!(manifest_path.exists());

        let mut oversized = manifest;
        oversized
            .entries
            .insert(PathBuf::from("dist/entry-100001.js"), stamp);
        assert!(oversized.encode().is_none());
        owned::save_owned_manifest(&cache.root, &canonical, "overflow-task", &oversized);
        assert!(
            !manifest_path.exists(),
            "failed encode must remove stale on-disk owned manifest instead of leaving it behind"
        );
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_output_open_error_classifies_windows_sharing_and_symlink_codes() {
        for code in [32, 33, 681, 1920, 1921] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(
                is_concurrent_output_open_error(&err),
                "Windows raw OS error {code} must be classified as concurrent open error"
            );
        }
        let access_denied = std::io::Error::from_raw_os_error(5);
        assert!(
            !is_concurrent_output_open_error(&access_denied),
            "Windows ERROR_ACCESS_DENIED (5) must propagate as fatal I/O error"
        );
    }

    #[test]
    fn fixed_mtime_solo_rewrites_publish_while_chmod_and_unreadable_files_preserve_safety() {
        let cache = TestCache::new();
        let globs = vec!["dist/**".to_string()];
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_577_836_800);

        let write_in_place_fixed_mtime = |path: &Path, bytes: &[u8]| {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            f.write_all(bytes).unwrap();
            f.sync_data().unwrap();
            f.set_modified(fixed_mtime).unwrap();
        };

        // Fixed-mtime solo in-place rewrites (`aaaa`, `bbbb`, `cccc`, `dddd`) must all publish.
        {
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            for (i, payload) in [b"aaaa", b"bbbb", b"cccc", b"dddd"].iter().enumerate() {
                let pre = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "fixed-mtime",
                    &globs,
                    None,
                    &[],
                )
                .unwrap();
                // Ensure ctime ticks past pre-snapshot even on coarse filesystems.
                std::thread::sleep(std::time::Duration::from_millis(25));
                write_in_place_fixed_mtime(&a_path, *payload);
                let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                    &cache.root,
                    &unique_key(&format!("fixed-mtime-solo-{i}")),
                    project.path(),
                    Some("fixed-mtime"),
                    "build",
                    &globs,
                    Some(&pre),
                    "",
                    "",
                    5,
                    &[],
                    None,
                    &|| true,
                )
                .unwrap();
                assert!(
                    matches!(stored, StoredCacheEntry::Published(_)),
                    "fixed-mtime solo rewrite #{i} must publish: {stored:?}"
                );
            }
        }

        // Missing-hash manifest with ctime-changing in-place sibling overwrite during overlap must
        // contest on overlap so next solo run skips instead of publishing `zzzz`.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            let manifest_no_hash = owned::capture_manifest_for_files(
                &canonical,
                &[PathBuf::from("dist/a.js")],
                &[],
                None,
                None,
            );
            assert!(manifest_no_hash.content_hashes.is_empty());
            owned::save_owned_manifest(&cache.root, &canonical, "v3-task", &manifest_no_hash);

            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre_ov = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "v3-task",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"zzzz");
            let (s_ov, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("v3-baseline-ov"),
                project.path(),
                Some("v3-task"),
                "build",
                &globs,
                Some(&pre_ov),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(matches!(s_ov, StoredCacheEntry::SkippedUnowned(_)));

            let pre_solo = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "v3-task",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s_solo, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("v3-baseline-solo"),
                project.path(),
                Some("v3-task"),
                "build",
                &globs,
                Some(&pre_solo),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s_solo, StoredCacheEntry::SkippedUnowned(_)),
                "missing-hash baseline must contest in-place same-mtime sibling overwrite so next solo run skips: {s_solo:?}"
            );
        }

        // Unreadable file (`chmod 000`) during overlapping run must skip without contesting so
        // restoring `0644` allows the next solo run to publish cleanly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "chmod-task",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("chmod-1"),
                project.path(),
                Some("chmod-task"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            // Apply `chmod 000` before capturing pre2 so pre2 and post share the same ctime,
            // testing specifically the unreadable-file error branch under an overlapping sibling.
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o000)).unwrap();
            let is_unreadable = fs::File::open(&a_path).is_err();
            if is_unreadable {
                let sib = PreExecutionOutputSnapshot::register_active_writer(
                    &cache.root,
                    project.path(),
                    "sib-chmod",
                    &globs,
                    None,
                    &[],
                )
                .unwrap();
                let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "chmod-task",
                    &globs,
                    None,
                    &[],
                )
                .unwrap();
                let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                    &cache.root,
                    &unique_key("chmod-2"),
                    project.path(),
                    Some("chmod-task"),
                    "build",
                    &globs,
                    Some(&pre2),
                    "",
                    "",
                    5,
                    &[],
                    None,
                    &|| true,
                )
                .unwrap();
                drop(sib);
                assert!(matches!(s2, StoredCacheEntry::SkippedUnowned(_)));

                fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
                let pre3 = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "chmod-task",
                    &globs,
                    None,
                    &[],
                )
                .unwrap();
                let (s3, _, _, _) = store_cache_with_root_and_patterns_counted(
                    &cache.root,
                    &unique_key("chmod-3"),
                    project.path(),
                    Some("chmod-task"),
                    "build",
                    &globs,
                    Some(&pre3),
                    "",
                    "",
                    5,
                    &[],
                    None,
                    &|| true,
                )
                .unwrap();
                assert!(
                    matches!(s3, StoredCacheEntry::Published(_)),
                    "restoring permissions after unreadable overlapping run must allow solo recovery: {s3:?}"
                );
            } else {
                fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            }

            // Pre-capture overwrite (`aaaa` -> `zzzz`, same mtime) followed by `chmod 0755` during
            // execution must NOT publish `zzzz`.
            let project_chmod_ov = tempfile::tempdir().unwrap();
            fs::create_dir_all(project_chmod_ov.path().join("dist")).unwrap();
            let b_path = project_chmod_ov.path().join("dist/a.js");
            let pre_b1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project_chmod_ov.path(),
                "chmod-ov",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&b_path, b"aaaa");
            let (sb1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("chmod-precapture-1"),
                project_chmod_ov.path(),
                Some("chmod-ov"),
                "build",
                &globs,
                Some(&pre_b1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(sb1, StoredCacheEntry::Published(_)));

            write_in_place_fixed_mtime(&b_path, b"zzzz");
            let pre_b2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project_chmod_ov.path(),
                "chmod-ov",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&b_path, fs::Permissions::from_mode(0o755)).unwrap();
            let (sb2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("chmod-precapture-2"),
                project_chmod_ov.path(),
                Some("chmod-ov"),
                "build",
                &globs,
                Some(&pre_b2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(sb2, StoredCacheEntry::SkippedUnowned(_)),
                "pre-capture overwrite followed by chmod 0755 must not publish zzzz: {sb2:?}"
            );

            // `chmod 0755` during overlap on unchanged `aaaa`, then `chmod 0644` -> next solo run
            // must still publish cleanly.
            let project_chmod_clean = tempfile::tempdir().unwrap();
            fs::create_dir_all(project_chmod_clean.path().join("dist")).unwrap();
            let c_path = project_chmod_clean.path().join("dist/a.js");
            let pre_c1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project_chmod_clean.path(),
                "chmod-clean",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&c_path, b"aaaa");
            let (sc1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("chmod-clean-1"),
                project_chmod_clean.path(),
                Some("chmod-clean"),
                "build",
                &globs,
                Some(&pre_c1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(sc1, StoredCacheEntry::Published(_)));

            let sib_c = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project_chmod_clean.path(),
                "sib-chmod-clean",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre_c2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project_chmod_clean.path(),
                "chmod-clean",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&c_path, fs::Permissions::from_mode(0o755)).unwrap();
            let (sc2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("chmod-clean-2"),
                project_chmod_clean.path(),
                Some("chmod-clean"),
                "build",
                &globs,
                Some(&pre_c2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib_c);
            assert!(matches!(sc2, StoredCacheEntry::SkippedUnowned(_)));

            fs::set_permissions(&c_path, fs::Permissions::from_mode(0o644)).unwrap();
            let pre_c3 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project_chmod_clean.path(),
                "chmod-clean",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (sc3, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("chmod-clean-3"),
                project_chmod_clean.path(),
                Some("chmod-clean"),
                "build",
                &globs,
                Some(&pre_c3),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(sc3, StoredCacheEntry::Published(_)),
                "chmod 0755 on unchanged file during overlap must not poison next solo run: {sc3:?}"
            );
        }

        // Fixed-mtime task contested during an overlapping rewrite must recover on a subsequent
        // solo fixed-mtime rewrite with different same-size content (`bbbb`).
        {
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "fixed-recover",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("fixed-recover-1"),
                project.path(),
                Some("fixed-recover"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-recover",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "fixed-recover",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"zzzz");
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("fixed-recover-2"),
                project.path(),
                Some("fixed-recover"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(matches!(s2, StoredCacheEntry::SkippedUnowned(_)));

            let pre3 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "fixed-recover",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"bbbb");
            let (s3, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("fixed-recover-3"),
                project.path(),
                Some("fixed-recover"),
                "build",
                &globs,
                Some(&pre3),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s3, StoredCacheEntry::Published(_)),
                "subsequent solo fixed-mtime rewrite with new bytes must recover from contested state: {s3:?}"
            );
        }
    }

    #[test]
    fn glob_intersection_respects_case_folded_classes_unicode_brackets_backslashes_and_bang_roots()
    {
        let cache = TestCache::new();

        type EdgeCase<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a str, &'a str);
        let cases: &[EdgeCase<'_>] = &[
            (
                "negated-upper-matches-lower",
                &["dist/[!A-Z]*.js", "dist/kept.txt"],
                &["dist/foo.js"],
                "dist/kept.txt",
                "dist/foo.js",
            ),
            (
                "negated-lower-matches-upper",
                &["dist/[!a-z]*.js", "dist/kept.txt"],
                &["dist/Foo.js"],
                "dist/kept.txt",
                "dist/Foo.js",
            ),
            (
                "range-A-z-matches-underscore",
                &["dist/[A-z]*.js", "dist/kept.txt"],
                &["dist/_x.js"],
                "dist/kept.txt",
                "dist/_x.js",
            ),
            (
                "non-ascii-leading-rbracket",
                &["dist/[]éa].js", "dist/kept.txt"],
                &["dist/a.js"],
                "dist/kept.txt",
                "dist/a.js",
            ),
            (
                "non-ascii-negated-leading-rbracket",
                &["dist/[!]é].js", "dist/kept.txt"],
                &["dist/a.js"],
                "dist/kept.txt",
                "dist/a.js",
            ),
            (
                "leading-dot-backslash",
                &[r".\dist/**", "other/kept.txt"],
                &["dist/wiped.js"],
                "other/kept.txt",
                "dist/wiped.js",
            ),
            (
                "trailing-backslash",
                &[r"dist\", "other/kept.txt"],
                &["dist/wiped.js"],
                "other/kept.txt",
                "dist/wiped.js",
            ),
        ];

        assert!(owned::globs_may_intersect_for_test(
            r"dist\**",
            "dist/wiped.js"
        ));
        assert!(owned::globs_may_intersect_for_test(
            r"dist\**\*",
            "dist/wiped.js"
        ));
        assert!(!owned::globs_may_intersect_for_test(
            r"dist\**",
            "other/wiped.js"
        ));

        for (idx, (label, self_raw, sib_raw, surviving_rel, wiped_rel)) in cases.iter().enumerate()
        {
            let project = tempfile::tempdir().unwrap();
            let self_globs: Vec<String> = self_raw.iter().map(|s| (*s).to_string()).collect();
            let sib_globs: Vec<String> = sib_raw.iter().map(|s| (*s).to_string()).collect();

            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-task",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            let surviving = project.path().join(surviving_rel);
            let wiped = project.path().join(wiped_rel);
            fs::create_dir_all(surviving.parent().unwrap()).unwrap();
            fs::create_dir_all(wiped.parent().unwrap()).unwrap();
            fs::write(&surviving, "kept").unwrap();
            fs::write(&wiped, "wiped").unwrap();
            fs::remove_file(&wiped).unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("case-fold-edge-{idx}-{label}")),
                project.path(),
                Some("self-task"),
                "build",
                &self_globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(
                matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                "edge case {label} must skip publication: {stored:?}"
            );
        }

        #[cfg(any(target_os = "macos", windows))]
        {
            let unicode_case_cases: &[EdgeCase<'_>] = &[
                (
                    "ecole-tree-vs-lower",
                    &["École/**", "other/kept.txt"],
                    &["école/wiped.js"],
                    "other/kept.txt",
                    "école/wiped.js",
                ),
                (
                    "uber-tree-vs-lower",
                    &["Über/**", "other/kept.txt"],
                    &["über/**"],
                    "other/kept.txt",
                    "über/wiped.js",
                ),
                (
                    "accented-file-upper-vs-lower",
                    &["dist/É.js", "other/kept.txt"],
                    &["dist/é.js"],
                    "other/kept.txt",
                    "dist/é.js",
                ),
                (
                    "accented-wildcard-upper-vs-lower",
                    &["dist/Été-*.js", "other/kept.txt"],
                    &["dist/été-a.js"],
                    "other/kept.txt",
                    "dist/été-a.js",
                ),
                (
                    "resume-tree-vs-lower",
                    &["RÉSUMÉ/**", "other/kept.txt"],
                    &["résumé/x.js"],
                    "other/kept.txt",
                    "résumé/x.js",
                ),
            ];
            for (idx, (label, self_raw, sib_raw, surviving_rel, wiped_rel)) in
                unicode_case_cases.iter().enumerate()
            {
                let project = tempfile::tempdir().unwrap();
                let self_globs: Vec<String> = self_raw.iter().map(|s| (*s).to_string()).collect();
                let sib_globs: Vec<String> = sib_raw.iter().map(|s| (*s).to_string()).collect();
                let sib = PreExecutionOutputSnapshot::register_active_writer(
                    &cache.root,
                    project.path(),
                    "sib-uc",
                    &sib_globs,
                    None,
                    &[],
                )
                .unwrap();
                let pre = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "self-uc",
                    &self_globs,
                    None,
                    &[],
                )
                .unwrap();
                let surviving = project.path().join(surviving_rel);
                let wiped = project.path().join(wiped_rel);
                fs::create_dir_all(surviving.parent().unwrap()).unwrap();
                fs::create_dir_all(wiped.parent().unwrap()).unwrap();
                fs::write(&surviving, "kept").unwrap();
                fs::write(&wiped, "wiped").unwrap();
                fs::remove_file(&wiped).unwrap();
                let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                    &cache.root,
                    &unique_key(&format!("unicode-case-{idx}-{label}")),
                    project.path(),
                    Some("self-uc"),
                    "build",
                    &self_globs,
                    Some(&pre),
                    "",
                    "",
                    5,
                    &[],
                    None,
                    &|| true,
                )
                .unwrap();
                drop(sib);
                assert!(
                    matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                    "Unicode case-folding edge case {label} must skip publication: {stored:?}"
                );
            }
        }

        // Literal `!dist/` present pre-run and completely wiped by sibling must be detected for
        // BOTH `!dist/**` and wildcard `!d*/**`.
        for (idx, pattern) in ["!dist/**", "!d*/**"].iter().enumerate() {
            let project = tempfile::tempdir().unwrap();
            let self_globs = vec![(*pattern).to_string(), "other/**".to_string()];
            let sib_globs = vec!["!dist/**".to_string()];
            fs::create_dir_all(project.path().join("!dist")).unwrap();
            fs::create_dir_all(project.path().join("other")).unwrap();

            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-bang-wipe",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-bang-wipe",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            fs::write(project.path().join("other/ok.js"), "ok").unwrap();
            // Sibling wipes the entire `!dist/` directory before self finishes.
            fs::remove_dir_all(project.path().join("!dist")).unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("wiped-bang-root-{idx}")),
                project.path(),
                Some("self-bang-wipe"),
                "build",
                &self_globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(
                matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                "pre-existing !dist wiped by sibling must skip for {pattern}: {stored:?}"
            );
        }
    }

    #[test]
    fn owned_manifest_v4_falls_back_to_hashless_encoding_when_hashes_exceed_cap() {
        let mut entries = std::collections::BTreeMap::new();
        let mut content_hashes = std::collections::BTreeMap::new();
        let stamp = owned::OwnedFileStamp {
            size: 512,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
        };
        let digest = *blake3::hash(b"payload").as_bytes();
        #[cfg(windows)]
        let long_prefix = "packages/service-alpha/sub-module-beta/dist/esm/chunks/nested-level-one/nested-level-two/asset-";
        #[cfg(not(windows))]
        let long_prefix = "packages/very-long-workspace-service-name-segment/sub-module-alpha/sub-module-beta/dist/esm/generated/chunks/nested-directory-level-one/nested-directory-level-two/nested-directory-level-three/asset-";
        for i in 0..100_000usize {
            let rel = PathBuf::from(format!("{long_prefix}{i:06}.mjs"));
            entries.insert(rel.clone(), stamp);
            content_hashes.insert(rel, digest);
        }
        let manifest = owned::OwnedOutputsManifest {
            entries,
            empty_dirs: std::collections::BTreeSet::new(),
            contested: std::collections::BTreeMap::new(),
            content_hashes,
            contested_hashes: std::collections::BTreeMap::new(),
            entry_identities: std::collections::BTreeMap::new(),
            contested_identities: std::collections::BTreeMap::new(),
        };
        assert!(
            manifest.encode().is_none(),
            "100k ~207-byte paths with 32-byte hashes should exceed 24 MiB cap"
        );

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(project.path()).unwrap();
        owned::save_owned_manifest(&cache.root, &canonical, "hashless-fallback", &manifest);
        let reloaded = owned::load_owned_manifest(&cache.root, &canonical, "hashless-fallback");
        assert_eq!(
            reloaded.entries.len(),
            100_000,
            "hashless fallback must preserve all 100,000 ownership entries instead of deleting the manifest"
        );
        assert!(reloaded.content_hashes.is_empty());
    }

    #[test]
    fn fallback_local_restore_verifies_archive_blake3_before_adopting_sidecar_digests() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(project.path()).unwrap();
        let globs = vec!["dist/**".to_string()];
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        fs::create_dir_all(project.path().join("dist")).unwrap();
        let a_path = project.path().join("dist/a.js");

        // Store entry C ("cccc") first and entry B ("bbbb") second so the task's owned manifest
        // holds B's digest ("bbbb") right before restoring C with B's stale sidecar.
        let key_c = unique_key("sidecar-verify-c");
        let pre_c = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(&a_path, b"cccc").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&a_path)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_c,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre_c),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();

        let key_b = unique_key("sidecar-verify-b");
        let pre_b = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "build",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let tmp_b = project.path().join("dist/.b.tmp");
        fs::write(&tmp_b, b"bbbb").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&tmp_b)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        fs::rename(&tmp_b, &a_path).unwrap();
        store_cache_with_root_and_patterns_counted(
            &cache.root,
            &key_b,
            project.path(),
            Some("build"),
            "build",
            &globs,
            Some(&pre_b),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        let before = owned::load_owned_manifest(&cache.root, &canonical, "build");
        assert_eq!(
            before.content_hashes.get(Path::new("dist/a.js")),
            Some(blake3::hash(b"bbbb").as_bytes()),
            "owned manifest must start holding bbbb digest before restoring key_c"
        );

        // Pair B's sidecar (recording digest of "bbbb", re-keyed to key_c and matching C's
        // archive size) with C's archive ("cccc").
        let entry_b_dir = cache.root.cache_tasks().join(&key_b);
        let entry_c_dir = cache.root.cache_tasks().join(&key_c);
        let mut stale_sidecar = manifest::OutputManifest::decode(
            &fs::read(entry_b_dir.join(manifest::OUTPUTS_MANIFEST_NAME)).unwrap(),
        )
        .unwrap();
        let archive_c_size = fs::metadata(entry_c_dir.join(OUTPUTS_ARCHIVE_NAME))
            .unwrap()
            .len();
        stale_sidecar.cache_key = key_c.clone();
        stale_sidecar.archive_size = archive_c_size;
        fs::write(
            entry_c_dir.join(manifest::OUTPUTS_MANIFEST_NAME),
            stale_sidecar.encode().unwrap(),
        )
        .unwrap();

        // Remove dist/ so restore takes the fallback archive path.
        fs::remove_dir_all(project.path().join("dist")).unwrap();
        let restored = restore_cache_with_root_and_task_if(
            &cache.root,
            &key_c,
            project.path(),
            Some("build"),
            &globs,
            |_| true,
            |_| Ok(true),
        )
        .unwrap();
        assert!(matches!(restored, LocalRestore::Hit(_)));
        assert_eq!(fs::read(&a_path).unwrap(), b"cccc");
        let after = owned::load_owned_manifest(&cache.root, &canonical, "build");
        assert_eq!(
            after.content_hashes.get(Path::new("dist/a.js")),
            Some(blake3::hash(b"cccc").as_bytes()),
            "mismatched sidecar archive_blake3 must rehash restored files and record cccc digest"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fixed_mtime_ownership_blocks_pre_capture_tamper_with_noop_chmod_allows_solo_rewrite_with_chmod_and_refreshes_contested_identity()
     {
        use std::os::unix::fs::PermissionsExt as _;

        let cache = TestCache::new();
        let globs = vec!["dist/**".to_string()];
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let write_in_place_fixed_mtime = |path: &Path, data: &[u8]| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut f, data).unwrap();
            f.set_modified(fixed_mtime).unwrap();
        };

        // Pre-capture tamper (`aaaa` -> `zzzz`, same fixed mtime) followed by a no-op
        // `chmod 0755` (mode unchanged, ctime bumped) must NOT publish `zzzz`.
        {
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "noop-chmod-tamper",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o755)).unwrap();
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("noop-chmod-tamper-1"),
                project.path(),
                Some("noop-chmod-tamper"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"zzzz");
            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "noop-chmod-tamper",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o755)).unwrap();
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("noop-chmod-tamper-2"),
                project.path(),
                Some("noop-chmod-tamper"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::SkippedUnowned(_)),
                "pre-capture fixed-mtime tamper followed by no-op chmod must not publish zzzz: {s2:?}"
            );
        }

        // Solo in-place fixed-mtime rewrite (`aaaa` -> `bbbb`) PLUS `chmod 0755` in the same run
        // must publish `bbbb`.
        {
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "solo-rewrite-chmod",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("solo-rewrite-chmod-1"),
                project.path(),
                Some("solo-rewrite-chmod"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "solo-rewrite-chmod",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"bbbb");
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o755)).unwrap();
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("solo-rewrite-chmod-2"),
                project.path(),
                Some("solo-rewrite-chmod"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::Published(_)),
                "solo fixed-mtime rewrite plus chmod 0755 must publish cleanly: {s2:?}"
            );
        }

        // Repeated overlapping in-place fixed-mtime overwrite on an already contested file must
        // refresh `contested_hashes` and `contested_identities` so a later solo no-op chmod does
        // not falsely recover ownership.
        {
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "contested-refresh",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("contested-refresh-1"),
                project.path(),
                Some("contested-refresh"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            let sib1 = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-refresh-1",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "contested-refresh",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"zzzz");
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("contested-refresh-2"),
                project.path(),
                Some("contested-refresh"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib1);
            assert!(matches!(s2, StoredCacheEntry::SkippedUnowned(_)));

            let sib2 = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-refresh-2",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre3 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "contested-refresh",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"yyyy");
            let (s3, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("contested-refresh-3"),
                project.path(),
                Some("contested-refresh"),
                "build",
                &globs,
                Some(&pre3),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib2);
            assert!(matches!(s3, StoredCacheEntry::SkippedUnowned(_)));

            let pre4 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "contested-refresh",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let (s4, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("contested-refresh-4"),
                project.path(),
                Some("contested-refresh"),
                "build",
                &globs,
                Some(&pre4),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s4, StoredCacheEntry::SkippedUnowned(_)),
                "no-op chmod after repeated overlapping overwrite on contested file must not recover ownership: {s4:?}"
            );
        }
    }

    #[test]
    fn overlapping_run_skips_contested_hashes_for_files_with_advancing_mtimes() {
        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(project.path()).unwrap();
        let globs = vec!["dist/**".to_string()];
        fs::create_dir_all(project.path().join("dist")).unwrap();

        let sib = PreExecutionOutputSnapshot::register_active_writer(
            &cache.root,
            project.path(),
            "sib-mtime",
            &globs,
            None,
            &[],
        )
        .unwrap();
        let pre = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "advancing-mtime",
            &globs,
            None,
            &[],
        )
        .unwrap();
        fs::write(project.path().join("dist/fresh.js"), b"fresh-content").unwrap();
        let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("advancing-mtime-overlap"),
            project.path(),
            Some("advancing-mtime"),
            "build",
            &globs,
            Some(&pre),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        drop(sib);
        assert!(matches!(stored, StoredCacheEntry::SkippedUnowned(_)));

        let manifest = owned::load_owned_manifest(&cache.root, &canonical, "advancing-mtime");
        assert!(
            manifest.contested.contains_key(Path::new("dist/fresh.js")),
            "newly written overlapping file must be contested"
        );
        assert!(
            manifest.contested_hashes.is_empty(),
            "freshly written file with no matching prior mtime must not be hashed into contested_hashes"
        );
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn unicode_case_and_normalization_aliases_block_overlapping_publication_on_case_insensitive_fs()
    {
        for (a, b) in [
            ("Σ/**", "ς/wiped.js"),
            ("ß/**", "ss/wiped.js"),
            ("straße/**", "STRASSE/a.js"),
            ("dist/ſ.js", "dist/s.js"),
            ("dist/µ.js", "dist/μ.js"),
            ("ﬁle/**", "file/a.js"),
            ("e\u{0301}cole/**", "\u{00e9}cole/a.js"),
        ] {
            assert!(
                owned::globs_may_intersect_for_test(a, b),
                "expected Unicode alias globs {a:?} and {b:?} to intersect"
            );
        }

        let cache = TestCache::new();
        let live_cases: &[(&str, &str, &str, &str)] = &[
            (
                "strasse-vs-eszett",
                "straße/**",
                "strasse/**",
                "straße/x.js",
            ),
            ("long-s-vs-ascii-s", "dist/**", "dist/ſ.js", "dist/s.js"),
            ("ligature-fi-vs-file", "file/**", "ﬁle/**", "file/a.js"),
            (
                "nfd-vs-nfc-ecole",
                "\u{00e9}cole/**",
                "e\u{0301}cole/**",
                "\u{00e9}cole/a.js",
            ),
        ];
        for (idx, (label, self_pat, sib_pat, written_rel)) in live_cases.iter().enumerate() {
            let project = tempfile::tempdir().unwrap();
            let self_globs = vec![(*self_pat).to_string()];
            let sib_globs = vec![(*sib_pat).to_string()];
            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-alias",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-alias",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            let target = project.path().join(written_rel);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, b"alias-output").unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("unicode-live-alias-{idx}-{label}")),
                project.path(),
                Some("self-alias"),
                "build",
                &self_globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(
                matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                "Unicode live sibling alias case {label} must block publication: {stored:?}"
            );
        }
    }

    #[test]
    fn backslash_tree_globs_trim_trailing_separators_and_bare_double_star_collects_files() {
        for pattern in [
            r"dist\**",
            r"dist\**\*",
            r"dist\**/",
            r"dist\**\",
            r"dist\**\*/",
            r".\dist/**",
            r"dist\",
        ] {
            assert!(
                owned::globs_may_intersect_for_test(pattern, "dist/wiped.js"),
                "expected {pattern:?} to intersect dist/wiped.js"
            );
            assert!(
                !owned::globs_may_intersect_for_test(pattern, "other/wiped.js"),
                "expected {pattern:?} not to intersect other/wiped.js"
            );
        }

        // Bare `**` must expand to collect nested and root output files instead of 0 files.
        let bare_project = tempfile::tempdir().unwrap();
        fs::create_dir_all(bare_project.path().join("dist")).unwrap();
        fs::write(bare_project.path().join("dist/a.js"), b"bare").unwrap();
        let collected = collect_output_files(bare_project.path(), &["**".to_string()]).unwrap();
        assert!(
            collected.contains(&PathBuf::from("dist/a.js")),
            "bare ** output glob must collect dist/a.js, got: {collected:?}"
        );

        #[cfg(windows)]
        {
            let cache = TestCache::new();
            for (idx, sib_pat) in [
                r"dist\**",
                r"dist\**\*",
                r"dist\**/",
                r"dist\**\",
                r".\dist/**",
                r"dist\",
                r".\",
                r".\**",
                r".\**\*",
            ]
            .iter()
            .enumerate()
            {
                let project = tempfile::tempdir().unwrap();
                let self_globs = vec!["dist/**".to_string()];
                let sib_globs = vec![(*sib_pat).to_string()];
                let sib = PreExecutionOutputSnapshot::register_active_writer(
                    &cache.root,
                    project.path(),
                    "sib-bs",
                    &sib_globs,
                    None,
                    &[],
                )
                .unwrap();
                let pre = PreExecutionOutputSnapshot::capture_for_task(
                    &cache.root,
                    project.path(),
                    "self-bs",
                    &self_globs,
                    None,
                    &[],
                )
                .unwrap();
                fs::create_dir_all(project.path().join("dist")).unwrap();
                fs::write(project.path().join("dist/a.js"), b"bs-out").unwrap();
                let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                    &cache.root,
                    &unique_key(&format!("backslash-e2e-{idx}")),
                    project.path(),
                    Some("self-bs"),
                    "build",
                    &self_globs,
                    Some(&pre),
                    "",
                    "",
                    5,
                    &[],
                    None,
                    &|| true,
                )
                .unwrap();
                drop(sib);
                assert!(
                    matches!(stored, StoredCacheEntry::SkippedUnowned(_)),
                    "sibling registering {sib_pat:?} must block publication of dist/a.js: {stored:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn post_archive_conflict_with_unreadable_file_does_not_pair_archived_digest_with_live_identity()
    {
        use std::os::unix::fs::PermissionsExt as _;

        let cache = TestCache::new();
        let project = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(project.path()).unwrap();
        let globs = vec!["dist/**".to_string()];
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let write_in_place_fixed_mtime = |path: &Path, data: &[u8]| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut f, data).unwrap();
            f.set_modified(fixed_mtime).unwrap();
        };
        fs::create_dir_all(project.path().join("dist")).unwrap();
        let a_path = project.path().join("dist/a.js");

        let pre1 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "unreadable-conflict",
            &globs,
            None,
            &[],
        )
        .unwrap();
        write_in_place_fixed_mtime(&a_path, b"aaaa");
        let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unreadable-conflict-1"),
            project.path(),
            Some("unreadable-conflict"),
            "build",
            &globs,
            Some(&pre1),
            "",
            "",
            5,
            &[],
            None,
            &|| true,
        )
        .unwrap();
        assert!(matches!(s1, StoredCacheEntry::Published(_)));

        let pre2 = PreExecutionOutputSnapshot::capture_for_task(
            &cache.root,
            project.path(),
            "unreadable-conflict",
            &globs,
            None,
            &[],
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(25));
        write_in_place_fixed_mtime(&a_path, b"bbbb");

        let sib_holder = std::cell::RefCell::new(None);
        let became_unreadable = std::cell::Cell::new(false);
        let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
            &cache.root,
            &unique_key("unreadable-conflict-2"),
            project.path(),
            Some("unreadable-conflict"),
            "build",
            &globs,
            Some(&pre2),
            "",
            "",
            5,
            &[],
            None,
            &|| {
                let sib = PreExecutionOutputSnapshot::register_active_writer(
                    &cache.root,
                    project.path(),
                    "sib-late",
                    &globs,
                    None,
                    &[],
                )
                .unwrap();
                *sib_holder.borrow_mut() = Some(sib);
                std::thread::sleep(std::time::Duration::from_millis(25));
                write_in_place_fixed_mtime(&a_path, b"zzzz");
                fs::set_permissions(&a_path, fs::Permissions::from_mode(0o000)).unwrap();
                became_unreadable.set(fs::File::open(&a_path).is_err());
                true
            },
        )
        .unwrap();
        drop(sib_holder);
        assert!(matches!(s2, StoredCacheEntry::SkippedUnowned(_)));

        if became_unreadable.get() {
            let after_conflict =
                owned::load_owned_manifest(&cache.root, &canonical, "unreadable-conflict");
            assert_ne!(
                after_conflict.contested_hashes.get(Path::new("dist/a.js")),
                Some(blake3::hash(b"bbbb").as_bytes()),
                "failed live rehash must never pair archived bbbb digest with live zzzz identity"
            );

            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let pre3 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "unreadable-conflict",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let (s3, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("unreadable-conflict-3"),
                project.path(),
                Some("unreadable-conflict"),
                "build",
                &globs,
                Some(&pre3),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s3, StoredCacheEntry::SkippedUnowned(_)),
                "solo no-op chmod after failed live rehash must not publish zzzz: {s3:?}"
            );
        } else {
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn hashless_owned_entry_after_skipped_publish_or_kept_existing_blocks_pre_capture_tamper() {
        use std::os::unix::fs::PermissionsExt as _;

        let cache = TestCache::new();
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let write_in_place_fixed_mtime = |path: &Path, data: &[u8]| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut f, data).unwrap();
            f.set_modified(fixed_mtime).unwrap();
        };

        // Case A: `SkippedUnowned` due to sibling on `other/**` leaves `dist/a.js` owned without
        // `content_hashes`. Pre-capture tamper must be blocked both untouched and with no-op chmod.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            let self_globs = vec!["dist/**".to_string(), "other/**".to_string()];
            let sib_globs = vec!["other/**".to_string()];
            fs::create_dir_all(project.path().join("dist")).unwrap();
            fs::create_dir_all(project.path().join("other")).unwrap();
            let a_path = project.path().join("dist/a.js");

            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-other",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "hashless-skip",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            fs::write(project.path().join("other/b.js"), b"b").unwrap();
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("hashless-skip-1"),
                project.path(),
                Some("hashless-skip"),
                "build",
                &self_globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(matches!(s1, StoredCacheEntry::SkippedUnowned(_)));
            let m1 = owned::load_owned_manifest(&cache.root, &canonical, "hashless-skip");
            assert!(m1.entries.contains_key(Path::new("dist/a.js")));
            assert!(!m1.content_hashes.contains_key(Path::new("dist/a.js")));
            fs::remove_file(project.path().join("other/b.js")).unwrap();

            // Pre-capture tamper `aaaa -> zzzz` at the exact same fixed mtime.
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"zzzz");

            // Untouched solo run must NOT publish `zzzz`.
            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "hashless-skip",
                &["dist/**".to_string()],
                None,
                &[],
            )
            .unwrap();
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("hashless-skip-2"),
                project.path(),
                Some("hashless-skip"),
                "build",
                &["dist/**".to_string()],
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::SkippedUnowned(_)),
                "untouched hashless owned file tampered before capture must not publish zzzz: {s2:?}"
            );

            // Re-seed hashless owned manifest and verify no-op chmod also blocks `zzzz`.
            owned::save_owned_manifest(&cache.root, &canonical, "hashless-skip", &m1);
            let pre3 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "hashless-skip",
                &["dist/**".to_string()],
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let (s3, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("hashless-skip-3"),
                project.path(),
                Some("hashless-skip"),
                "build",
                &["dist/**".to_string()],
                Some(&pre3),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s3, StoredCacheEntry::SkippedUnowned(_)),
                "no-op chmod on hashless owned file tampered before capture must not publish zzzz: {s3:?}"
            );
        }

        // Case B: `KeptExisting` leaves `dist/a.js` owned without `content_hashes`.
        {
            let seed_project = tempfile::tempdir().unwrap();
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            let globs = vec!["dist/**".to_string()];
            fs::create_dir_all(seed_project.path().join("dist")).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let seed_a_path = seed_project.path().join("dist/a.js");
            let a_path = project.path().join("dist/a.js");
            let shared_key = unique_key("hashless-kept-existing-key");

            // Seed cache entry under `shared_key` from a separate project directory.
            let pre_seed = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                seed_project.path(),
                "seed-task",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&seed_a_path, b"aaaa");
            let (seeded, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &shared_key,
                seed_project.path(),
                Some("seed-task"),
                "build",
                &globs,
                Some(&pre_seed),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(seeded, StoredCacheEntry::Published(_)));

            // `kept-task` writes `aaaa` and stores under `shared_key` -> `KeptExisting`.
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "kept-task",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &shared_key,
                project.path(),
                Some("kept-task"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::KeptExisting));
            let m1 = owned::load_owned_manifest(&cache.root, &canonical, "kept-task");
            assert!(m1.entries.contains_key(Path::new("dist/a.js")));
            assert!(!m1.content_hashes.contains_key(Path::new("dist/a.js")));

            // Pre-capture tamper `aaaa -> zzzz` at the same fixed mtime.
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"zzzz");

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "kept-task",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("hashless-kept-after-tamper"),
                project.path(),
                Some("kept-task"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::SkippedUnowned(_)),
                "KeptExisting hashless owned file tampered before capture must not publish zzzz: {s2:?}"
            );

            // Re-seed hashless owned manifest and verify no-op chmod also blocks `zzzz`.
            owned::save_owned_manifest(&cache.root, &canonical, "kept-task", &m1);
            let pre3 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "kept-task",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            fs::set_permissions(&a_path, fs::Permissions::from_mode(0o644)).unwrap();
            let (s3, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("hashless-kept-after-tamper-chmod"),
                project.path(),
                Some("kept-task"),
                "build",
                &globs,
                Some(&pre3),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s3, StoredCacheEntry::SkippedUnowned(_)),
                "KeptExisting hashless owned file tampered before capture + no-op chmod must not publish zzzz: {s3:?}"
            );
        }
    }

    #[test]
    fn missing_entry_identity_and_first_overlap_backdated_mtime_recover_on_solo_fixed_mtime_rewrite()
     {
        let cache = TestCache::new();
        let globs = vec!["dist/**".to_string()];
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let write_in_place_fixed_mtime = |path: &Path, data: &[u8]| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut f, data).unwrap();
            f.set_modified(fixed_mtime).unwrap();
        };

        // Case A: Owned manifest missing `entry_identities` (e.g. upgraded V4 manifest) still
        // recovers cleanly when a solo run rewrites the file at a fixed mtime.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");

            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "missing-id",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("missing-id-1"),
                project.path(),
                Some("missing-id"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            let mut stripped = owned::load_owned_manifest(&cache.root, &canonical, "missing-id");
            stripped.entry_identities.clear();
            owned::save_owned_manifest(&cache.root, &canonical, "missing-id", &stripped);

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "missing-id",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"bbbb");
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("missing-id-2"),
                project.path(),
                Some("missing-id"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::Published(_)),
                "solo fixed-mtime rewrite after missing entry_identities must publish: {s2:?}"
            );
        }

        // Case B: First-ever overlapping run creating a brand-new backdated/fixed-mtime file must
        // record `contested_hashes` so the next solo fixed-mtime rewrite recovers and publishes.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");

            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-first-ov",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "first-ov-fixed",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("first-ov-fixed-1"),
                project.path(),
                Some("first-ov-fixed"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(matches!(s1, StoredCacheEntry::SkippedUnowned(_)));
            let m1 = owned::load_owned_manifest(&cache.root, &canonical, "first-ov-fixed");
            assert_eq!(
                m1.contested_hashes.get(Path::new("dist/a.js")),
                Some(blake3::hash(b"aaaa").as_bytes()),
                "first overlapping run writing backdated fixed-mtime file must record contested_hashes"
            );

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "first-ov-fixed",
                &globs,
                None,
                &[],
            )
            .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"bbbb");
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("first-ov-fixed-2"),
                project.path(),
                Some("first-ov-fixed"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::Published(_)),
                "solo fixed-mtime rewrite after first overlapping backdated run must publish: {s2:?}"
            );
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn disjoint_non_latin_output_folders_publish_while_unicode_aliases_skip() {
        let cache = TestCache::new();
        let disjoint_pairs: &[(&str, &str, &str, &str)] = &[
            ("dist-vs-cyrillic", "dist/**", "отчёт/**", "dist/out.js"),
            ("dist-vs-hangul", "dist/**", "한국/**", "dist/out.js"),
            ("dist-vs-katakana", "dist/**", "レポート/**", "dist/out.js"),
            ("cyrillic-vs-cyrillic", "дист/**", "лог/**", "дист/out.js"),
        ];
        for (idx, (label, self_pat, sib_pat, written_rel)) in disjoint_pairs.iter().enumerate() {
            assert!(
                !owned::globs_may_intersect_for_test(self_pat, sib_pat),
                "disjoint non-Latin globs {self_pat:?} and {sib_pat:?} must not intersect"
            );
            let project = tempfile::tempdir().unwrap();
            let self_globs = vec![(*self_pat).to_string()];
            let sib_globs = vec![(*sib_pat).to_string()];
            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-nonlatin",
                &sib_globs,
                None,
                &[],
            )
            .unwrap();
            let pre = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "self-nonlatin",
                &self_globs,
                None,
                &[],
            )
            .unwrap();
            let target = project.path().join(written_rel);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, b"ok").unwrap();
            let (stored, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key(&format!("disjoint-nonlatin-{idx}-{label}")),
                project.path(),
                Some("self-nonlatin"),
                "build",
                &self_globs,
                Some(&pre),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(
                matches!(stored, StoredCacheEntry::Published(_)),
                "disjoint non-Latin case {label} must publish cleanly: {stored:?}"
            );
        }

        // Prefix/wildcard globs over accented and multi-char-folding segments must still intersect.
        for (a, b) in [
            ("dist/re*", "dist/résumé.js"),
            ("out/cafe*/**", "out/café/**"),
            ("straße/**", "stra?e/**"),
            ("caf[e]*/**", "café/**"),
            ("?/a.js", "ß/a.js"),
        ] {
            assert!(
                owned::globs_may_intersect_for_test(a, b),
                "expected Unicode wildcard/prefix globs {a:?} and {b:?} to intersect"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unchanged_owned_tamper_blocks_kept_existing_and_unchanged_contested_persists_pre_hash() {
        let cache = TestCache::new();
        let globs = vec!["dist/**".to_string()];
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let write_in_place_fixed_mtime = |path: &Path, data: &[u8]| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut f, data).unwrap();
            f.set_modified(fixed_mtime).unwrap();
        };

        // Case A: Owned file tampered before capture (same fixed mtime) and untouched during run
        // must be rejected as `SkippedUnowned` even when the target cache key already exists
        // (`KeptExisting` path must not claim tampered bytes).
        {
            let project = tempfile::tempdir().unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");
            let key = unique_key("tamper-blocks-kept-existing");

            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "tamper-kept",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"aaaa");
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &key,
                project.path(),
                Some("tamper-kept"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s1, StoredCacheEntry::Published(_)));

            std::thread::sleep(std::time::Duration::from_millis(25));
            write_in_place_fixed_mtime(&a_path, b"zzzz");

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "tamper-kept",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &key,
                project.path(),
                Some("tamper-kept"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(
                matches!(s2, StoredCacheEntry::SkippedUnowned(_)),
                "untouched pre-capture tampered file must return SkippedUnowned instead of KeptExisting: {s2:?}"
            );
        }

        // Case B: Unchanged contested file missing `contested_hashes` must persist the pre-run
        // hash into `contested_hashes` so subsequent runs do not re-hash it.
        {
            let project = tempfile::tempdir().unwrap();
            let canonical = fs::canonicalize(project.path()).unwrap();
            fs::create_dir_all(project.path().join("dist")).unwrap();
            let a_path = project.path().join("dist/a.js");

            let sib = PreExecutionOutputSnapshot::register_active_writer(
                &cache.root,
                project.path(),
                "sib-persist",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let pre1 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "contested-persist",
                &globs,
                None,
                &[],
            )
            .unwrap();
            write_in_place_fixed_mtime(&a_path, b"zzzz");
            let (s1, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("contested-persist-1"),
                project.path(),
                Some("contested-persist"),
                "build",
                &globs,
                Some(&pre1),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            drop(sib);
            assert!(matches!(s1, StoredCacheEntry::SkippedUnowned(_)));

            let mut stripped =
                owned::load_owned_manifest(&cache.root, &canonical, "contested-persist");
            stripped.contested_hashes.clear();
            owned::save_owned_manifest(&cache.root, &canonical, "contested-persist", &stripped);

            let pre2 = PreExecutionOutputSnapshot::capture_for_task(
                &cache.root,
                project.path(),
                "contested-persist",
                &globs,
                None,
                &[],
            )
            .unwrap();
            let (s2, _, _, _) = store_cache_with_root_and_patterns_counted(
                &cache.root,
                &unique_key("contested-persist-2"),
                project.path(),
                Some("contested-persist"),
                "build",
                &globs,
                Some(&pre2),
                "",
                "",
                5,
                &[],
                None,
                &|| true,
            )
            .unwrap();
            assert!(matches!(s2, StoredCacheEntry::SkippedUnowned(_)));

            let after = owned::load_owned_manifest(&cache.root, &canonical, "contested-persist");
            assert_eq!(
                after.contested_hashes.get(Path::new("dist/a.js")),
                Some(blake3::hash(b"zzzz").as_bytes()),
                "unchanged contested file must persist pre-run hash so later runs avoid re-hashing"
            );
        }
    }
}
