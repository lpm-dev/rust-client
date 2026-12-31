//! Snapshot-and-restore guard for the install state surface.
//!
//! introduces a "stage placeholder, run install, finalize manifest"
//! flow. The placeholder must NEVER survive a failed install — any error
//! between staging and finalize must restore the file bytes to their
//! pre-staging state.
//!
//! This module provides [`ManifestTransaction`], a `Drop`-based guard that
//! covers the **full install state surface**, not just `package.json`:
//!
//! 1. **Snapshotted (restore-on-rollback)** files have their bytes captured
//!    at construction time. On rollback, the bytes are written back; if the
//!    file did not exist at snapshot time, it is removed instead. Used for
//!    `package.json`, `Package.swift`, `lpm.lock`, `lpm.lockb`, and
//!    `Package.resolved`.
//! 2. **Invalidated (delete-on-rollback)** files are deleted unconditionally
//!    on rollback, regardless of their pre-snapshot state. Used for
//!    `.lpm/install-hash` — a cache file whose stale presence would let the
//!    install fast-exit fire on a project whose `node_modules/` no longer
//!    matches its lockfile. Deleting it forces the next `lpm install` to
//!    re-resolve and re-link, converging any drift.
//!
//! After the install pipeline succeeds, the caller invokes [`ManifestTransaction::commit`].
//! If anything errors before commit — `?`, early return, panic, anything —
//! the `Drop` impl restores every snapshotted path and deletes every
//! invalidated path.
//!
//! Restore is **best-effort**: a write or delete failure during `Drop` is
//! logged but does not panic, because panicking in `Drop` aborts the
//! process. Even a partial restore is strictly better than today's
//! pre-existing behavior of leaving `"*"` in the manifest, a stale lockfile
//! on disk, or an incoherent `install-hash` cache after a failed install.
//!
//! ### Why `node_modules/` is not part of the boundary
//!
//! The install pipeline mutates `node_modules/` heavily (delete + re-link),
//! and snapshotting it would mean copying potentially gigabytes of files
//! per transaction. the contract is that after a failed install,
//! the on-disk manifest and lockfiles are coherent with each other and with
//! what the user typed. The
//! `node_modules/` tree may temporarily diverge from the lockfile, but the
//! deleted `install-hash` cache forces the next `lpm install` to re-link
//! and converge. This is documented as a known limitation of the rollback
//! boundary.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const IN_MEMORY_SNAPSHOT_LIMIT: u64 = 1024 * 1024;
const IN_MEMORY_SNAPSHOT_BUDGET: usize = 8 * 1024 * 1024;

/// A guard that restores or invalidates one or more files on `Drop`,
/// unless [`Self::commit`] is called first.
///
/// Construct with `Self::snapshot` (manifest-only, must exist) or
/// [`Self::snapshot_install_state`] (manifest + lockfile + invalidation
/// targets, lockfile-tier paths may be missing). After the install
/// pipeline succeeds, call [`Self::commit`]. If anything errors before
/// commit — `?`, early return, panic, anything — the `Drop` impl runs
/// the rollback.
///
/// The guard owns its snapshot bytes; callers do not need to track them.
pub struct ManifestTransaction {
    /// Files whose bytes are restored on rollback. `original_bytes` is
    /// `Some(bytes)` if the file existed at snapshot time, or `None` if
    /// it did not (rollback removes the file in that case).
    snapshots: Vec<SnapshotEntry>,
    snapshot_indices: HashMap<PathBuf, usize>,
    folded_snapshot_indices: HashMap<String, Vec<usize>>,
    in_memory_snapshot_bytes: usize,
    /// Files deleted on rollback, regardless of their pre-snapshot state.
    /// Cache files where stale data is worse than no data.
    invalidate: Vec<PathBuf>,
    rollback_dirs: Vec<PathBuf>,
    /// Anchored directory trees that did not exist at snapshot time and may be
    /// removed recursively on rollback without following symlinks or junctions.
    rollback_created_trees: Vec<AnchoredRollbackPath>,
    /// Anchored empty directories that did not exist at snapshot time and may
    /// be pruned on rollback without following symlinks or junctions.
    rollback_created_dirs: Vec<AnchoredRollbackPath>,
    rollback_actions: Vec<Box<dyn FnOnce() + Send>>,
    commit_actions: Vec<Box<dyn FnOnce() + Send>>,
    invalidation_armed: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    committed: bool,
}

struct AnchoredRollbackPath {
    anchor_path: PathBuf,
    anchor_dir: cap_std::fs::Dir,
    relative: PathBuf,
}

struct SnapshotEntry {
    path: PathBuf,
    original: Option<SnapshotContent>,
    restore_guard: Option<PathFingerprint>,
    deferred_write_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    rebased_original: Option<std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>>,
}

impl SnapshotEntry {
    fn original_fingerprint(&self) -> std::io::Result<PathFingerprint> {
        match &self.original {
            Some(content) => content.fingerprint().map(PathFingerprint::File),
            None => Ok(PathFingerprint::Missing),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathFingerprint {
    Missing,
    File(FileFingerprint),
}

impl PathFingerprint {
    pub(crate) fn from_path(path: &Path) -> std::io::Result<Self> {
        FileFingerprint::from_path(path).map(|fingerprint| match fingerprint {
            Some(fingerprint) => Self::File(fingerprint),
            None => Self::Missing,
        })
    }

    pub(crate) fn from_path_following_capped(path: &Path, max_bytes: u64) -> std::io::Result<Self> {
        FileFingerprint::from_path_following_capped(path, max_bytes).map(|fingerprint| {
            match fingerprint {
                Some(fingerprint) => Self::File(fingerprint),
                None => Self::Missing,
            }
        })
    }

    pub(crate) fn matches_path(self, path: &Path) -> std::io::Result<bool> {
        self.matches_path_inner(path, None, false)
    }

    pub(crate) fn matches_path_following_capped(
        self,
        path: &Path,
        max_bytes: u64,
    ) -> std::io::Result<bool> {
        self.matches_path_inner(path, Some(max_bytes), true)
    }

    fn matches_path_inner(
        self,
        path: &Path,
        max_bytes: Option<u64>,
        follow_symlinks: bool,
    ) -> std::io::Result<bool> {
        match self {
            Self::Missing => {
                let meta = if follow_symlinks {
                    std::fs::metadata(path)
                } else {
                    std::fs::symlink_metadata(path)
                };
                match meta {
                    Ok(_) => Ok(false),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        Ok(true)
                    }
                    Err(error) => Err(error),
                }
            }
            Self::File(expected) => expected.matches_path_inner(path, max_bytes, follow_symlinks),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileFingerprint {
    len: u64,
    sha256: [u8; 32],
}

impl FileFingerprint {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        }
    }

    pub(crate) fn from_len_and_sha256(len: u64, sha256: [u8; 32]) -> Self {
        Self { len, sha256 }
    }

    fn from_path(path: &Path) -> std::io::Result<Option<Self>> {
        Self::from_path_inner(path, None, false)
    }

    fn from_path_following_capped(path: &Path, max_bytes: u64) -> std::io::Result<Option<Self>> {
        Self::from_path_inner(path, Some(max_bytes), true)
    }

    fn open_for_fingerprint(path: &Path, follow_symlinks: bool) -> std::io::Result<std::fs::File> {
        if !follow_symlinks {
            return lpm_common::open_nofollow(path);
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
        }
        options.open(path)
    }

    fn from_path_inner(
        path: &Path,
        max_bytes: Option<u64>,
        follow_symlinks: bool,
    ) -> std::io::Result<Option<Self>> {
        let mut file = match Self::open_for_fingerprint(path, follow_symlinks) {
            Ok(file) => file,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if (!follow_symlinks && lpm_common::is_symlink_or_junction(&metadata))
            || !metadata.is_file()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "refusing transaction guard path that is not a regular file: {}",
                    path.display()
                ),
            ));
        }
        if let Some(limit) = max_bytes
            && metadata.len() > limit
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "transaction guard path {} is {} bytes and exceeds {}-byte limit",
                    path.display(),
                    metadata.len(),
                    limit
                ),
            ));
        }
        let mut sha256 = Sha256::new();
        let mut len = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = match file.read(&mut buffer) {
                Ok(n) => n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if read == 0 {
                break;
            }
            len = len.saturating_add(read as u64);
            if let Some(limit) = max_bytes
                && len > limit
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "transaction guard path {} exceeds {}-byte limit",
                        path.display(),
                        limit
                    ),
                ));
            }
            sha256.update(&buffer[..read]);
        }
        Ok(Some(Self {
            len,
            sha256: sha256.finalize().into(),
        }))
    }

    fn matches_path_inner(
        self,
        path: &Path,
        max_bytes: Option<u64>,
        follow_symlinks: bool,
    ) -> std::io::Result<bool> {
        Ok(Self::from_path_inner(path, max_bytes, follow_symlinks)?
            .is_some_and(|current| current.len == self.len && current.sha256 == self.sha256))
    }

    fn matches_path(self, path: &Path) -> std::io::Result<bool> {
        self.matches_path_inner(path, None, false)
    }
}

enum SnapshotContent {
    Memory(Vec<u8>),
    File(std::fs::File),
}

fn refuse_symlink_transaction_path(path: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "{} is a symbolic link or directory junction; LPM refuses to modify symlinked project files for safety. Run the command in the target directory or replace it with a regular file.",
            path.display()
        ),
    )
}

impl SnapshotContent {
    fn from_bytes(bytes: Vec<u8>, in_memory_bytes: &mut usize) -> std::io::Result<Self> {
        if bytes.len() as u64 <= IN_MEMORY_SNAPSHOT_LIMIT
            && in_memory_bytes.saturating_add(bytes.len()) <= IN_MEMORY_SNAPSHOT_BUDGET
        {
            *in_memory_bytes += bytes.len();
            return Ok(Self::Memory(bytes));
        }
        let mut file = tempfile::tempfile()?;
        file.write_all(&bytes)?;
        Ok(Self::File(file))
    }

    fn from_path(path: &Path, in_memory_bytes: &mut usize) -> std::io::Result<Self> {
        let metadata = std::fs::symlink_metadata(path)?;
        if lpm_common::is_symlink_or_junction(&metadata) {
            return Err(refuse_symlink_transaction_path(path));
        }
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "refusing transaction snapshot path that is not a regular file: {}",
                    path.display()
                ),
            ));
        }
        let mut source = std::fs::File::open(path)?;
        let opened_metadata = source.metadata()?;
        if !opened_metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "transaction snapshot path changed before it could be opened: {}",
                    path.display()
                ),
            ));
        }
        let file_len = opened_metadata.len();
        if file_len <= IN_MEMORY_SNAPSHOT_LIMIT
            && in_memory_bytes.saturating_add(file_len as usize) <= IN_MEMORY_SNAPSHOT_BUDGET
        {
            let mut bytes = vec![0_u8; file_len as usize];
            source.read_exact(&mut bytes)?;
            let mut extra = [0_u8; 1];
            if source.read(&mut extra)? != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "transaction snapshot path grew while it was read: {}",
                        path.display()
                    ),
                ));
            }
            *in_memory_bytes += bytes.len();
            return Ok(Self::Memory(bytes));
        }
        let mut file = tempfile::tempfile()?;
        std::io::copy(&mut source, &mut file)?;
        Ok(Self::File(file))
    }

    fn fingerprint(&self) -> std::io::Result<FileFingerprint> {
        match self {
            Self::Memory(bytes) => Ok(FileFingerprint::from_bytes(bytes)),
            Self::File(file) => {
                let mut reader = file.try_clone()?;
                reader.seek(SeekFrom::Start(0))?;
                let mut sha256 = Sha256::new();
                let mut len = 0_u64;
                let mut buffer = [0_u8; 64 * 1024];
                loop {
                    let read = reader.read(&mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    sha256.update(&buffer[..read]);
                    len += read as u64;
                }
                Ok(FileFingerprint {
                    len,
                    sha256: sha256.finalize().into(),
                })
            }
        }
    }

    fn restore(&mut self, path: &Path) -> std::io::Result<()> {
        match self {
            Self::Memory(bytes) => lpm_common::write_file_atomic(path, bytes),
            Self::File(source) => {
                source.seek(SeekFrom::Start(0))?;
                lpm_common::write_file_atomic_with(
                    path,
                    lpm_common::AtomicWriteOptions::new(),
                    |destination| std::io::copy(source, destination).map(|_| ()),
                )
            }
        }
    }
}

impl ManifestTransaction {
    /// Snapshot the bytes of each path. ALL paths must exist; an `Err` is
    /// returned if any read fails. Convenience wrapper around
    /// [`Self::snapshot_install_state`] for the manifest-only case where
    /// callers have nothing optional to track and no cache files to
    /// invalidate. Currently used only by the unit tests in this module —
    /// production callers (the install entry points) always use
    /// [`Self::snapshot_install_state`] directly because they snapshot
    /// the full state surface.
    #[cfg(test)]
    fn snapshot(paths: &[&Path]) -> std::io::Result<Self> {
        Self::snapshot_install_state(paths, &[], &[])
    }

    /// Snapshot the full install state surface for the rollback
    /// boundary. `required` paths must exist (typically `package.json` or
    /// `Package.swift`);
    /// `optional` paths are recorded as `Some(bytes)` if present and
    /// `None` if missing (rollback will remove them); `invalidate` paths
    /// are deleted on rollback regardless of their pre-snapshot state
    /// (cache files like `.lpm/install-hash`).
    ///
    /// Used by `run_add_packages` and `run_install_filtered_add` to
    /// guard manifests (required), `lpm.lock` + `lpm.lockb` +
    /// `Package.resolved` (optional, may be absent on a fresh project), and
    /// `.lpm/install-hash` (invalidate).
    pub fn snapshot_install_state(
        required: &[&Path],
        optional: &[&Path],
        invalidate: &[&Path],
    ) -> std::io::Result<Self> {
        let mut snapshots = Vec::with_capacity(required.len() + optional.len());
        let mut snapshot_indices = HashMap::with_capacity(required.len() + optional.len());
        let mut folded_snapshot_indices: HashMap<String, Vec<usize>> =
            HashMap::with_capacity(required.len() + optional.len());
        let mut in_memory_snapshot_bytes = 0;

        for path in required {
            if snapshot_indices.contains_key(*path) {
                continue;
            }
            let metadata = std::fs::symlink_metadata(path)?;
            if lpm_common::is_symlink_or_junction(&metadata) {
                return Err(refuse_symlink_transaction_path(path));
            }
            if !metadata.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "refusing required transaction snapshot path that is not a regular file: {}",
                        path.display()
                    ),
                ));
            }
            let bytes = lpm_common::read_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                .map_err(std::io::Error::other)?;
            let idx = snapshots.len();
            snapshots.push(SnapshotEntry {
                path: path.to_path_buf(),
                original: Some(SnapshotContent::from_bytes(
                    bytes,
                    &mut in_memory_snapshot_bytes,
                )?),
                restore_guard: None,
                deferred_write_flag: None,
                rebased_original: None,
            });
            snapshot_indices.entry(path.to_path_buf()).or_insert(idx);
            folded_snapshot_indices
                .entry(lpm_common::project_git::folded_path_key(path))
                .or_default()
                .push(idx);
        }

        Self::finish_install_state_snapshot(
            snapshots,
            snapshot_indices,
            folded_snapshot_indices,
            in_memory_snapshot_bytes,
            optional,
            invalidate,
        )
    }

    /// Snapshot install state only if every required file still has the
    /// exact bytes the caller previously read.
    pub fn snapshot_install_state_if_unchanged(
        required: &[(&Path, &[u8])],
        optional: &[&Path],
        invalidate: &[&Path],
    ) -> std::io::Result<Self> {
        let mut snapshots = Vec::with_capacity(required.len() + optional.len());
        let mut snapshot_indices = HashMap::with_capacity(required.len() + optional.len());
        let mut folded_snapshot_indices: HashMap<String, Vec<usize>> =
            HashMap::with_capacity(required.len() + optional.len());
        let mut in_memory_snapshot_bytes = 0;
        Self::snapshot_optional_paths(
            &mut snapshots,
            &mut snapshot_indices,
            &mut folded_snapshot_indices,
            &mut in_memory_snapshot_bytes,
            optional,
        )?;
        let invalidate = invalidate.iter().map(|p| p.to_path_buf()).collect();

        for (path, expected) in required {
            if snapshot_indices.contains_key(*path) {
                continue;
            }
            let metadata = std::fs::symlink_metadata(path)?;
            if lpm_common::is_symlink_or_junction(&metadata) {
                return Err(refuse_symlink_transaction_path(path));
            }
            if !metadata.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "refusing required transaction snapshot path that is not a regular file: {}",
                        path.display()
                    ),
                ));
            }
            let bytes = lpm_common::read_file_capped(path, expected.len() as u64)
                .map_err(std::io::Error::other)?;
            if bytes != *expected {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{} changed since it was read", path.display()),
                ));
            }
            let idx = snapshots.len();
            snapshots.push(SnapshotEntry {
                path: path.to_path_buf(),
                original: Some(SnapshotContent::from_bytes(
                    bytes,
                    &mut in_memory_snapshot_bytes,
                )?),
                restore_guard: None,
                deferred_write_flag: None,
                rebased_original: None,
            });
            snapshot_indices.entry(path.to_path_buf()).or_insert(idx);
            folded_snapshot_indices
                .entry(lpm_common::project_git::folded_path_key(path))
                .or_default()
                .push(idx);
        }

        Ok(Self {
            snapshots,
            snapshot_indices,
            folded_snapshot_indices,
            in_memory_snapshot_bytes,
            invalidate,
            rollback_dirs: Vec::new(),
            rollback_created_trees: Vec::new(),
            rollback_created_dirs: Vec::new(),
            rollback_actions: Vec::new(),
            commit_actions: Vec::new(),
            invalidation_armed: None,
            committed: false,
        })
    }

    fn finish_install_state_snapshot(
        mut snapshots: Vec<SnapshotEntry>,
        mut snapshot_indices: HashMap<PathBuf, usize>,
        mut folded_snapshot_indices: HashMap<String, Vec<usize>>,
        mut in_memory_snapshot_bytes: usize,
        optional: &[&Path],
        invalidate: &[&Path],
    ) -> std::io::Result<Self> {
        Self::snapshot_optional_paths(
            &mut snapshots,
            &mut snapshot_indices,
            &mut folded_snapshot_indices,
            &mut in_memory_snapshot_bytes,
            optional,
        )?;

        Ok(Self {
            snapshots,
            snapshot_indices,
            folded_snapshot_indices,
            in_memory_snapshot_bytes,
            invalidate: invalidate.iter().map(|p| p.to_path_buf()).collect(),
            rollback_dirs: Vec::new(),
            rollback_created_trees: Vec::new(),
            rollback_created_dirs: Vec::new(),
            rollback_actions: Vec::new(),
            commit_actions: Vec::new(),
            invalidation_armed: None,
            committed: false,
        })
    }

    fn snapshot_optional_paths(
        snapshots: &mut Vec<SnapshotEntry>,
        snapshot_indices: &mut HashMap<PathBuf, usize>,
        folded_snapshot_indices: &mut HashMap<String, Vec<usize>>,
        in_memory_snapshot_bytes: &mut usize,
        optional: &[&Path],
    ) -> std::io::Result<()> {
        for path in optional {
            if snapshot_indices.contains_key(*path) {
                continue;
            }
            let original = match SnapshotContent::from_path(path, in_memory_snapshot_bytes) {
                Ok(content) => Some(content),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            let idx = snapshots.len();
            snapshots.push(SnapshotEntry {
                path: path.to_path_buf(),
                original,
                restore_guard: None,
                deferred_write_flag: None,
                rebased_original: None,
            });
            snapshot_indices.insert(path.to_path_buf(), idx);
            folded_snapshot_indices
                .entry(lpm_common::project_git::folded_path_key(path))
                .or_default()
                .push(idx);
        }
        Ok(())
    }

    pub fn snapshot_optional_path(&mut self, path: &Path) -> std::io::Result<()> {
        if self.snapshot_indices.contains_key(path) {
            return Ok(());
        }
        let original = match SnapshotContent::from_path(path, &mut self.in_memory_snapshot_bytes) {
            Ok(content) => Some(content),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let idx = self.snapshots.len();
        self.snapshots.push(SnapshotEntry {
            path: path.to_path_buf(),
            original,
            restore_guard: None,
            deferred_write_flag: None,
            rebased_original: None,
        });
        self.snapshot_indices.insert(path.to_path_buf(), idx);
        self.folded_snapshot_indices
            .entry(lpm_common::project_git::folded_path_key(path))
            .or_default()
            .push(idx);
        Ok(())
    }

    pub fn snapshot_optional_path_with_bytes(
        &mut self,
        path: &Path,
        original_bytes: Option<Vec<u8>>,
    ) -> std::io::Result<()> {
        if self.snapshot_indices.contains_key(path) {
            return Ok(());
        }
        let idx = self.snapshots.len();
        self.snapshots.push(SnapshotEntry {
            path: path.to_path_buf(),
            original: original_bytes
                .map(|bytes| SnapshotContent::from_bytes(bytes, &mut self.in_memory_snapshot_bytes))
                .transpose()?,
            restore_guard: None,
            deferred_write_flag: None,
            rebased_original: None,
        });
        self.snapshot_indices.insert(path.to_path_buf(), idx);
        self.folded_snapshot_indices
            .entry(lpm_common::project_git::folded_path_key(path))
            .or_default()
            .push(idx);
        Ok(())
    }

    pub fn snapshot_path_with_bytes_if_unchanged(
        &mut self,
        path: &Path,
        original_bytes: Vec<u8>,
    ) -> std::io::Result<()> {
        let fingerprint = FileFingerprint::from_bytes(&original_bytes);
        if let Some(&idx) = self.snapshot_indices.get(path) {
            let expected = match self.snapshots[idx].restore_guard {
                Some(guard) => guard,
                None => self.snapshots[idx].original_fingerprint()?,
            };
            if expected != PathFingerprint::File(fingerprint) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{} changed since it was last snapshotted", path.display()),
                ));
            }
        }
        if !fingerprint.matches_path(path)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} changed since it was read", path.display()),
            ));
        }
        self.snapshot_optional_path_with_bytes(path, Some(original_bytes))
    }

    pub fn snapshot_missing_path_if_unchanged(&mut self, path: &Path) -> std::io::Result<()> {
        if let Some(&idx) = self.snapshot_indices.get(path) {
            let expected = match self.snapshots[idx].restore_guard {
                Some(guard) => guard,
                None => self.snapshots[idx].original_fingerprint()?,
            };
            if expected != PathFingerprint::Missing {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{} changed since it was last snapshotted", path.display()),
                ));
            }
        }
        if !PathFingerprint::Missing.matches_path(path)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} changed since it was read", path.display()),
            ));
        }
        if let Some(&idx) = self.snapshot_indices.get(path) {
            self.snapshots[idx].restore_guard = Some(PathFingerprint::Missing);
            return Ok(());
        }
        let idx = self.snapshots.len();
        self.snapshots.push(SnapshotEntry {
            path: path.to_path_buf(),
            original: None,
            restore_guard: Some(PathFingerprint::Missing),
            deferred_write_flag: None,
            rebased_original: None,
        });
        self.snapshot_indices.insert(path.to_path_buf(), idx);
        self.folded_snapshot_indices
            .entry(lpm_common::project_git::folded_path_key(path))
            .or_default()
            .push(idx);
        Ok(())
    }

    pub fn invalidate_path_on_rollback(&mut self, path: PathBuf) {
        if !self.invalidate.contains(&path) {
            self.invalidate.push(path);
        }
    }

    pub fn snapshot_optional_path_from_file(
        &mut self,
        path: &Path,
        mut original: std::fs::File,
    ) -> std::io::Result<()> {
        if self.snapshot_indices.contains_key(path) {
            return Ok(());
        }
        if !original.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "refusing transaction snapshot source that is not a regular file",
            ));
        }
        original.seek(SeekFrom::Start(0))?;
        let idx = self.snapshots.len();
        self.snapshots.push(SnapshotEntry {
            path: path.to_path_buf(),
            original: Some(SnapshotContent::File(original)),
            restore_guard: None,
            deferred_write_flag: None,
            rebased_original: None,
        });
        self.snapshot_indices.insert(path.to_path_buf(), idx);
        self.folded_snapshot_indices
            .entry(lpm_common::project_git::folded_path_key(path))
            .or_default()
            .push(idx);
        Ok(())
    }

    pub fn restore_only_if_unchanged(
        &mut self,
        path: &Path,
        expected_current_bytes: &[u8],
    ) -> std::io::Result<()> {
        let idx = *self.snapshot_indices.get(path).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("transaction does not snapshot {}", path.display()),
            )
        })?;
        self.snapshots[idx].restore_guard = Some(PathFingerprint::File(
            FileFingerprint::from_bytes(expected_current_bytes),
        ));
        Ok(())
    }

    pub fn restore_only_if_missing(&mut self, path: &Path) -> std::io::Result<()> {
        let idx = *self.snapshot_indices.get(path).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("transaction does not snapshot {}", path.display()),
            )
        })?;
        self.snapshots[idx].restore_guard = Some(PathFingerprint::Missing);
        Ok(())
    }

    pub fn restore_only_if_current(&mut self, path: &Path) -> std::io::Result<()> {
        let current = PathFingerprint::from_path(path)?;
        let idx = *self.snapshot_indices.get(path).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("transaction does not snapshot {}", path.display()),
            )
        })?;
        self.snapshots[idx].restore_guard = Some(current);
        Ok(())
    }

    pub fn verify_guarded_path(&self, path: &Path) -> std::io::Result<()> {
        let Some(&idx) = self.snapshot_indices.get(path) else {
            return Ok(());
        };
        let entry = &self.snapshots[idx];
        let Some(expected) = entry.restore_guard else {
            return Ok(());
        };
        if !expected.matches_path(&entry.path)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} changed during the transaction", entry.path.display()),
            ));
        }
        Ok(())
    }

    pub fn verify_guarded_paths(&self) -> std::io::Result<()> {
        self.verify_guarded_paths_against_next(&[])
    }

    /// Verifies each guarded path against subsequent staged transactions and
    /// disk: every intervening snapshot of the path must match `expected`, and
    /// disk verification is handed off only once a later transaction also sets
    /// its own `restore_guard` on that path.
    pub fn verify_guarded_paths_against_next(
        &self,
        later_transactions: &[ManifestTransaction],
    ) -> std::io::Result<()> {
        for entry in &self.snapshots {
            let Some(expected) = entry.restore_guard else {
                continue;
            };
            let mut handed_off = false;
            let mut folded_entry: Option<String> = None;
            for later in later_transactions {
                let idx = match later.snapshot_indices.get(&entry.path).copied() {
                    Some(idx) => Some(idx),
                    None => {
                        let key = folded_entry.get_or_insert_with(|| {
                            lpm_common::project_git::folded_path_key(&entry.path)
                        });
                        later.folded_snapshot_indices.get(key).and_then(|cands| {
                            cands
                                .iter()
                                .copied()
                                .find(|&cand_idx| {
                                    lpm_common::project_git::same_entry(
                                        &entry.path,
                                        &later.snapshots[cand_idx].path,
                                    )
                                })
                                .or_else(|| {
                                    cands.iter().copied().find(|&cand_idx| {
                                        lpm_common::project_git::missing_paths_alias(
                                            &entry.path,
                                            &later.snapshots[cand_idx].path,
                                        )
                                    })
                                })
                        })
                    }
                };
                let Some(idx) = idx else {
                    continue;
                };
                let next_entry = &later.snapshots[idx];
                if next_entry.original_fingerprint()? != expected {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("{} changed during the transaction", entry.path.display()),
                    ));
                }
                if next_entry.restore_guard.is_some() {
                    handed_off = true;
                    break;
                }
            }
            if !handed_off && !expected.matches_path(&entry.path)? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{} changed during the transaction", entry.path.display()),
                ));
            }
        }
        Ok(())
    }

    pub fn remove_dirs_on_rollback(&mut self, directories: impl IntoIterator<Item = PathBuf>) {
        self.rollback_dirs.extend(directories);
    }

    /// Records relative directories under `anchor` to prune on rollback (if empty),
    /// skipping any directory that already exists at registration time and
    /// holding an open capability handle to `anchor` so swapping `anchor` on disk
    /// before rollback cannot redirect cleanup.
    pub fn remove_created_dirs_on_rollback(
        &mut self,
        anchor: &Path,
        relative_dirs: impl IntoIterator<Item = PathBuf>,
    ) {
        let Ok(anchor_dir) = open_anchor_dir_verified(anchor) else {
            return;
        };
        for relative in relative_dirs {
            if is_normal_relative_path(&relative)
                && path_absent_under_nofollow(&anchor_dir, &relative)
                && let Ok(handle) = anchor_dir.try_clone()
            {
                self.rollback_created_dirs.push(AnchoredRollbackPath {
                    anchor_path: anchor.to_path_buf(),
                    anchor_dir: handle,
                    relative,
                });
            }
        }
    }

    /// Records relative generated directory trees under `anchor` (such as SwiftPM
    /// `.build` / `.swiftpm` under a newly created Xcode wrapper) to remove
    /// recursively on rollback without following symlinks or junctions, ONLY when
    /// the path does not exist at registration time, holding an open capability
    /// handle to `anchor`.
    pub fn remove_created_trees_on_rollback(
        &mut self,
        anchor: &Path,
        relative_trees: impl IntoIterator<Item = PathBuf>,
    ) {
        let Ok(anchor_dir) = open_anchor_dir_verified(anchor) else {
            return;
        };
        for relative in relative_trees {
            if is_normal_relative_path(&relative)
                && path_absent_under_nofollow(&anchor_dir, &relative)
                && let Ok(handle) = anchor_dir.try_clone()
            {
                self.rollback_created_trees.push(AnchoredRollbackPath {
                    anchor_path: anchor.to_path_buf(),
                    anchor_dir: handle,
                    relative,
                });
            }
        }
    }

    pub fn on_rollback(&mut self, action: impl FnOnce() + Send + 'static) {
        self.rollback_actions.push(Box::new(action));
    }

    /// Registers an action to run only when [`Self::commit`] is called.
    /// Dropped without running if the transaction rolls back.
    pub fn on_commit(&mut self, action: impl FnOnce() + Send + 'static) {
        self.commit_actions.push(Box::new(action));
    }

    /// Gate invalidation-file deletion (such as `.lpm/install-hash`) behind
    /// `armed` so a pre-mutation failure (e.g. HTTP 404 before any disk write)
    /// leaves cached install state completely untouched.
    pub fn arm_invalidation_flag(&mut self, armed: std::sync::Arc<std::sync::atomic::AtomicBool>) {
        self.invalidation_armed = Some(armed);
    }

    /// Gate rollback restoration of a snapshotted path behind `written` so a
    /// deferred manifest that was never published to disk is never overwritten
    /// on rollback (preserving any concurrent user edits).
    pub fn defer_restore_until_written(
        &mut self,
        path: &Path,
        written: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<()> {
        let idx = *self.snapshot_indices.get(path).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("transaction does not snapshot {}", path.display()),
            )
        })?;
        self.snapshots[idx].deferred_write_flag = Some(written);
        Ok(())
    }

    /// Variant of [`Self::defer_restore_until_written`] that also accepts a
    /// shared rebase slot: when a concurrent user edit is merged at
    /// finalization time, storing the user's pre-merge bytes in `rebased`
    /// ensures any subsequent rollback restores the user's edited content
    /// rather than overwriting it with the stale pre-install snapshot.
    pub fn defer_restore_until_written_with_rebase(
        &mut self,
        path: &Path,
        written: std::sync::Arc<std::sync::atomic::AtomicBool>,
        rebased: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    ) -> std::io::Result<()> {
        let idx = *self.snapshot_indices.get(path).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("transaction does not snapshot {}", path.display()),
            )
        })?;
        self.snapshots[idx].deferred_write_flag = Some(written);
        self.snapshots[idx].rebased_original = Some(rebased);
        Ok(())
    }

    /// Mark the transaction as successful. The `Drop` impl will not
    /// restore or invalidate anything after this is called. Consumes
    /// `self` so the guard is unambiguously released.
    pub fn commit(mut self) {
        self.committed = true;
        for action in self.commit_actions.drain(..) {
            action();
        }
    }
}

impl Drop for ManifestTransaction {
    fn drop(&mut self) {
        if self.committed {
            return;
        }

        for action in self.rollback_actions.drain(..).rev() {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)).is_err() {
                tracing::error!("manifest transaction rollback action panicked");
            }
        }

        // (1) Restore snapshotted paths.
        for entry in &mut self.snapshots {
            if entry
                .deferred_write_flag
                .as_ref()
                .is_some_and(|written| !written.load(std::sync::atomic::Ordering::Acquire))
            {
                // This transaction never wrote this path to disk, so rollback
                // must never overwrite it (preserving concurrent user edits).
                continue;
            }
            if !crate::install_recovery::may_restore(&entry.path) {
                continue;
            }
            if let Some(expected) = entry.restore_guard {
                match expected.matches_path(&entry.path) {
                    Ok(true) => {
                        if entry.original_fingerprint().ok() == Some(expected) {
                            // Avoid needlessly rewriting an untouched pre-guarded file on rollback.
                            continue;
                        }
                    }
                    Ok(false) => {
                        tracing::warn!(
                            "manifest transaction rollback: preserved concurrently changed {}",
                            entry.path.display()
                        );
                        continue;
                    }
                    Err(error) => {
                        tracing::error!(
                            "manifest transaction rollback: could not verify {} before restore; preserving it: {error}",
                            entry.path.display()
                        );
                        continue;
                    }
                }
            } else if entry
                .original_fingerprint()
                .ok()
                .is_some_and(|orig| orig.matches_path(&entry.path).unwrap_or(false))
            {
                // Avoid needlessly rewriting an untouched file on rollback.
                continue;
            }
            if let Some(rebased_bytes) = entry.rebased_original.as_ref().and_then(|slot| {
                slot.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            }) {
                let rebased_fp = PathFingerprint::File(FileFingerprint::from_bytes(&rebased_bytes));
                if !rebased_fp.matches_path(&entry.path).unwrap_or(false)
                    && let Err(e) = lpm_common::write_file_atomic(&entry.path, &rebased_bytes)
                {
                    tracing::error!(
                        "manifest transaction rollback: failed to restore rebased {}: {e}",
                        entry.path.display()
                    );
                }
                continue;
            }
            match &mut entry.original {
                Some(original) => {
                    if let Err(e) = original.restore(&entry.path) {
                        tracing::error!(
                            "manifest transaction rollback: failed to restore {}: {e}",
                            entry.path.display()
                        );
                    }
                }
                None => {
                    // File did not exist at snapshot time. If it exists
                    // now, remove it; otherwise nothing to do.
                    match std::fs::remove_file(&entry.path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            tracing::error!(
                                "manifest transaction rollback: failed to remove {}: {e}",
                                entry.path.display()
                            );
                        }
                    }
                }
            }
        }

        // (2) Invalidate cache paths (skipped when gated by an unarmed flag
        // because no disk state was mutated yet).
        let should_invalidate = self
            .invalidation_armed
            .as_ref()
            .is_none_or(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
        if should_invalidate {
            for path in &self.invalidate {
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        tracing::error!(
                            "manifest transaction rollback: failed to invalidate {}: {e}",
                            path.display()
                        );
                    }
                }
            }
        }

        self.rollback_created_trees.sort_unstable_by(|left, right| {
            right
                .relative
                .components()
                .count()
                .cmp(&left.relative.components().count())
                .then_with(|| right.anchor_path.cmp(&left.anchor_path))
                .then_with(|| right.relative.cmp(&left.relative))
        });
        self.rollback_created_trees.dedup_by(|left, right| {
            left.anchor_path == right.anchor_path && left.relative == right.relative
        });
        for entry in &self.rollback_created_trees {
            if let Err(error) = remove_tree_under_nofollow(&entry.anchor_dir, &entry.relative) {
                tracing::error!(
                    "manifest transaction rollback: failed to remove generated tree {}: {error}",
                    entry.anchor_path.join(&entry.relative).display()
                );
            }
        }

        self.rollback_created_dirs.sort_unstable_by(|left, right| {
            right
                .relative
                .components()
                .count()
                .cmp(&left.relative.components().count())
                .then_with(|| right.anchor_path.cmp(&left.anchor_path))
                .then_with(|| right.relative.cmp(&left.relative))
        });
        self.rollback_created_dirs.dedup_by(|left, right| {
            left.anchor_path == right.anchor_path && left.relative == right.relative
        });
        for entry in &self.rollback_created_dirs {
            if let Err(error) = remove_empty_dir_under_nofollow(&entry.anchor_dir, &entry.relative)
            {
                tracing::error!(
                    "manifest transaction rollback: failed to remove directory {}: {error}",
                    entry.anchor_path.join(&entry.relative).display()
                );
            }
        }

        self.rollback_dirs.sort_unstable_by(|left, right| {
            right
                .components()
                .count()
                .cmp(&left.components().count())
                .then_with(|| right.cmp(left))
        });
        self.rollback_dirs.dedup();
        for path in &self.rollback_dirs {
            match std::fs::remove_dir(path) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(error) => {
                    tracing::error!(
                        "manifest transaction rollback: failed to remove directory {}: {error}",
                        path.display()
                    );
                }
            }
        }
    }
}

fn is_normal_relative_path(relative: &Path) -> bool {
    let mut has_component = false;
    for component in relative.components() {
        match component {
            std::path::Component::Normal(_) => has_component = true,
            _ => return false,
        }
    }
    has_component
}

fn open_anchor_dir_verified(anchor: &Path) -> std::io::Result<cap_std::fs::Dir> {
    let dir = cap_std::fs::Dir::open_ambient_dir(anchor, cap_std::ambient_authority())?;
    let meta = dir.dir_metadata()?;
    if lpm_common::symlink::cap_metadata_is_link(&meta) || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "rollback anchor is not a real directory",
        ));
    }
    Ok(dir)
}

fn open_dir_nofollow_verified(
    dir: &cap_std::fs::Dir,
    part: &std::ffi::OsStr,
) -> std::io::Result<cap_std::fs::Dir> {
    use cap_fs_ext::DirExt as _;

    let child = dir.open_dir_nofollow(part)?;
    let meta = child.dir_metadata()?;
    if lpm_common::symlink::cap_metadata_is_link(&meta) || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "refusing to traverse symlink or reparse point during rollback",
        ));
    }
    Ok(child)
}

fn path_absent_under_nofollow(anchor_dir: &cap_std::fs::Dir, relative: &Path) -> bool {
    let Ok(mut dir) = anchor_dir.try_clone() else {
        return false;
    };
    let components: Vec<&std::ffi::OsStr> = relative
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();
    let Some((leaf, parents)) = components.split_last() else {
        return false;
    };
    for part in parents {
        match open_dir_nofollow_verified(&dir, part) {
            Ok(next) => dir = next,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return true;
            }
            Err(_) => return false,
        }
    }
    matches!(
        dir.symlink_metadata(leaf),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            )
    )
}

fn open_parent_under_nofollow(
    anchor_dir: &cap_std::fs::Dir,
    relative: &Path,
) -> std::io::Result<Option<(cap_std::fs::Dir, std::ffi::OsString)>> {
    let mut dir = anchor_dir.try_clone()?;
    let components: Vec<&std::ffi::OsStr> = relative
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();
    let Some((leaf, parents)) = components.split_last() else {
        return Ok(None);
    };
    for part in parents {
        match open_dir_nofollow_verified(&dir, part) {
            Ok(next) => dir = next,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Some((dir, (*leaf).to_os_string())))
}

fn remove_dir_contents_nofollow(dir: &cap_std::fs::Dir) -> std::io::Result<()> {
    for entry in dir.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let meta = match dir.symlink_metadata(&name) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if lpm_common::symlink::cap_metadata_is_link(&meta) {
            match lpm_common::symlink::cap_remove_link(dir, &name, &meta) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        } else if meta.is_dir() {
            match open_dir_nofollow_verified(dir, &name) {
                Ok(child) => {
                    remove_dir_contents_nofollow(&child)?;
                    drop(child);
                    match dir.remove_dir(&name) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    // Entry turned into a link/reparse point concurrently; remove the link itself.
                    if let Ok(fresh_meta) = dir.symlink_metadata(&name)
                        && lpm_common::symlink::cap_metadata_is_link(&fresh_meta)
                    {
                        match lpm_common::symlink::cap_remove_link(dir, &name, &fresh_meta) {
                            Ok(()) => {}
                            Err(remove_err)
                                if remove_err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(remove_err) => return Err(remove_err),
                        }
                    } else {
                        return Err(error);
                    }
                }
            }
        } else {
            match dir.remove_file(&name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn remove_tree_under_nofollow(
    anchor_dir: &cap_std::fs::Dir,
    relative: &Path,
) -> std::io::Result<()> {
    let Some((parent, leaf)) = open_parent_under_nofollow(anchor_dir, relative)? else {
        return Ok(());
    };
    let meta = match parent.symlink_metadata(&leaf) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if lpm_common::symlink::cap_metadata_is_link(&meta) {
        return match lpm_common::symlink::cap_remove_link(&parent, &leaf, &meta) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        };
    }
    if meta.is_dir() {
        match open_dir_nofollow_verified(&parent, &leaf) {
            Ok(child) => {
                remove_dir_contents_nofollow(&child)?;
                drop(child);
                match parent.remove_dir(&leaf) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                if let Ok(fresh_meta) = parent.symlink_metadata(&leaf)
                    && lpm_common::symlink::cap_metadata_is_link(&fresh_meta)
                {
                    match lpm_common::symlink::cap_remove_link(&parent, &leaf, &fresh_meta) {
                        Ok(()) => return Ok(()),
                        Err(remove_err) if remove_err.kind() == std::io::ErrorKind::NotFound => {
                            return Ok(());
                        }
                        Err(remove_err) => return Err(remove_err),
                    }
                }
                Err(error)
            }
        }
    } else {
        match parent.remove_file(&leaf) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn remove_empty_dir_under_nofollow(
    anchor_dir: &cap_std::fs::Dir,
    relative: &Path,
) -> std::io::Result<()> {
    let Some((parent, leaf)) = open_parent_under_nofollow(anchor_dir, relative)? else {
        return Ok(());
    };
    let meta = match parent.symlink_metadata(&leaf) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if lpm_common::symlink::cap_metadata_is_link(&meta) || !meta.is_dir() {
        return Ok(());
    }
    match open_dir_nofollow_verified(&parent, &leaf) {
        Ok(child) => drop(child),
        Err(_) => return Ok(()),
    }
    match parent.remove_dir(&leaf) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(path: &Path, content: &[u8]) {
        fs::write(path, content).unwrap();
    }

    fn read(path: &Path) -> Vec<u8> {
        fs::read(path).unwrap()
    }

    #[test]
    fn snapshot_records_original_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        write(&path, br#"{"name":"original"}"#);

        let tx = ManifestTransaction::snapshot(&[&path]).unwrap();

        // Mutate, then drop without commit → snapshot bytes restored.
        write(&path, br#"{"name":"corrupted"}"#);
        drop(tx);
        assert_eq!(read(&path), br#"{"name":"original"}"#);
    }

    #[test]
    fn rollback_removes_only_newly_created_trees_and_preserves_preexisting_ones() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("project.pbxproj");
        write(&manifest, b"original pbxproj");

        let wrapper_root = dir.path().join("Packages/LPMDependencies");
        let existing_build = wrapper_root.join(".build");
        let new_swiftpm = wrapper_root.join(".swiftpm");
        fs::create_dir_all(&existing_build).unwrap();
        write(&existing_build.join("keep.txt"), b"keep");

        let mut tx = ManifestTransaction::snapshot_install_state(&[&manifest], &[], &[]).unwrap();
        tx.remove_created_trees_on_rollback(
            dir.path(),
            [
                PathBuf::from("Packages/LPMDependencies/.build"),
                PathBuf::from("Packages/LPMDependencies/.swiftpm"),
            ],
        );
        tx.remove_created_dirs_on_rollback(
            dir.path(),
            [
                PathBuf::from("Packages/LPMDependencies"),
                PathBuf::from("Packages"),
            ],
        );

        fs::create_dir_all(new_swiftpm.join("configuration")).unwrap();
        write(&new_swiftpm.join("configuration/registries.json"), b"{}");
        write(&manifest, b"mutated");

        drop(tx);

        assert_eq!(read(&manifest), b"original pbxproj");
        assert!(
            !new_swiftpm.exists(),
            "newly created .swiftpm tree must be removed on rollback"
        );
        assert_eq!(
            read(&existing_build.join("keep.txt")),
            b"keep",
            "pre-existing .build tree must be preserved on rollback"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_refuses_to_follow_symlinked_ancestor_outside_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_victim = outside.path().join("victim.txt");
        write(&outside_victim, b"do not delete");

        let manifest = dir.path().join("project.pbxproj");
        write(&manifest, b"original");

        let mut tx = ManifestTransaction::snapshot_install_state(&[&manifest], &[], &[]).unwrap();
        tx.remove_created_trees_on_rollback(
            dir.path(),
            [PathBuf::from("Packages/LPMDependencies/.build")],
        );
        tx.remove_created_dirs_on_rollback(
            dir.path(),
            [
                PathBuf::from("Packages/LPMDependencies"),
                PathBuf::from("Packages"),
            ],
        );

        // Swap `Packages` for a symlink pointing outside the project before rollback.
        std::os::unix::fs::symlink(outside.path(), dir.path().join("Packages")).unwrap();
        drop(tx);

        assert_eq!(
            read(&outside_victim),
            b"do not delete",
            "symlinked ancestor must never redirect rollback removal outside the anchor"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_holds_open_anchor_handle_when_anchor_path_is_swapped() {
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        let moved_project = parent.path().join("project-moved");
        let outside = parent.path().join("outside");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(outside.join("Packages/LPMDependencies/.build")).unwrap();
        let outside_victim = outside.join("Packages/LPMDependencies/.build/victim.txt");
        write(&outside_victim, b"unrelated target");

        let manifest = project.join("project.pbxproj");
        write(&manifest, b"original");

        let mut tx = ManifestTransaction::snapshot_install_state(&[&manifest], &[], &[]).unwrap();
        tx.remove_created_trees_on_rollback(
            &project,
            [PathBuf::from("Packages/LPMDependencies/.build")],
        );
        tx.remove_created_dirs_on_rollback(
            &project,
            [
                PathBuf::from("Packages/LPMDependencies"),
                PathBuf::from("Packages"),
            ],
        );

        let created_build = project.join("Packages/LPMDependencies/.build");
        fs::create_dir_all(&created_build).unwrap();
        write(&created_build.join("artifact.o"), b"generated");

        // Rename the anchor directory and put a symlink to `outside` at the original path.
        fs::rename(&project, &moved_project).unwrap();
        std::os::unix::fs::symlink(&outside, &project).unwrap();

        drop(tx);

        assert_eq!(
            read(&outside_victim),
            b"unrelated target",
            "swapping the anchor path must never redirect rollback deletion into an unrelated directory"
        );
        assert!(
            !moved_project.join("Packages").exists(),
            "held anchor capability must still clean up the original directory tree"
        );
    }

    #[test]
    fn on_commit_runs_only_when_committed() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Package.swift");
        write(&path, b"original");

        let runs = Arc::new(AtomicUsize::new(0));
        {
            let mut tx = ManifestTransaction::snapshot(&[&path]).unwrap();
            let runs_clone = Arc::clone(&runs);
            tx.on_commit(move || {
                runs_clone.fetch_add(1, Ordering::SeqCst);
            });
            drop(tx);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 0);

        {
            let mut tx = ManifestTransaction::snapshot(&[&path]).unwrap();
            let runs_clone = Arc::clone(&runs);
            tx.on_commit(move || {
                runs_clone.fetch_add(1, Ordering::SeqCst);
            });
            tx.commit();
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn drop_without_commit_restores_modified_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        let original = br#"{"name":"original","dependencies":{}}"#;
        write(&path, original);

        {
            let _tx = ManifestTransaction::snapshot(&[&path]).unwrap();
            // Mutate the manifest the way the stage step would.
            write(&path, br#"{"name":"original","dependencies":{"ms":"*"}}"#);
            // Drop here → rollback.
        }

        assert_eq!(
            read(&path),
            original,
            "manifest bytes must be restored byte-for-byte after Drop"
        );
    }

    #[test]
    fn commit_disables_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        write(&path, br#"{"name":"original"}"#);

        let tx = ManifestTransaction::snapshot(&[&path]).unwrap();
        write(&path, br#"{"name":"finalized"}"#);
        tx.commit();

        assert_eq!(
            read(&path),
            br#"{"name":"finalized"}"#,
            "committed transaction must NOT restore on drop"
        );
    }

    #[test]
    fn guarded_rollback_preserves_a_concurrent_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        write(&path, br#"{"name":"original"}"#);

        let mut tx = ManifestTransaction::snapshot(&[&path]).unwrap();
        let staged = br#"{"name":"staged"}"#;
        tx.restore_only_if_unchanged(&path, staged).unwrap();
        write(&path, staged);
        write(&path, br#"{"name":"external-edit"}"#);
        drop(tx);

        assert_eq!(read(&path), br#"{"name":"external-edit"}"#);
    }

    #[test]
    fn guarded_rollback_preserves_a_file_created_after_the_transaction_removed_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        write(&path, b"original");

        let mut tx = ManifestTransaction::snapshot(&[&path]).unwrap();
        fs::remove_file(&path).unwrap();
        tx.restore_only_if_current(&path).unwrap();
        write(&path, b"external-edit");
        drop(tx);

        assert_eq!(read(&path), b"external-edit");
    }

    #[test]
    fn guarded_rollback_preserves_a_missing_path_after_the_transaction_created_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");

        let mut tx = ManifestTransaction::snapshot_install_state(&[], &[&path], &[]).unwrap();
        write(&path, b"created-by-transaction");
        tx.restore_only_if_current(&path).unwrap();
        fs::remove_file(&path).unwrap();
        drop(tx);

        assert!(!path.exists());
    }

    #[test]
    fn guarded_verification_accepts_only_the_staged_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        write(&path, br#"{"name":"original"}"#);

        let mut tx = ManifestTransaction::snapshot(&[&path]).unwrap();
        let staged = br#"{"name":"staged"}"#;
        tx.restore_only_if_unchanged(&path, staged).unwrap();
        write(&path, staged);
        assert!(tx.verify_guarded_paths().is_ok());

        write(&path, br#"{"name":"external-edit"}"#);
        assert!(tx.verify_guarded_paths().is_err());
    }

    #[test]
    fn guarded_verification_accepts_staged_bytes_larger_than_the_config_read_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        write(&path, br#"{"name":"original"}"#);

        let mut tx = ManifestTransaction::snapshot(&[&path]).unwrap();
        let staged_len = usize::try_from(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).unwrap() + 1;
        let staged = vec![b' '; staged_len];
        tx.restore_only_if_unchanged(&path, &staged).unwrap();
        write(&path, &staged);

        assert!(tx.verify_guarded_paths().is_ok());
    }

    #[test]
    fn guarded_rollback_removes_a_file_created_by_the_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("created.json");

        let mut tx = ManifestTransaction::snapshot_install_state(&[], &[&path], &[]).unwrap();
        write(&path, b"transaction output");
        tx.restore_only_if_current(&path).unwrap();
        drop(tx);

        assert!(!path.exists());
    }

    #[test]
    fn guarded_rollback_preserves_a_file_created_after_expected_removal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("created.json");
        write(&path, b"original");

        let mut tx = ManifestTransaction::snapshot(&[&path]).unwrap();
        fs::remove_file(&path).unwrap();
        tx.restore_only_if_current(&path).unwrap();
        write(&path, b"external replacement");
        drop(tx);

        assert_eq!(read(&path), b"external replacement");
    }

    #[test]
    fn multiple_paths_all_restored() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("pkg-a.json");
        let b = dir.path().join("pkg-b.json");
        write(&a, b"original-a");
        write(&b, b"original-b");

        {
            let _tx = ManifestTransaction::snapshot(&[&a, &b]).unwrap();
            write(&a, b"modified-a");
            write(&b, b"modified-b");
        }

        assert_eq!(read(&a), b"original-a");
        assert_eq!(read(&b), b"original-b");
    }

    #[test]
    fn snapshot_from_open_file_restores_destination_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("destination.bin");
        let backup = dir.path().join("backup.bin");
        write(&destination, b"original destination");
        write(&backup, b"original destination");

        {
            let mut transaction = ManifestTransaction::snapshot(&[]).unwrap();
            transaction
                .snapshot_optional_path_from_file(
                    &destination,
                    std::fs::File::open(&backup).unwrap(),
                )
                .unwrap();
            write(&destination, b"replacement");
        }

        assert_eq!(read(&destination), b"original destination");
    }

    #[test]
    fn snapshot_fails_if_required_path_does_not_exist() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.json");

        let result = ManifestTransaction::snapshot(&[&missing]);
        assert!(
            result.is_err(),
            "snapshot must error on missing required path"
        );
    }

    #[test]
    fn rollback_is_best_effort_when_path_removed_after_snapshot() {
        // If the install pipeline removes the manifest entirely (unlikely
        // but possible), Drop should not panic. The restore logs a tracing
        // error and continues.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        write(&path, br#"{"name":"original"}"#);

        {
            let _tx = ManifestTransaction::snapshot(&[&path]).unwrap();
            // The directory ITSELF survives, so write() during Drop will
            // succeed and recreate the file with the original bytes.
            fs::remove_file(&path).unwrap();
            // Drop here.
        }

        // File should be restored because the parent dir still exists.
        assert!(path.exists());
        assert_eq!(read(&path), br#"{"name":"original"}"#);
    }

    #[test]
    fn rollback_does_not_panic_when_parent_dir_gone() {
        // Worst case: the entire parent directory is gone by Drop time.
        // Drop must not panic.
        let path = {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join("package.json");
            write(&p, b"original");

            let _tx = ManifestTransaction::snapshot(&[&p]).unwrap();
            // Stash the path before tempdir is dropped.
            p
            // `dir` drops here, removing the entire directory tree.
            // `_tx` then drops, attempting to restore — should NOT panic.
        };

        // If we got here without panicking, the test passes.
        assert!(!path.exists(), "parent dir was cleaned up");
    }

    #[test]
    fn empty_transaction_is_a_noop() {
        // Snapshotting zero paths must succeed and Drop must not panic.
        // This is the `run_install_filtered_add` corner case where the
        // resolver returns an empty target list — the transaction is
        // constructed with no entries and dropped without commit.
        let tx = ManifestTransaction::snapshot(&[]).unwrap();
        drop(tx);
    }

    // ── snapshot_install_state ──────────────────────────────────────────

    /// Required path must exist; missing required path is an error.
    #[test]
    fn snapshot_install_state_errors_on_missing_required() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.json");

        let result = ManifestTransaction::snapshot_install_state(&[&missing], &[], &[]);
        assert!(result.is_err());
    }

    /// Optional path may be missing; the snapshot records `None` and
    /// rollback removes the file if it appears later.
    #[test]
    fn snapshot_install_state_optional_missing_then_created_is_removed_on_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        let lockfile = dir.path().join("lpm.lock");
        write(&manifest, b"{}");
        // `lockfile` does not exist.

        {
            let _tx = ManifestTransaction::snapshot_install_state(&[&manifest], &[&lockfile], &[])
                .unwrap();
            // Pipeline creates a lockfile.
            write(&lockfile, b"new lockfile bytes");
        }
        // Drop → manifest stays as-is, lockfile is removed.

        assert_eq!(read(&manifest), b"{}");
        assert!(
            !lockfile.exists(),
            "lockfile that did not exist before snapshot must be removed on rollback"
        );
    }

    /// Optional path that existed at snapshot time is restored to its
    /// original bytes, even if the install pipeline deleted it
    /// in-between (which `run_add_packages` does for re-resolution).
    #[test]
    fn snapshot_install_state_optional_existing_is_restored_after_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        let lockfile = dir.path().join("lpm.lock");
        write(&manifest, b"{}");
        write(&lockfile, b"original lockfile bytes");

        {
            let _tx = ManifestTransaction::snapshot_install_state(&[&manifest], &[&lockfile], &[])
                .unwrap();
            // Pipeline removes the lockfile mid-install.
            fs::remove_file(&lockfile).unwrap();
            // And then writes a new one.
            write(&lockfile, b"new lockfile bytes");
        }
        // Drop → lockfile bytes restored to original.

        assert_eq!(
            read(&lockfile),
            b"original lockfile bytes",
            "optional path with pre-snapshot bytes must be restored"
        );
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_install_state_refuses_optional_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), b"private outside bytes").unwrap();
        let linked_lockfile = dir.path().join("package-lock.json");
        std::os::unix::fs::symlink(outside.path(), &linked_lockfile).unwrap();

        let err = ManifestTransaction::snapshot_install_state(&[], &[&linked_lockfile], &[])
            .err()
            .expect("optional symlink must be refused");
        assert!(
            err.to_string().contains("symbolic link"),
            "symlink refusal should explain the safety reason: {err}"
        );

        let linked_manifest = dir.path().join("package.json");
        std::os::unix::fs::symlink(outside.path(), &linked_manifest).unwrap();
        let required_err = ManifestTransaction::snapshot(&[&linked_manifest])
            .err()
            .expect("required symlink must be refused");
        assert!(
            required_err.to_string().contains("symbolic link")
                && required_err.to_string().contains("regular file"),
            "required manifest symlink refusal should guide the user: {required_err}"
        );
    }

    /// Invalidate paths are deleted on rollback regardless of their
    /// pre-snapshot state. Cache invalidation contract.
    #[test]
    fn snapshot_install_state_invalidate_path_deleted_on_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        let install_hash = dir.path().join(".lpm").join("install-hash");
        write(&manifest, b"{}");
        fs::create_dir_all(install_hash.parent().unwrap()).unwrap();
        write(&install_hash, b"existing hash");

        {
            let _tx =
                ManifestTransaction::snapshot_install_state(&[&manifest], &[], &[&install_hash])
                    .unwrap();
            // Pipeline writes a new hash.
            write(&install_hash, b"new hash");
        }
        // Drop → install-hash deleted (NOT restored to "existing hash").

        assert!(
            !install_hash.exists(),
            "invalidate path must be deleted on rollback regardless of pre-snapshot state"
        );
    }

    /// Invalidate path may not exist at snapshot time and may not be
    /// created during the transaction. Drop must not panic.
    #[test]
    fn snapshot_install_state_invalidate_path_missing_throughout_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        let install_hash = dir.path().join(".lpm").join("install-hash");
        write(&manifest, b"{}");
        // install-hash does not exist; never created during the tx.

        {
            let _tx =
                ManifestTransaction::snapshot_install_state(&[&manifest], &[], &[&install_hash])
                    .unwrap();
        }
        // Drop → no-op for the missing invalidate path. Must not panic.

        assert!(!install_hash.exists());
    }

    /// Commit on a snapshot_install_state transaction must skip BOTH
    /// the snapshot restore and the invalidation pass.
    #[test]
    fn snapshot_install_state_commit_skips_both_restore_and_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("package.json");
        let lockfile = dir.path().join("lpm.lock");
        let install_hash = dir.path().join(".lpm").join("install-hash");
        write(&manifest, b"{}");
        write(&lockfile, b"original");
        fs::create_dir_all(install_hash.parent().unwrap()).unwrap();

        let tx = ManifestTransaction::snapshot_install_state(
            &[&manifest],
            &[&lockfile],
            &[&install_hash],
        )
        .unwrap();

        write(&manifest, b"{\"new\":true}");
        write(&lockfile, b"new lockfile");
        write(&install_hash, b"new hash");

        tx.commit();

        assert_eq!(read(&manifest), b"{\"new\":true}");
        assert_eq!(read(&lockfile), b"new lockfile");
        assert_eq!(read(&install_hash), b"new hash");
    }

    #[test]
    fn rollback_restores_file_backed_large_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.lock");
        let original = vec![b'a'; IN_MEMORY_SNAPSHOT_LIMIT as usize + 1];
        write(&path, &original);

        let transaction = ManifestTransaction::snapshot_install_state(&[], &[&path], &[]).unwrap();
        write(&path, b"changed");
        drop(transaction);

        assert_eq!(read(&path), original);
    }

    #[test]
    fn rollback_directory_registration_defers_normalization_until_rollback() {
        let directory = PathBuf::from("nested/directory");
        let mut transaction = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();

        transaction.remove_dirs_on_rollback([directory.clone()]);
        transaction.remove_dirs_on_rollback([directory]);

        assert_eq!(transaction.rollback_dirs.len(), 2);
        transaction.commit();
    }

    #[test]
    fn sequential_transactions_verify_chained_guards_and_rollback_in_lifo_order() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("lpm-sources.json");
        write(&state, b"v0");

        let mut tx1 = ManifestTransaction::snapshot_install_state(&[], &[&state], &[]).unwrap();
        write(&state, b"v1");
        tx1.restore_only_if_current(&state).unwrap();

        let mut tx2 = ManifestTransaction::snapshot_install_state(&[], &[&state], &[]).unwrap();
        write(&state, b"v2");
        tx2.restore_only_if_current(&state).unwrap();

        // Chained verification accepts tx2 superseding tx1's guard.
        tx1.verify_guarded_paths_against_next(std::slice::from_ref(&tx2))
            .unwrap();
        tx2.verify_guarded_paths_against_next(&[]).unwrap();

        // LIFO rollback restores v2 -> v1 -> v0.
        drop(tx2);
        assert_eq!(read(&state), b"v1");
        drop(tx1);
        assert_eq!(read(&state), b"v0");
    }

    #[test]
    fn sequential_transactions_reject_external_modification_between_transactions() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("lpm-sources.json");
        write(&state, b"v0");

        let mut tx1 = ManifestTransaction::snapshot_install_state(&[], &[&state], &[]).unwrap();
        write(&state, b"v1");
        tx1.restore_only_if_current(&state).unwrap();

        // External write mutates the file before tx2 snapshots it.
        write(&state, b"external");
        let mut tx2 = ManifestTransaction::snapshot_install_state(&[], &[&state], &[]).unwrap();
        write(&state, b"v2");
        tx2.restore_only_if_current(&state).unwrap();

        assert!(
            tx1.verify_guarded_paths_against_next(std::slice::from_ref(&tx2))
                .is_err()
        );
        tx2.commit();
        tx1.commit();
    }

    #[test]
    fn chained_verification_detects_external_edit_after_unguarded_intermediate_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("package.json");
        write(&pkg, b"v0");

        let mut tx1 = ManifestTransaction::snapshot_install_state(&[], &[&pkg], &[]).unwrap();
        write(&pkg, b"v1");
        tx1.restore_only_if_current(&pkg).unwrap();

        // tx2 snapshots package.json but does not modify or guard it.
        let tx2 = ManifestTransaction::snapshot_install_state(&[], &[&pkg], &[]).unwrap();
        // External modification happens after tx2 snapshotted package.json.
        write(&pkg, b"external-edit");

        assert!(
            tx1.verify_guarded_paths_against_next(std::slice::from_ref(&tx2))
                .is_err(),
            "unguarded intermediate snapshot must not terminate guard chain"
        );
        tx2.commit();
        tx1.commit();
    }

    #[test]
    fn missing_path_fingerprint_accepts_not_a_directory_when_parent_becomes_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_dir = dir.path().join("Legacy");
        let old_file = legacy_dir.join("Old.swift");
        fs::create_dir_all(&legacy_dir).unwrap();
        write(&old_file, b"old");

        let mut tx = ManifestTransaction::snapshot_install_state(&[], &[&old_file], &[]).unwrap();
        fs::remove_file(&old_file).unwrap();
        fs::remove_dir(&legacy_dir).unwrap();
        tx.restore_only_if_current(&old_file).unwrap();

        // A later child creates a regular file at `Legacy`, so stat'ing `Legacy/Old.swift` yields ENOTDIR.
        write(&legacy_dir, b"new file");
        tx.verify_guarded_paths().unwrap();
        tx.commit();
    }

    #[test]
    fn restore_only_if_missing_rejects_concurrently_created_file() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("lpm-sources.json");

        let mut tx = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx.snapshot_missing_path_if_unchanged(&state).unwrap();

        write(&state, b"concurrent");
        assert!(tx.verify_guarded_path(&state).is_err());

        // Rollback preserves the concurrently created file instead of deleting it.
        drop(tx);
        assert_eq!(read(&state), b"concurrent");
    }

    #[test]
    fn snapshot_missing_path_if_unchanged_preserves_preexisting_concurrent_file_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("lpm-sources.json");
        write(&state, b"concurrent");

        {
            let mut tx = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
            assert!(tx.snapshot_missing_path_if_unchanged(&state).is_err());
        }

        // Dropping the failed transaction must NOT delete the concurrently created file.
        assert_eq!(read(&state), b"concurrent");
    }

    #[cfg(unix)]
    #[test]
    fn drop_skips_rewriting_untouched_pre_guarded_file() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("lpm-sources.json");
        write(&state, b"{\"schemaVersion\":1}\n");
        let ino_before = fs::metadata(&state).unwrap().ino();

        let mut tx = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx.snapshot_path_with_bytes_if_unchanged(&state, b"{\"schemaVersion\":1}\n".to_vec())
            .unwrap();
        tx.restore_only_if_unchanged(&state, b"{\"schemaVersion\":1}\n")
            .unwrap();
        drop(tx);

        assert_eq!(
            fs::metadata(&state).unwrap().ino(),
            ino_before,
            "untouched pre-guarded file should not be rewritten on rollback"
        );
    }

    #[test]
    fn verify_guarded_paths_hands_off_deleted_and_parent_case_aliases() {
        let dir = tempfile::tempdir().unwrap();
        if !lpm_common::project_git::directory_ignores_case(dir.path()) {
            return;
        }
        let ui_lower = dir.path().join("src/ui");
        fs::create_dir_all(&ui_lower).unwrap();
        let file_upper = ui_lower.join("Foo.tsx");
        let file_lower_parent_upper = dir.path().join("src/UI/foo.tsx");

        // tx1 creates Foo.tsx (`v1`), tx2 deletes src/UI/foo.tsx.
        let mut tx1 = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx1.snapshot_optional_path(&file_upper).unwrap();
        write(&file_upper, b"v1");
        tx1.restore_only_if_unchanged(&file_upper, b"v1").unwrap();

        let mut tx2 = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx2.snapshot_optional_path(&file_lower_parent_upper)
            .unwrap();
        fs::remove_file(&file_lower_parent_upper).unwrap();
        tx2.restore_only_if_missing(&file_lower_parent_upper)
            .unwrap();

        tx1.verify_guarded_paths_against_next(&[tx2]).unwrap();
        tx1.commit();
    }

    #[test]
    fn verify_guarded_paths_keeps_distinct_dotless_i_separate_and_hands_off_pruned_parent_aliases()
    {
        let dir = tempfile::tempdir().unwrap();
        if !lpm_common::project_git::directory_ignores_case(dir.path()) {
            return;
        }
        let ui = dir.path().join("src/ui");
        fs::create_dir_all(&ui).unwrap();

        // Distinct `ı.tsx` and `I.tsx` must never conflate during verification.
        let dotless = ui.join("\u{0131}.tsx");
        let upper_i = ui.join("I.tsx");
        let mut tx1 = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx1.snapshot_optional_path(&dotless).unwrap();
        write(&dotless, b"dotless");
        tx1.restore_only_if_unchanged(&dotless, b"dotless").unwrap();

        let mut tx2 = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx2.snapshot_optional_path(&upper_i).unwrap();
        write(&upper_i, b"upper-i");
        tx2.restore_only_if_unchanged(&upper_i, b"upper-i").unwrap();

        tx1.verify_guarded_paths_against_next(&[tx2]).unwrap();
        tx1.commit();

        // Pruned parent directory: tx_a writes `src/nested/Foo.tsx`, tx_b deletes it
        // and prunes `src/nested` via `src/NESTED/foo.tsx`.
        let nested = dir.path().join("src/nested");
        fs::create_dir_all(&nested).unwrap();
        let f_orig = nested.join("Foo.tsx");
        let f_alias = dir.path().join("src/NESTED/foo.tsx");
        let mut tx_a = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx_a.snapshot_optional_path(&f_orig).unwrap();
        write(&f_orig, b"v1");
        tx_a.restore_only_if_unchanged(&f_orig, b"v1").unwrap();

        let mut tx_b = ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        tx_b.snapshot_optional_path(&f_alias).unwrap();
        fs::remove_file(&f_alias).unwrap();
        fs::remove_dir(&nested).unwrap();
        tx_b.restore_only_if_missing(&f_alias).unwrap();

        tx_a.verify_guarded_paths_against_next(&[tx_b]).unwrap();
        tx_a.commit();
    }
}
