//! Parallel directory collection for the tree metadata digest.
//!
//! The digest hashes one record per entry in depth-first order with sorted
//! names. Directory reads dominate its cost, so helper threads read directories
//! concurrently and the caller hashes the collected entries in walk order. The
//! digest and the first reported error match a sequential walk.

use super::*;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// Directories that must be waiting before helper threads start. Most package
/// trees finish on the calling thread without starting any.
const HELPER_START_PENDING_DIRS: usize = 16;

static ACTIVE_WALK_HELPERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct HelperSlot;

impl HelperSlot {
    fn try_acquire(cap: usize) -> Option<Self> {
        use std::sync::atomic::Ordering;

        ACTIVE_WALK_HELPERS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < cap).then_some(active + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for HelperSlot {
    fn drop(&mut self) {
        ACTIVE_WALK_HELPERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[derive(Clone, Copy)]
pub(super) enum MetadataReader {
    #[cfg(target_os = "macos")]
    Bulk,
    Portable,
}

#[cfg(target_os = "macos")]
const BULK_METADATA_BUFFER_LEN: usize = 16 * 1024;

#[cfg(target_os = "macos")]
const MAX_POOLED_BULK_BUFFERS: usize = 4;

#[cfg(target_os = "macos")]
static BULK_METADATA_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

struct ReaderBuffer {
    bytes: Vec<u8>,
    #[cfg(target_os = "macos")]
    return_to_pool: bool,
}

impl ReaderBuffer {
    fn acquire(reader: MetadataReader) -> Self {
        match reader {
            #[cfg(target_os = "macos")]
            MetadataReader::Bulk => {
                let mut bytes = BULK_METADATA_POOL
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop()
                    .unwrap_or_default();
                if bytes.len() < BULK_METADATA_BUFFER_LEN {
                    bytes.resize(BULK_METADATA_BUFFER_LEN, 0);
                }
                Self {
                    bytes,
                    return_to_pool: true,
                }
            }
            MetadataReader::Portable => Self {
                bytes: Vec::new(),
                #[cfg(target_os = "macos")]
                return_to_pool: false,
            },
        }
    }
}

impl Drop for ReaderBuffer {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if self.return_to_pool && self.bytes.len() >= BULK_METADATA_BUFFER_LEN {
            let bytes = std::mem::take(&mut self.bytes);
            let mut pool = BULK_METADATA_POOL
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if pool.len() < MAX_POOLED_BULK_BUFFERS {
                pool.push(bytes);
            }
        }
    }
}

impl MetadataReader {
    fn buffer(self) -> ReaderBuffer {
        ReaderBuffer::acquire(self)
    }

    fn read(
        self,
        root: &Path,
        #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
            std::os::fd::BorrowedFd<'_>,
        >,
        dir: &Path,
        buffer: &mut [u8],
    ) -> Result<Vec<ObjectTreeEntry>, LpmError> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Bulk => {
                let mut entries = read_bulk_metadata_entries_confined(root, root_fd, dir, buffer)?;
                entries.retain(|entry| !is_object_metadata_sidecar_name(root, dir, &entry.name));
                Ok(entries)
            }
            Self::Portable => {
                let _ = buffer;
                read_object_tree_entries_with_root(
                    root,
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    root_fd,
                    dir,
                )
            }
        }
    }

    /// Bulk records carry no symlink size, so that walk hashes the target length.
    fn symlink_len(self, entry: &ObjectTreeEntry, target: &[u8]) -> u64 {
        match self {
            #[cfg(target_os = "macos")]
            Self::Bulk => target.len() as u64,
            Self::Portable => {
                let _ = target;
                entry.len
            }
        }
    }
}

enum CollectedKind {
    Directory(usize),
    File,
    Symlink(Box<Result<Vec<u8>, LpmError>>),
    Unsupported,
}

struct CollectedEntry {
    entry: ObjectTreeEntry,
    kind: CollectedKind,
}

struct CollectedDir {
    entries: Result<Vec<CollectedEntry>, Box<LpmError>>,
}

struct PendingDir {
    id: usize,
    path: PathBuf,
}

struct WalkState {
    pending: Vec<PendingDir>,
    active: usize,
    dirs: Vec<Option<CollectedDir>>,
}

struct Walk<'a> {
    root: &'a Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    root_fd: Option<std::os::fd::BorrowedFd<'a>>,
    reader: MetadataReader,
    state: Mutex<WalkState>,
    changed: Condvar,
}

impl Walk<'_> {
    fn lock(&self) -> MutexGuard<'_, WalkState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_dir(&self) -> Option<PendingDir> {
        let mut state = self.lock();
        loop {
            if let Some(dir) = state.pending.pop() {
                state.active += 1;
                return Some(dir);
            }
            if state.active == 0 {
                return None;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Read one directory and publish it.
    fn process(&self, dir: PendingDir, buffer: &mut [u8]) {
        let read = self
            .reader
            .read(
                self.root,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                self.root_fd,
                &dir.path,
                buffer,
            )
            .map(|entries| {
                entries
                    .into_iter()
                    .map(|entry| {
                        let kind = match entry.kind {
                            ObjectTreeEntryKind::Directory => CollectedKind::Directory(usize::MAX),
                            ObjectTreeEntryKind::File => CollectedKind::File,
                            ObjectTreeEntryKind::Symlink => CollectedKind::Symlink(Box::new(
                                read_symlink_target(&dir.path.join(&entry.name)),
                            )),
                            ObjectTreeEntryKind::Unsupported => CollectedKind::Unsupported,
                        };
                        CollectedEntry { entry, kind }
                    })
                    .collect::<Vec<_>>()
            })
            .map_err(Box::new);

        let mut state = self.lock();
        let entries = read.map(|mut entries| {
            for collected in &mut entries {
                if let CollectedKind::Directory(child) = &mut collected.kind {
                    *child = state.dirs.len();
                    state.dirs.push(None);
                    state.pending.push(PendingDir {
                        id: *child,
                        path: dir.path.join(&collected.entry.name),
                    });
                }
            }
            entries
        });
        state.dirs[dir.id] = Some(CollectedDir { entries });
        state.active -= 1;
        drop(state);
        self.changed.notify_all();
    }

    fn work(&self) {
        let mut buffer = self.reader.buffer();
        while let Some(dir) = self.next_dir() {
            self.process(dir, &mut buffer.bytes);
        }
    }
}

fn read_symlink_target(path: &Path) -> Result<Vec<u8>, LpmError> {
    let target = std::fs::read_link(path).map_err(|e| {
        LpmError::Store(format!(
            "failed to read virtual-store object symlink {}: {e}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::new();
    push_os_str_bytes(&mut bytes, target.as_os_str());
    Ok(bytes)
}

fn unsupported_entry_error(path: &Path) -> LpmError {
    LpmError::Store(format!(
        "unsupported virtual-store object entry type at {}",
        path.display()
    ))
}

fn acquire_helper_slots(helper_cap: usize) -> Vec<HelperSlot> {
    let mut slots = Vec::new();
    for _ in 0..helper_cap {
        let Some(slot) = HelperSlot::try_acquire(helper_cap) else {
            break;
        };
        slots.push(slot);
    }
    slots
}

#[allow(clippy::too_many_arguments)]
fn collect_subdirs_parallel(
    root: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
        std::os::fd::BorrowedFd<'_>,
    >,
    reader: MetadataReader,
    parent_path: &Path,
    entries: &[ObjectTreeEntry],
    subdir_count: usize,
    buffer: &mut [u8],
    helper_slots: Vec<HelperSlot>,
) -> (Vec<Option<CollectedDir>>, usize) {
    let mut pending = Vec::with_capacity(subdir_count);
    let mut dirs = Vec::with_capacity(subdir_count);
    for entry in entries {
        if entry.kind == ObjectTreeEntryKind::Directory {
            let id = dirs.len();
            dirs.push(None);
            pending.push(PendingDir {
                id,
                path: parent_path.join(&entry.name),
            });
        }
    }
    let walk = Walk {
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd,
        reader,
        state: Mutex::new(WalkState {
            pending,
            active: 0,
            dirs,
        }),
        changed: Condvar::new(),
    };
    let mut helpers = 0;
    std::thread::scope(|scope| {
        for slot in helper_slots {
            // A failed spawn drops `slot` and leaves the remaining reads on active threads.
            if std::thread::Builder::new()
                .name("lpm-tree-walk".to_owned())
                .spawn_scoped(scope, || {
                    let _slot = slot;
                    walk.work();
                })
                .is_ok()
            {
                helpers += 1;
            }
        }
        while let Some(dir) = walk.next_dir() {
            walk.process(dir, buffer);
        }
    });
    let dirs = walk
        .state
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .dirs;
    (dirs, helpers)
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_streaming(
    root: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
        std::os::fd::BorrowedFd<'_>,
    >,
    reader: MetadataReader,
    current_path: &mut PathBuf,
    relative: &mut Vec<u8>,
    buffer: &mut [u8],
    helper_cap: usize,
    helpers_used: &mut usize,
    hasher: &mut TreeMetadataHasher,
) -> Result<(), LpmError> {
    let entries = reader.read(
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd,
        current_path,
        buffer,
    )?;
    let subdir_count = entries
        .iter()
        .filter(|entry| entry.kind == ObjectTreeEntryKind::Directory)
        .count();
    if subdir_count >= HELPER_START_PENDING_DIRS && helper_cap > 0 {
        let helper_slots = acquire_helper_slots(helper_cap);
        if !helper_slots.is_empty() {
            let (mut dirs, helpers) = collect_subdirs_parallel(
                root,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                root_fd,
                reader,
                current_path,
                &entries,
                subdir_count,
                buffer,
                helper_slots,
            );
            *helpers_used += helpers;
            let mut next_subdir_id = 0usize;
            for entry in entries {
                let relative_len = relative.len();
                if relative_len != 0 {
                    relative.push(b'/');
                }
                push_os_str_bytes(relative, &entry.name);
                let result = match entry.kind {
                    ObjectTreeEntryKind::Directory => {
                        let child_id = next_subdir_id;
                        next_subdir_id += 1;
                        hasher.update_record(b"dir", relative, &entry, &[]);
                        current_path.push(&entry.name);
                        let res = hash_collected(
                            &mut dirs,
                            child_id,
                            reader,
                            current_path,
                            relative,
                            hasher,
                        );
                        current_path.pop();
                        res
                    }
                    ObjectTreeEntryKind::File => {
                        hasher.update_record(b"file", relative, &entry, &[]);
                        Ok(())
                    }
                    ObjectTreeEntryKind::Symlink => {
                        current_path.push(&entry.name);
                        let target = read_symlink_target(current_path);
                        current_path.pop();
                        target.map(|target| {
                            hasher.update_fields(
                                b"symlink",
                                relative,
                                entry.mode,
                                reader.symlink_len(&entry, &target),
                                entry.modified_time_nanos,
                                entry.change_time_nanos,
                                &target,
                            );
                        })
                    }
                    ObjectTreeEntryKind::Unsupported => {
                        Err(unsupported_entry_error(&current_path.join(&entry.name)))
                    }
                };
                relative.truncate(relative_len);
                result?;
            }
            return Ok(());
        }
    }

    for entry in entries {
        let relative_len = relative.len();
        if relative_len != 0 {
            relative.push(b'/');
        }
        push_os_str_bytes(relative, &entry.name);
        let result = match entry.kind {
            ObjectTreeEntryKind::Directory => {
                hasher.update_record(b"dir", relative, &entry, &[]);
                current_path.push(&entry.name);
                let res = walk_dir_streaming(
                    root,
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    root_fd,
                    reader,
                    current_path,
                    relative,
                    buffer,
                    helper_cap,
                    helpers_used,
                    hasher,
                );
                current_path.pop();
                res
            }
            ObjectTreeEntryKind::File => {
                hasher.update_record(b"file", relative, &entry, &[]);
                Ok(())
            }
            ObjectTreeEntryKind::Symlink => {
                current_path.push(&entry.name);
                let target = read_symlink_target(current_path);
                current_path.pop();
                target.map(|target| {
                    hasher.update_fields(
                        b"symlink",
                        relative,
                        entry.mode,
                        reader.symlink_len(&entry, &target),
                        entry.modified_time_nanos,
                        entry.change_time_nanos,
                        &target,
                    );
                })
            }
            ObjectTreeEntryKind::Unsupported => {
                Err(unsupported_entry_error(&current_path.join(&entry.name)))
            }
        };
        relative.truncate(relative_len);
        result?;
    }
    Ok(())
}

fn walk_and_hash(
    root: &Path,
    reader: MetadataReader,
    hasher: &mut TreeMetadataHasher,
) -> Result<usize, LpmError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_fd = has_persistent_root_fd_headroom()
        .then(|| open_root_dir_fd(root).ok())
        .flatten();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_identity =
        dir_identity_before_walk(root, root_fd.as_ref().map(std::os::fd::AsFd::as_fd));
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    run_after_root_open_hook(root);
    let helper_cap = lpm_common::resources::default_tree_walk_helper_cap(
        lpm_common::resources::effective_cpu_count(),
    );
    let mut buffer = reader.buffer();
    let mut current_path = root.to_path_buf();
    let mut relative = Vec::with_capacity(128);
    let mut helpers_used = 0usize;
    let walk_result = walk_dir_streaming(
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
        reader,
        &mut current_path,
        &mut relative,
        &mut buffer.bytes,
        helper_cap,
        &mut helpers_used,
        hasher,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    verify_root_identity_after_walk(root, root_identity)?;
    walk_result?;
    Ok(helpers_used)
}

fn hash_collected(
    dirs: &mut [Option<CollectedDir>],
    id: usize,
    reader: MetadataReader,
    current_path: &mut PathBuf,
    relative: &mut Vec<u8>,
    hasher: &mut TreeMetadataHasher,
) -> Result<(), LpmError> {
    let dir = dirs.get_mut(id).and_then(Option::take).ok_or_else(|| {
        LpmError::Store("virtual-store metadata walk lost a discovered directory".to_owned())
    })?;
    for collected in dir.entries.map_err(|err| *err)? {
        let relative_len = relative.len();
        if relative_len != 0 {
            relative.push(b'/');
        }
        push_os_str_bytes(relative, &collected.entry.name);
        let entry = &collected.entry;
        let result = match collected.kind {
            CollectedKind::Directory(child) => {
                hasher.update_record(b"dir", relative, entry, &[]);
                current_path.push(&entry.name);
                let res = hash_collected(dirs, child, reader, current_path, relative, hasher);
                current_path.pop();
                res
            }
            CollectedKind::File => {
                hasher.update_record(b"file", relative, entry, &[]);
                Ok(())
            }
            CollectedKind::Symlink(target) => (*target).map(|target| {
                hasher.update_fields(
                    b"symlink",
                    relative,
                    entry.mode,
                    reader.symlink_len(entry, &target),
                    entry.modified_time_nanos,
                    entry.change_time_nanos,
                    &target,
                );
            }),
            CollectedKind::Unsupported => {
                Err(unsupported_entry_error(&current_path.join(&entry.name)))
            }
        };
        relative.truncate(relative_len);
        result?;
    }
    Ok(())
}

pub(super) fn tree_metadata_integrities(
    root: &Path,
    reader: MetadataReader,
) -> Result<TreeMetadataDigests, LpmError> {
    tree_metadata_integrities_with_helpers(root, reader).map(|(digests, _)| digests)
}

pub(super) fn tree_metadata_integrity(
    root: &Path,
    reader: MetadataReader,
) -> Result<String, LpmError> {
    tree_metadata_integrity_with_helpers(root, reader).map(|(digest, _)| digest)
}

pub(super) fn tree_clone_check(
    root: &Path,
    reader: MetadataReader,
    with_strict: bool,
    with_restored: bool,
) -> Result<CloneCheck, LpmError> {
    let mut hasher = TreeMetadataHasher::for_clone_check(with_strict, with_restored);
    walk_and_hash(root, reader, &mut hasher)?;
    Ok(hasher.finish_clone_check())
}

fn tree_metadata_integrities_with_helpers(
    root: &Path,
    reader: MetadataReader,
) -> Result<(TreeMetadataDigests, usize), LpmError> {
    let mut hasher = TreeMetadataHasher::new();
    let helpers = walk_and_hash(root, reader, &mut hasher)?;
    Ok((hasher.finish(), helpers))
}

fn tree_metadata_integrity_with_helpers(
    root: &Path,
    reader: MetadataReader,
) -> Result<(String, usize), LpmError> {
    let mut hasher = TreeMetadataHasher::strict_only();
    let helpers = walk_and_hash(root, reader, &mut hasher)?;
    Ok((hasher.finish_strict(), helpers))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sequential_portable(root: &Path) -> Result<String, LpmError> {
        let mut hasher = TreeMetadataHasher::new();
        hash_object_tree_dir(root, root, None, &mut hasher, None)?;
        Ok(hasher.finish().metadata)
    }

    /// NTFS updates the copy of a directory's timestamps in its parent's index
    /// only after the directory is next opened, so the first walk of a freshly
    /// written tree can read older times than later walks. Materialization
    /// stats each directory after filling it; test trees are walked once.
    fn settle(root: &Path) {
        sequential_portable(root).unwrap();
    }

    /// A tree wide enough to start helper threads, with nested files and symlinks.
    fn wide_tree() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("package.json"), b"{}").unwrap();
        for branch in 0..24 {
            let branch_dir = root.path().join(format!("branch-{branch:02}"));
            for leaf in 0..3 {
                let leaf_dir = branch_dir.join(format!("leaf-{leaf}"));
                std::fs::create_dir_all(&leaf_dir).unwrap();
                for file in 0..4 {
                    std::fs::write(leaf_dir.join(format!("file-{file}.js")), [branch as u8; 17])
                        .unwrap();
                }
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink("leaf-0/file-0.js", branch_dir.join("entry.js")).unwrap();
        }
        settle(root.path());
        root
    }

    #[test]
    fn parallel_walk_matches_the_sequential_digest_and_uses_helpers() {
        let tree = wide_tree();
        let (parallel, helpers) =
            tree_metadata_integrity_with_helpers(tree.path(), MetadataReader::Portable).unwrap();
        assert_eq!(parallel, sequential_portable(tree.path()).unwrap());
        if std::thread::available_parallelism().map_or(1, std::num::NonZero::get) > 1 {
            assert!(helpers > 0, "a wide tree must start helper threads");
        }
    }

    #[test]
    fn small_trees_stay_on_the_calling_thread() {
        let tree = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tree.path().join("lib/nested")).unwrap();
        std::fs::write(tree.path().join("lib/nested/index.js"), b"x").unwrap();
        settle(tree.path());
        let (parallel, helpers) =
            tree_metadata_integrity_with_helpers(tree.path(), MetadataReader::Portable).unwrap();
        assert_eq!(helpers, 0);
        assert_eq!(parallel, sequential_portable(tree.path()).unwrap());
    }

    #[test]
    fn parallel_walk_ignores_root_sidecars_only() {
        let tree = wide_tree();
        let before = tree_metadata_integrity(tree.path(), MetadataReader::Portable).unwrap();
        std::fs::write(tree.path().join(TREE_SNAPSHOT_FILENAME), b"{}").unwrap();
        assert_eq!(
            tree_metadata_integrity(tree.path(), MetadataReader::Portable).unwrap(),
            before
        );
        std::fs::write(
            tree.path().join("branch-03").join(TREE_SNAPSHOT_FILENAME),
            b"{}",
        )
        .unwrap();
        assert_ne!(
            tree_metadata_integrity(tree.path(), MetadataReader::Portable).unwrap(),
            before
        );
    }

    #[cfg(unix)]
    #[test]
    fn parallel_walk_reports_the_first_error_in_walk_order() {
        use std::os::unix::fs::PermissionsExt as _;
        let tree = wide_tree();
        let fifo = tree.path().join("branch-01/leaf-2/pipe");
        let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `path` is a valid NUL-terminated path for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let unreadable = tree.path().join("branch-20/leaf-1");
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        let parallel = tree_metadata_integrity(tree.path(), MetadataReader::Portable);
        let sequential = sequential_portable(tree.path());
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            parallel.unwrap_err().to_string(),
            sequential.unwrap_err().to_string()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_and_portable_parallel_walks_agree() {
        let tree = wide_tree();
        assert_eq!(
            tree_metadata_integrity(tree.path(), MetadataReader::Bulk).unwrap(),
            tree_metadata_integrity(tree.path(), MetadataReader::Portable).unwrap()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bulk_reader_buffer_pool_stays_bounded() {
        let buffers: Vec<ReaderBuffer> = (0..(MAX_POOLED_BULK_BUFFERS + 4))
            .map(|_| MetadataReader::Bulk.buffer())
            .collect();
        drop(buffers);
        let pooled = BULK_METADATA_POOL
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        assert!(
            pooled <= MAX_POOLED_BULK_BUFFERS,
            "bulk metadata pool retained {pooled} buffers (max {MAX_POOLED_BULK_BUFFERS})"
        );
    }

    #[test]
    fn walk_helper_slot_enforces_global_cap_and_releases_on_drop() {
        let cap = 2;
        let baseline = ACTIVE_WALK_HELPERS.load(std::sync::atomic::Ordering::Acquire);
        let first = HelperSlot::try_acquire(baseline + cap).expect("first slot");
        let second = HelperSlot::try_acquire(baseline + cap).expect("second slot");
        assert!(
            HelperSlot::try_acquire(baseline + cap).is_none(),
            "helper admission must stop once the process-wide cap is reached"
        );
        drop(first);
        let third = HelperSlot::try_acquire(baseline + cap)
            .expect("dropping a slot must immediately restore capacity");
        drop(second);
        drop(third);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn metadata_walk_rejects_root_directory_swapped_mid_walk() {
        let parent = tempfile::tempdir().unwrap();
        let live_root = parent.path().join("pkg");
        let retired = parent.path().join("pkg-retired");
        std::fs::create_dir_all(live_root.join("lib")).unwrap();
        std::fs::write(live_root.join("lib/index.js"), b"original").unwrap();

        let swapped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapped_clone = std::sync::Arc::clone(&swapped);
        let root_for_hook = live_root.clone();
        let retired_for_hook = retired;
        let _guard = AfterRootOpenHookGuard::install(move |path| {
            if path == root_for_hook
                && !swapped_clone.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                std::fs::rename(&root_for_hook, &retired_for_hook).unwrap();
                std::fs::create_dir_all(root_for_hook.join("lib")).unwrap();
                std::fs::write(root_for_hook.join("lib/index.js"), b"tampered").unwrap();
            }
        });

        #[cfg(target_os = "macos")]
        let reader = MetadataReader::Bulk;
        #[cfg(not(target_os = "macos"))]
        let reader = MetadataReader::Portable;
        let result = tree_metadata_integrity(&live_root, reader);
        assert!(swapped.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            result.is_err(),
            "metadata walk must fail when root directory is swapped for another inode mid-walk"
        );
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
type RootOpenHookFn = Box<dyn Fn(&Path)>;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
thread_local! {
    static AFTER_ROOT_OPEN_HOOK: std::cell::RefCell<Option<RootOpenHookFn>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
struct AfterRootOpenHookGuard;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
impl AfterRootOpenHookGuard {
    fn install(hook: impl Fn(&Path) + 'static) -> Self {
        AFTER_ROOT_OPEN_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        Self
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
impl Drop for AfterRootOpenHookGuard {
    fn drop(&mut self) {
        AFTER_ROOT_OPEN_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn run_after_root_open_hook(root: &Path) {
    AFTER_ROOT_OPEN_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow().as_ref() {
            hook(root);
        }
    });
}
