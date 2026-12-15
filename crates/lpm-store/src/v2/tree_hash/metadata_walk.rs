//! Streaming and parallel directory walk for the tree metadata digest.
//!
//! The digest hashes one record per entry in depth-first order with sorted
//! names. Small trees stream on the calling thread in O(depth) memory; once
//! cumulative unvisited directories reach [`HELPER_START_PENDING_DIRS`], the
//! remaining subtrees promote once to helper threads so wide and deep balanced
//! trees read concurrently. The digest and the first reported error match a
//! sequential walk.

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
const MAX_POOLED_BULK_BUFFERS: usize = 8;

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
fn collect_pending_parallel(
    root: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
        std::os::fd::BorrowedFd<'_>,
    >,
    reader: MetadataReader,
    pending: Vec<PendingDir>,
    dirs: Vec<Option<CollectedDir>>,
    buffer: &mut [u8],
    helper_slots: Vec<HelperSlot>,
) -> (Vec<Option<CollectedDir>>, usize) {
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

struct DfsFrame {
    dir_path: PathBuf,
    relative_len: usize,
    entries: std::vec::IntoIter<ObjectTreeEntry>,
    remaining_subdirs: usize,
    collected_subdir_ids: Option<std::vec::IntoIter<usize>>,
}

struct HashCollectedFrame {
    entries: std::vec::IntoIter<CollectedEntry>,
    relative_len: usize,
}

#[allow(clippy::too_many_arguments)]
fn maybe_promote_stack_to_parallel(
    root: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] root_fd: Option<
        std::os::fd::BorrowedFd<'_>,
    >,
    reader: MetadataReader,
    stack: &mut [DfsFrame],
    pending_dirs: usize,
    buffer: &mut [u8],
    helper_cap: usize,
    helpers_attempted: &mut bool,
    helpers_used: &mut usize,
    collected_dirs: &mut Option<Vec<Option<CollectedDir>>>,
) {
    if *helpers_attempted || pending_dirs < HELPER_START_PENDING_DIRS || helper_cap == 0 {
        return;
    }
    *helpers_attempted = true;
    let helper_slots = acquire_helper_slots(helper_cap);
    if helper_slots.is_empty() {
        return;
    }
    let mut pending = Vec::with_capacity(pending_dirs);
    let mut dirs = Vec::with_capacity(pending_dirs);
    for frame in stack.iter_mut() {
        let mut ids = Vec::with_capacity(frame.remaining_subdirs);
        for entry in frame.entries.as_slice() {
            if entry.kind == ObjectTreeEntryKind::Directory {
                let id = dirs.len();
                dirs.push(None);
                pending.push(PendingDir {
                    id,
                    path: frame.dir_path.join(&entry.name),
                });
                ids.push(id);
            }
        }
        frame.collected_subdir_ids = Some(ids.into_iter());
    }
    let (dirs, helpers) = collect_pending_parallel(
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd,
        reader,
        pending,
        dirs,
        buffer,
        helper_slots,
    );
    *helpers_used = helpers;
    *collected_dirs = Some(dirs);
}

fn hash_collected_iterative(
    dirs: &mut [Option<CollectedDir>],
    root_id: usize,
    reader: MetadataReader,
    current_path: &mut PathBuf,
    relative: &mut Vec<u8>,
    hasher: &mut TreeMetadataHasher,
) -> Result<(), LpmError> {
    let first_dir = dirs
        .get_mut(root_id)
        .and_then(Option::take)
        .ok_or_else(|| {
            LpmError::Store("virtual-store metadata walk lost a discovered directory".to_owned())
        })?;
    let mut stack = vec![HashCollectedFrame {
        entries: first_dir.entries.map_err(|err| *err)?.into_iter(),
        relative_len: relative.len(),
    }];
    while let Some(frame) = stack.last_mut() {
        let Some(collected) = frame.entries.next() else {
            let finished = stack.pop().expect("active frame");
            relative.truncate(finished.relative_len);
            if !stack.is_empty() {
                current_path.pop();
            }
            continue;
        };
        let relative_len = relative.len();
        if relative_len != 0 {
            relative.push(b'/');
        }
        push_os_str_bytes(relative, &collected.entry.name);
        let entry = &collected.entry;
        match collected.kind {
            CollectedKind::Directory(child) => {
                hasher.update_record(b"dir", relative, entry, &[]);
                current_path.push(&entry.name);
                let child_dir = dirs.get_mut(child).and_then(Option::take).ok_or_else(|| {
                    LpmError::Store(
                        "virtual-store metadata walk lost a discovered directory".to_owned(),
                    )
                })?;
                stack.push(HashCollectedFrame {
                    entries: child_dir.entries.map_err(|err| *err)?.into_iter(),
                    relative_len,
                });
            }
            CollectedKind::File => {
                hasher.update_record(b"file", relative, entry, &[]);
                relative.truncate(relative_len);
            }
            CollectedKind::Symlink(target) => {
                let target = (*target)?;
                hasher.update_fields(
                    b"symlink",
                    relative,
                    entry.mode,
                    reader.symlink_len(entry, &target),
                    entry.modified_time_nanos,
                    entry.change_time_nanos,
                    &target,
                );
                relative.truncate(relative_len);
            }
            CollectedKind::Unsupported => {
                return Err(unsupported_entry_error(&current_path.join(&entry.name)));
            }
        }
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
    let mut helpers_used = 0usize;
    let walk_result = (|| -> Result<(), LpmError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let borrowed_root_fd = root_fd.as_ref().map(std::os::fd::AsFd::as_fd);
        let root_entries = reader.read(
            root,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            borrowed_root_fd,
            root,
            &mut buffer.bytes,
        )?;
        let root_subdirs = root_entries
            .iter()
            .filter(|entry| entry.kind == ObjectTreeEntryKind::Directory)
            .count();
        let mut stack = vec![DfsFrame {
            dir_path: root.to_path_buf(),
            relative_len: 0,
            entries: root_entries.into_iter(),
            remaining_subdirs: root_subdirs,
            collected_subdir_ids: None,
        }];
        let mut pending_dirs = root_subdirs;
        let mut helpers_attempted = false;
        let mut collected_dirs: Option<Vec<Option<CollectedDir>>> = None;
        let mut relative = Vec::with_capacity(128);

        maybe_promote_stack_to_parallel(
            root,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            borrowed_root_fd,
            reader,
            &mut stack,
            pending_dirs,
            &mut buffer.bytes,
            helper_cap,
            &mut helpers_attempted,
            &mut helpers_used,
            &mut collected_dirs,
        );

        while let Some(frame) = stack.last_mut() {
            let Some(entry) = frame.entries.next() else {
                let finished = stack.pop().expect("active frame");
                relative.truncate(finished.relative_len);
                continue;
            };
            let entry_rel_len = relative.len();
            if entry_rel_len != 0 {
                relative.push(b'/');
            }
            push_os_str_bytes(&mut relative, &entry.name);
            match entry.kind {
                ObjectTreeEntryKind::Directory => {
                    hasher.update_record(b"dir", &relative, &entry, &[]);
                    frame.remaining_subdirs -= 1;
                    pending_dirs -= 1;
                    if let Some(ids) = frame.collected_subdir_ids.as_mut() {
                        let child_id = ids
                            .next()
                            .expect("promoted directory frame tracks every remaining subdir");
                        let mut child_path = frame.dir_path.join(&entry.name);
                        let dirs = collected_dirs
                            .as_mut()
                            .expect("promoted directory table exists");
                        hash_collected_iterative(
                            dirs,
                            child_id,
                            reader,
                            &mut child_path,
                            &mut relative,
                            hasher,
                        )?;
                        relative.truncate(entry_rel_len);
                    } else {
                        let child_path = frame.dir_path.join(&entry.name);
                        let child_entries = reader.read(
                            root,
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            borrowed_root_fd,
                            &child_path,
                            &mut buffer.bytes,
                        )?;
                        let child_subdirs = child_entries
                            .iter()
                            .filter(|entry| entry.kind == ObjectTreeEntryKind::Directory)
                            .count();
                        pending_dirs += child_subdirs;
                        stack.push(DfsFrame {
                            dir_path: child_path,
                            relative_len: entry_rel_len,
                            entries: child_entries.into_iter(),
                            remaining_subdirs: child_subdirs,
                            collected_subdir_ids: None,
                        });
                        maybe_promote_stack_to_parallel(
                            root,
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            borrowed_root_fd,
                            reader,
                            &mut stack,
                            pending_dirs,
                            &mut buffer.bytes,
                            helper_cap,
                            &mut helpers_attempted,
                            &mut helpers_used,
                            &mut collected_dirs,
                        );
                    }
                }
                ObjectTreeEntryKind::File => {
                    hasher.update_record(b"file", &relative, &entry, &[]);
                    relative.truncate(entry_rel_len);
                }
                ObjectTreeEntryKind::Symlink => {
                    let target = read_symlink_target(&frame.dir_path.join(&entry.name))?;
                    hasher.update_fields(
                        b"symlink",
                        &relative,
                        entry.mode,
                        reader.symlink_len(&entry, &target),
                        entry.modified_time_nanos,
                        entry.change_time_nanos,
                        &target,
                    );
                    relative.truncate(entry_rel_len);
                }
                ObjectTreeEntryKind::Unsupported => {
                    return Err(unsupported_entry_error(&frame.dir_path.join(&entry.name)));
                }
            }
        }
        Ok(())
    })();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    verify_root_identity_after_walk(root, root_identity)?;
    walk_result?;
    Ok(helpers_used)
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
    fn deep_balanced_tree_promotes_once_and_matches_sequential_digest() {
        let tree = tempfile::tempdir().unwrap();
        for a in 0..6 {
            for b in 0..6 {
                for c in 0..6 {
                    let dir = tree.path().join(format!("a{a}/b{b}/c{c}"));
                    std::fs::create_dir_all(&dir).unwrap();
                    std::fs::write(dir.join("index.js"), [a as u8, b as u8, c as u8]).unwrap();
                }
            }
        }
        settle(tree.path());
        let (parallel, helpers) =
            tree_metadata_integrity_with_helpers(tree.path(), MetadataReader::Portable).unwrap();
        assert_eq!(parallel, sequential_portable(tree.path()).unwrap());
        let helper_cap = lpm_common::resources::default_tree_walk_helper_cap(
            lpm_common::resources::effective_cpu_count(),
        );
        if helper_cap > 0 {
            assert!(
                helpers > 0 && helpers <= helper_cap,
                "deep balanced tree should promote once using 1..={helper_cap} helpers, got {helpers}"
            );
        }
    }

    #[test]
    fn multiple_wide_subtrees_do_not_spawn_more_than_one_helper_group() {
        let tree = tempfile::tempdir().unwrap();
        for parent in 0..5 {
            let pdir = tree.path().join(format!("group-{parent:02}"));
            for child in 0..18 {
                let cdir = pdir.join(format!("sub-{child:02}"));
                std::fs::create_dir_all(&cdir).unwrap();
                std::fs::write(cdir.join("f.js"), b"ok").unwrap();
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink("sub-00/f.js", pdir.join("link.js")).unwrap();
        }
        settle(tree.path());
        let (parallel, helpers) =
            tree_metadata_integrity_with_helpers(tree.path(), MetadataReader::Portable).unwrap();
        assert_eq!(parallel, sequential_portable(tree.path()).unwrap());
        let helper_cap = lpm_common::resources::default_tree_walk_helper_cap(
            lpm_common::resources::effective_cpu_count(),
        );
        assert!(
            helpers <= helper_cap,
            "walk spawned {helpers} helpers across multiple wide dirs (cap {helper_cap})"
        );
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
