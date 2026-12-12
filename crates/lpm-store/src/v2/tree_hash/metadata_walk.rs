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
const BULK_METADATA_BUFFER_LEN: usize = 64 * 1024;

#[cfg(target_os = "macos")]
thread_local! {
    static BULK_METADATA_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct ReaderBuffer {
    bytes: Vec<u8>,
    #[cfg(target_os = "macos")]
    return_to_tls: bool,
}

impl ReaderBuffer {
    fn acquire(reader: MetadataReader) -> Self {
        match reader {
            #[cfg(target_os = "macos")]
            MetadataReader::Bulk => {
                let mut bytes = BULK_METADATA_SCRATCH
                    .try_with(|cell| {
                        cell.try_borrow_mut()
                            .map(|mut buf| std::mem::take(&mut *buf))
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                if bytes.len() < BULK_METADATA_BUFFER_LEN {
                    bytes.resize(BULK_METADATA_BUFFER_LEN, 0);
                }
                Self {
                    bytes,
                    return_to_tls: true,
                }
            }
            MetadataReader::Portable => Self {
                bytes: Vec::new(),
                #[cfg(target_os = "macos")]
                return_to_tls: false,
            },
        }
    }
}

impl Drop for ReaderBuffer {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if self.return_to_tls && !self.bytes.is_empty() {
            let bytes = std::mem::take(&mut self.bytes);
            let _ = BULK_METADATA_SCRATCH.try_with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut()
                    && slot.capacity() < bytes.capacity()
                {
                    *slot = bytes;
                }
            });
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
    Symlink(Result<Vec<u8>, LpmError>),
    Unsupported,
}

struct CollectedEntry {
    entry: ObjectTreeEntry,
    kind: CollectedKind,
}

struct CollectedDir {
    path: PathBuf,
    entries: Result<Vec<CollectedEntry>, LpmError>,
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
    root_fd: Option<std::os::fd::OwnedFd>,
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

    /// Read one directory and publish it; returns the number of waiting directories.
    fn process(&self, dir: PendingDir, buffer: &mut [u8]) -> usize {
        let read = self
            .reader
            .read(
                self.root,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                self.root_fd.as_ref().map(std::os::fd::AsFd::as_fd),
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
                            ObjectTreeEntryKind::Symlink => CollectedKind::Symlink(
                                read_symlink_target(&dir.path.join(&entry.name)),
                            ),
                            ObjectTreeEntryKind::Unsupported => CollectedKind::Unsupported,
                        };
                        CollectedEntry { entry, kind }
                    })
                    .collect::<Vec<_>>()
            });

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
        state.dirs[dir.id] = Some(CollectedDir {
            path: dir.path,
            entries,
        });
        state.active -= 1;
        let pending = state.pending.len();
        drop(state);
        self.changed.notify_all();
        pending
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

struct Collected {
    dirs: Vec<Option<CollectedDir>>,
    helpers: usize,
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    allow(clippy::unnecessary_wraps)
)]
fn collect(root: &Path, reader: MetadataReader) -> Result<Collected, LpmError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_fd = has_persistent_root_fd_headroom()
        .then(|| open_root_dir_fd(root).ok())
        .flatten();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let root_identity =
        dir_identity_before_walk(root, root_fd.as_ref().map(std::os::fd::AsFd::as_fd));
    let walk = Walk {
        root,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        root_fd,
        reader,
        state: Mutex::new(WalkState {
            pending: vec![PendingDir {
                id: 0,
                path: root.to_path_buf(),
            }],
            active: 0,
            dirs: vec![None],
        }),
        changed: Condvar::new(),
    };
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    run_after_root_open_hook(root);
    let helper_cap = lpm_common::resources::default_tree_walk_helper_cap(
        lpm_common::resources::effective_cpu_count(),
    );
    let mut helpers = 0;
    let mut helpers_requested = false;
    std::thread::scope(|scope| {
        let mut buffer = reader.buffer();
        while let Some(dir) = walk.next_dir() {
            let pending = walk.process(dir, &mut buffer.bytes);
            if !helpers_requested && pending >= HELPER_START_PENDING_DIRS {
                helpers_requested = true;
                for _ in 0..helper_cap {
                    let Some(slot) = HelperSlot::try_acquire(helper_cap) else {
                        break;
                    };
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
            }
        }
    });
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    verify_root_identity_after_walk(root, root_identity)?;
    Ok(Collected {
        dirs: walk
            .state
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .dirs,
        helpers,
    })
}

fn hash_collected(
    dirs: &mut [Option<CollectedDir>],
    id: usize,
    reader: MetadataReader,
    relative: &mut Vec<u8>,
    hasher: &mut TreeMetadataHasher,
) -> Result<(), LpmError> {
    let dir = dirs.get_mut(id).and_then(Option::take).ok_or_else(|| {
        LpmError::Store("virtual-store metadata walk lost a discovered directory".to_owned())
    })?;
    for collected in dir.entries? {
        let relative_len = relative.len();
        if relative_len != 0 {
            relative.push(b'/');
        }
        push_os_str_bytes(relative, &collected.entry.name);
        let entry = &collected.entry;
        let result = match collected.kind {
            CollectedKind::Directory(child) => {
                hasher.update_record(b"dir", relative, entry, &[]);
                hash_collected(dirs, child, reader, relative, hasher)
            }
            CollectedKind::File => {
                hasher.update_record(b"file", relative, entry, &[]);
                Ok(())
            }
            CollectedKind::Symlink(target) => target.map(|target| {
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
            CollectedKind::Unsupported => Err(LpmError::Store(format!(
                "unsupported virtual-store object entry type at {}",
                dir.path.join(&entry.name).display()
            ))),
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
    let Collected { mut dirs, .. } = collect(root, reader)?;
    let mut hasher = TreeMetadataHasher::for_clone_check(with_strict, with_restored);
    hash_collected(&mut dirs, 0, reader, &mut Vec::new(), &mut hasher)?;
    Ok(hasher.finish_clone_check())
}

fn tree_metadata_integrities_with_helpers(
    root: &Path,
    reader: MetadataReader,
) -> Result<(TreeMetadataDigests, usize), LpmError> {
    let Collected { mut dirs, helpers } = collect(root, reader)?;
    let mut hasher = TreeMetadataHasher::new();
    hash_collected(&mut dirs, 0, reader, &mut Vec::new(), &mut hasher)?;
    Ok((hasher.finish(), helpers))
}

fn tree_metadata_integrity_with_helpers(
    root: &Path,
    reader: MetadataReader,
) -> Result<(String, usize), LpmError> {
    let Collected { mut dirs, helpers } = collect(root, reader)?;
    let mut hasher = TreeMetadataHasher::strict_only();
    hash_collected(&mut dirs, 0, reader, &mut Vec::new(), &mut hasher)?;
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
