use crate::{ExtractedDirStamp, ExtractedFileStamp, ExtractionRecord, PathLedgerBudget};
use lpm_common::LpmError;
use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

/// Randomized `HashMap` keyed by raw normalized byte slices so lookups avoid
/// `Path::components()` / `compare_components` while preserving HashDoS
/// resistance from `std`'s `RandomState`.
type BytePathMap<V> = HashMap<Box<[u8]>, V>;

#[inline]
fn path_from_bytes(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

#[inline]
fn cmp_path_segments(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.split(|&c| c == b'/').cmp(b.split(|&c| c == b'/'))
}

#[inline]
fn is_path_prefix(path: &[u8], prefix: &[u8]) -> bool {
    path == prefix
        || (path.len() > prefix.len() && path.starts_with(prefix) && path[prefix.len()] == b'/')
}

#[inline]
fn parent_bytes_of(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(pos) => &path[..pos],
        None => b"",
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) struct Identity {
    device: i128,
    inode: i128,
}
impl Identity {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            device: i128::from(metadata.dev()),
            inode: i128::from(metadata.ino()),
        }
    }
    fn from_stat(metadata: &libc::stat) -> Self {
        Self {
            device: i128::from(metadata.st_dev),
            inode: i128::from(metadata.st_ino),
        }
    }
}
struct DirectoryRecord {
    identity: Identity,
    created: bool,
}
struct Parent {
    path: PathBuf,
    name: CString,
    file: Arc<File>,
    identity: Identity,
}

const MIN_CACHED_PARENTS: usize = 4;
const MAX_CACHED_PARENTS: usize = 256;

fn parent_cache_capacity_for_limit(soft: u64, max_concurrent: usize) -> usize {
    if soft < 128 {
        return MIN_CACHED_PARENTS;
    }
    let per_extraction = (soft / 4) / (max_concurrent.max(1) as u64);
    usize::try_from(per_extraction)
        .unwrap_or(MAX_CACHED_PARENTS)
        .clamp(MIN_CACHED_PARENTS, MAX_CACHED_PARENTS)
}

fn parent_cache_capacity() -> usize {
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: getrlimit initializes this valid out pointer on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return MIN_CACHED_PARENTS;
    }
    // SAFETY: getrlimit succeeded.
    let soft = unsafe { limit.assume_init() }.rlim_cur;
    let max_concurrent = lpm_common::resources::default_fetch_extract_permits(
        lpm_common::resources::effective_cpu_count(),
        lpm_common::resources::effective_memory_limit_bytes(),
    );
    parent_cache_capacity_for_limit(soft, max_concurrent)
}

fn is_descriptor_exhaustion(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

struct LruNode {
    parent: Parent,
    prev: Option<usize>,
    next: Option<usize>,
}

struct ParentCache {
    nodes: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    index: BytePathMap<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    capacity: usize,
}

impl ParentCache {
    fn with_capacity(capacity: usize) -> Self {
        let initial = capacity.min(16);
        Self {
            nodes: Vec::with_capacity(initial),
            free_slots: Vec::new(),
            index: BytePathMap::with_capacity(initial),
            head: None,
            tail: None,
            capacity,
        }
    }

    fn clear(&mut self) {
        self.nodes.clear();
        self.free_slots.clear();
        self.index.clear();
        self.head = None;
        self.tail = None;
    }

    fn unlink(&mut self, slot: usize) -> Parent {
        let node = self.nodes[slot].take().expect("LRU slot must be occupied");
        match node.prev {
            Some(prev) => {
                if let Some(prev_node) = self.nodes[prev].as_mut() {
                    prev_node.next = node.next;
                }
            }
            None => self.head = node.next,
        }
        match node.next {
            Some(next) => {
                if let Some(next_node) = self.nodes[next].as_mut() {
                    next_node.prev = node.prev;
                }
            }
            None => self.tail = node.prev,
        }
        self.free_slots.push(slot);
        node.parent
    }

    fn take(&mut self, path_bytes: &[u8]) -> Option<Parent> {
        let slot = self.index.remove(path_bytes)?;
        Some(self.unlink(slot))
    }

    fn insert(&mut self, parent: Parent) {
        if self.capacity == 0 {
            return;
        }
        let parent_bytes = parent.path.as_os_str().as_bytes();
        if let Some(existing) = self.index.remove(parent_bytes) {
            let _ = self.unlink(existing);
        } else if self.index.len() >= self.capacity
            && let Some(lru_slot) = self.tail
        {
            let evicted = self.unlink(lru_slot);
            self.index.remove(evicted.path.as_os_str().as_bytes());
        }
        let path_key: Box<[u8]> = parent_bytes.into();
        let old_head = self.head;
        let node = LruNode {
            parent,
            prev: None,
            next: old_head,
        };
        let slot = if let Some(slot) = self.free_slots.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        if let Some(head_slot) = old_head
            && let Some(head_node) = self.nodes[head_slot].as_mut()
        {
            head_node.prev = Some(slot);
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
        self.index.insert(path_key, slot);
    }
}

pub(crate) struct OutputTree {
    root_path: PathBuf,
    visible_root_path: PathBuf,
    root: Arc<File>,
    root_identity: Identity,
    root_created_at_nanos: Option<i128>,
    directories: BytePathMap<DirectoryRecord>,
    directory_identities: HashMap<Identity, PathBuf>,
    parent: Option<Parent>,
    recent_parents: Arc<Mutex<ParentCache>>,
    private_staging: bool,
    skip_source_stamp: bool,
    #[cfg(target_os = "linux")]
    process_umask: Option<u32>,
}

#[cfg(target_os = "linux")]
fn dir_may_have_posix_default_acl(dir: &File) -> bool {
    use std::os::fd::AsRawFd as _;
    const DOT: &CStr = c".";
    const NAME: &CStr = c"system.posix_acl_default";
    // `dir` is opened with `O_PATH`, on which `fgetxattr` always fails with
    // `EBADF`. Re-open `.` relative to `dir` with `O_RDONLY | O_DIRECTORY`
    // so `fgetxattr` queries the real directory inode, and treat ONLY
    // `ENODATA` as definitively "no default ACL" (failing closed on `ENOTSUP`
    // for NFSv4/CIFS/FUSE mounts that may enforce non-POSIX inherited ACLs).
    let ro_fd = loop {
        // SAFETY: `dir` is a valid open directory fd and `DOT` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                DOT.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            break fd;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return true;
        }
    };
    let ro_file = unsafe {
        // SAFETY: `ro_fd` is a newly opened owned descriptor.
        File::from_raw_fd(ro_fd)
    };
    // SAFETY: `ro_file` is a valid open `O_RDONLY` directory fd and `NAME` is NUL-terminated.
    let res =
        unsafe { libc::fgetxattr(ro_file.as_raw_fd(), NAME.as_ptr(), std::ptr::null_mut(), 0) };
    if res >= 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
}

#[cfg(target_os = "linux")]
fn parse_linux_umask_from_status(text: &str) -> Option<u32> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Umask:") {
            return u32::from_str_radix(rest.trim(), 8).ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_linux_process_umask_from_reader<R: io::Read>(reader: &mut R) -> Option<u32> {
    let mut buf = [0u8; 256];
    let n = loop {
        match reader.read(&mut buf) {
            Ok(n) => break n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };
    if n == 0 {
        return None;
    }
    if let Some(last_nl) = buf[..n].iter().rposition(|&b| b == b'\n')
        && let Ok(complete_head) = std::str::from_utf8(&buf[..last_nl])
        && let Some(mask) = parse_linux_umask_from_status(complete_head)
    {
        return Some(mask);
    }
    let mut full = Vec::with_capacity(n.saturating_add(512));
    full.extend_from_slice(&buf[..n]);
    loop {
        match reader.read_to_end(&mut full) {
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let text = std::str::from_utf8(&full).ok()?;
    parse_linux_umask_from_status(text)
}

#[cfg(target_os = "linux")]
fn read_linux_process_umask() -> Option<u32> {
    let mut file = File::open("/proc/self/status").ok()?;
    read_linux_process_umask_from_reader(&mut file)
}

impl OutputTree {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(root_path: PathBuf, visible_root_path: PathBuf) -> Result<Self, LpmError> {
        Self::new_with_private_staging(root_path, visible_root_path, false, true)
    }

    pub(crate) fn new_with_private_staging(
        root_path: PathBuf,
        visible_root_path: PathBuf,
        private_staging: bool,
        needs_source_stamp: bool,
    ) -> Result<Self, LpmError> {
        let root = open_directory(libc::AT_FDCWD, &c_path(&root_path)?)?;
        let root_meta = root.metadata()?;
        let root_identity = Identity::from_metadata(&root_meta);
        let root_created_at_nanos = match (
            unix_timespec_to_ns(root_meta.mtime(), root_meta.mtime_nsec()),
            unix_timespec_to_ns(root_meta.ctime(), root_meta.ctime_nsec()),
        ) {
            (Some(m), Some(c)) => Some(i128::from(m.min(c))),
            (Some(m), None) => Some(i128::from(m)),
            (None, Some(c)) => Some(i128::from(c)),
            (None, None) => None,
        };
        // Only trust caller-declared private staging when the staging root is
        // owned by the current effective user and has no group/other bits.
        // SAFETY: `geteuid` is thread-safe and has no preconditions.
        let effective_private_staging = private_staging
            && (root_meta.mode() & 0o077 == 0)
            && root_meta.uid() == unsafe { libc::geteuid() };
        let skip_source_stamp = effective_private_staging && !needs_source_stamp;
        #[cfg(target_os = "linux")]
        let process_umask = (skip_source_stamp && !dir_may_have_posix_default_acl(&root))
            .then(read_linux_process_umask)
            .flatten();
        let mut directory_identities = HashMap::with_capacity(16);
        directory_identities.insert(root_identity, PathBuf::new());
        Ok(Self {
            root_path,
            visible_root_path,
            root: Arc::new(root),
            root_identity,
            root_created_at_nanos,
            directories: BytePathMap::with_capacity(16),
            directory_identities,
            parent: None,
            recent_parents: Arc::new(Mutex::new(ParentCache::with_capacity(
                parent_cache_capacity(),
            ))),
            private_staging: effective_private_staging,
            skip_source_stamp,
            #[cfg(target_os = "linux")]
            process_umask,
        })
    }

    pub(crate) fn directory_paths(&self) -> Vec<PathBuf> {
        self.directories
            .keys()
            .map(|bytes| path_from_bytes(bytes).to_path_buf())
            .collect()
    }

    pub(crate) fn root_created_at_nanos(&self) -> Option<i128> {
        self.root_created_at_nanos
    }

    fn park_current_parent(&mut self) {
        let Some(previous) = self.parent.take() else {
            return;
        };
        self.recent_parents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(previous);
    }

    pub(crate) fn prepare_parent(
        &mut self,
        path: &Path,
        budget: &mut PathLedgerBudget,
    ) -> Result<(), LpmError> {
        let parent_bytes = parent_bytes_of(path.as_os_str().as_bytes());
        if parent_bytes.is_empty() {
            self.park_current_parent();
            return Ok(());
        }
        if self
            .parent
            .as_ref()
            .is_some_and(|cached| cached.path.as_os_str().as_bytes() == parent_bytes)
        {
            return Ok(());
        }
        let parent = path_from_bytes(parent_bytes);
        self.park_current_parent();
        let taken = self
            .recent_parents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(parent_bytes);
        if let Some(cached) = taken
            && self
                .directories
                .get(parent_bytes)
                .is_some_and(|record| record.identity == cached.identity)
        {
            self.parent = Some(cached);
            return Ok(());
        }
        if let Some(record) = self.directories.get(parent_bytes) {
            let opened = match open_known_parent(&self.root, parent) {
                Ok(opened) => opened,
                Err(error) if is_descriptor_exhaustion(&error) => {
                    let evicted = {
                        let mut recent = self
                            .recent_parents
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let had_entries = !recent.index.is_empty();
                        recent.clear();
                        had_entries
                    };
                    if evicted {
                        open_known_parent(&self.root, parent)?
                    } else {
                        return Err(error.into());
                    }
                }
                Err(error) => return Err(error.into()),
            };
            if let Some((directory, name)) = opened {
                let identity = Identity::from_metadata(&directory.metadata()?);
                if identity != record.identity {
                    return Err(changed_directory(parent));
                }
                self.parent = Some(Parent {
                    path: parent.to_path_buf(),
                    name,
                    file: Arc::new(directory),
                    identity,
                });
                return Ok(());
            }
        }
        let mut current: Option<Arc<File>> = None;
        let mut prefix = PathBuf::with_capacity(parent_bytes.len());
        let mut identity = self.root_identity;
        // Start from the deepest ancestor already open in `recent_parents` so
        // sibling subdirectories avoid re-opening every ancestor from root.
        let mut start_ancestor: Option<&[u8]> = None;
        {
            let recent = self
                .recent_parents
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut ancestor_bytes = parent_bytes;
            while let Some(pos) = ancestor_bytes.iter().rposition(|&b| b == b'/') {
                ancestor_bytes = &ancestor_bytes[..pos];
                if ancestor_bytes.is_empty() {
                    break;
                }
                let Some(record) = self.directories.get(ancestor_bytes) else {
                    continue;
                };
                if let Some((file, cached_identity)) = recent
                    .index
                    .get(ancestor_bytes)
                    .and_then(|&slot| recent.nodes.get(slot).and_then(Option::as_ref))
                    .filter(|node| node.parent.identity == record.identity)
                    .map(|node| (Arc::clone(&node.parent.file), node.parent.identity))
                {
                    current = Some(file);
                    prefix.push(path_from_bytes(ancestor_bytes));
                    identity = cached_identity;
                    start_ancestor = Some(ancestor_bytes);
                    break;
                }
            }
        }
        let mut remaining_components = match start_ancestor {
            Some(ancestor) => parent
                .strip_prefix(path_from_bytes(ancestor))
                .unwrap_or(parent)
                .components(),
            None => parent.components(),
        }
        .peekable();
        while let Some(component) = remaining_components.next() {
            prefix.push(component);
            let name = CString::new(component.as_os_str().as_bytes()).map_err(invalid_path)?;
            let base = current.as_deref().unwrap_or(&self.root).as_raw_fd();
            let prefix_bytes = prefix.as_os_str().as_bytes();
            let known = self.directories.get(prefix_bytes);
            let open_or_retry = || match open_directory(base, &name) {
                Ok(next) => Ok(next),
                Err(error) if is_descriptor_exhaustion(&error) => {
                    let evicted = {
                        let mut recent = self
                            .recent_parents
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let had_entries = !recent.index.is_empty();
                        recent.clear();
                        had_entries
                    };
                    if evicted {
                        open_directory(base, &name)
                    } else {
                        Err(error)
                    }
                }
                Err(error) => Err(error),
            };
            let (next, created) = if known.is_none() {
                budget.reserve(&prefix)?;
                match mkdir(base, &name) {
                    Ok(()) => match open_or_retry() {
                        Ok(directory) => (directory, true),
                        Err(error) => {
                            let _ = unlink(base, &name, libc::AT_REMOVEDIR);
                            return Err(path_error(error, &prefix));
                        }
                    },
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        match open_or_retry() {
                            Ok(next) => (next, false),
                            Err(_) if error.kind() == io::ErrorKind::PermissionDenied => {
                                return Err(path_error(error, &prefix));
                            }
                            Err(open_err) => return Err(path_error(open_err, &prefix)),
                        }
                    }
                    Err(error) => return Err(path_error(error, &prefix)),
                }
            } else {
                match open_or_retry() {
                    Ok(next) => (next, false),
                    Err(error) => return Err(path_error(error, &prefix)),
                }
            };
            identity = Identity::from_metadata(&next.metadata()?);
            if let Some(record) = known {
                if identity != record.identity {
                    return Err(changed_directory(&prefix));
                }
            } else {
                if let Some(existing_dir) = self.directory_identities.get(&identity)
                    && existing_dir != &prefix
                {
                    return Err(LpmError::Archive(format!(
                        "directory path collision in tarball: {} aliases {}",
                        prefix.display(),
                        existing_dir.display()
                    )));
                }
                self.directories
                    .insert(prefix_bytes.into(), DirectoryRecord { identity, created });
                self.directory_identities.insert(identity, prefix.clone());
            }
            let next_arc = Arc::new(next);
            // Cache intermediate directories as well so sibling subtrees
            // (e.g. `dist/cjs/*` followed by `dist/esm/*`) start at `dist`
            // instead of re-opening from the extraction root.
            if remaining_components.peek().is_some() {
                let intermediate_name = c_path(&prefix)?;
                self.recent_parents
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(Parent {
                        path: prefix.clone(),
                        name: intermediate_name,
                        file: Arc::clone(&next_arc),
                        identity,
                    });
            }
            current = Some(next_arc);
        }
        if let Some(file) = current {
            self.parent = Some(Parent {
                path: prefix,
                name: c_path(parent)?,
                file,
                identity,
            });
        }
        Ok(())
    }

    pub(crate) fn create_file(
        &self,
        path: &Path,
        duplicate: bool,
        mode: u32,
    ) -> Result<PendingFile, LpmError> {
        let file = self.new_file(path)?;
        if duplicate {
            file.replace_with_mode(mode)
        } else {
            file.create_with_mode(mode)
        }
    }

    /// Resolve `path` in the prepared parent without touching the filesystem,
    /// so another thread can create the file.
    pub(crate) fn new_file(&self, path: &Path) -> Result<NewFile, LpmError> {
        let directory = self
            .parent
            .as_ref()
            .map_or(&self.root, |parent| &parent.file);
        let leaf = path.file_name().ok_or_else(|| changed_directory(path))?;
        Ok(NewFile {
            directory: Arc::clone(directory),
            name: CString::new(leaf.as_bytes()).map_err(invalid_path)?,
            path: path.to_path_buf(),
            recent_parents: Arc::downgrade(&self.recent_parents),
            private_staging: self.private_staging,
            skip_source_stamp: self.skip_source_stamp,
            #[cfg(target_os = "linux")]
            process_umask: self.process_umask,
        })
    }

    fn validate_root(&self) -> Result<(), LpmError> {
        let metadata = std::fs::symlink_metadata(&self.root_path)?;
        if !metadata.is_dir() || Identity::from_metadata(&metadata) != self.root_identity {
            return Err(changed_directory(&self.root_path));
        }
        let visible = std::fs::metadata(&self.visible_root_path)?;
        if !visible.is_dir() || Identity::from_metadata(&visible) != self.root_identity {
            return Err(changed_directory(&self.visible_root_path));
        }
        Ok(())
    }

    pub(crate) fn validate_parent_for_inspection(&self) -> Result<(), LpmError> {
        self.validate_root()?;
        if let Some(parent) = &self.parent {
            let metadata = stat_at(self.root.as_raw_fd(), &parent.name)?;
            // Identity checking also rejects an intermediate symlink redirected to another tree.
            if metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
                || Identity::from_stat(&metadata) != parent.identity
            {
                return Err(changed_directory(&parent.path));
            }
        }
        Ok(())
    }

    fn open_recorded_directory(&self, path: &Path) -> Result<Option<File>, LpmError> {
        let mut current = None::<File>;
        let mut prefix = PathBuf::with_capacity(path.as_os_str().len());
        for component in path.components() {
            prefix.push(component);
            let record = self
                .directories
                .get(prefix.as_os_str().as_bytes())
                .ok_or_else(|| changed_directory(&prefix))?;
            let name = CString::new(component.as_os_str().as_bytes()).map_err(invalid_path)?;
            let next = open_directory(current.as_ref().unwrap_or(&self.root).as_raw_fd(), &name)
                .map_err(|error| path_error(error, &prefix))?;
            if Identity::from_metadata(&next.metadata()?) != record.identity {
                return Err(changed_directory(&prefix));
            }
            current = Some(next);
        }
        Ok(current)
    }

    /// Checks every directory the extraction created is still the one it
    /// created, and returns each one's stamp from that check; `None` when a
    /// stamp can't represent one of them.
    pub(crate) fn validate(&mut self) -> Result<Option<Vec<ExtractedDirStamp>>, LpmError> {
        self.parent = None;
        let validate_stack_cap = {
            let mut recent = self
                .recent_parents
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            recent.clear();
            recent.capacity
        };
        self.validate_root()?;
        if self.skip_source_stamp {
            return Ok(None);
        }
        let mut sorted: Vec<(&[u8], Identity)> = self
            .directories
            .iter()
            .map(|(path, record)| (path.as_ref(), record.identity))
            .collect();
        sorted.sort_unstable_by(|a, b| cmp_path_segments(a.0, b.0));

        let mut stamps = Some(Vec::with_capacity(sorted.len()));
        let mut stack: Vec<(&[u8], File)> = Vec::new();

        for (index, &(path_bytes, expected_identity)) in sorted.iter().enumerate() {
            let path = path_from_bytes(path_bytes);
            let parent_bytes = parent_bytes_of(path_bytes);
            while let Some((top_bytes, _)) = stack.last() {
                if is_path_prefix(parent_bytes, top_bytes) {
                    break;
                }
                stack.pop();
            }
            let next_is_descendant = sorted
                .get(index + 1)
                .is_some_and(|(next_bytes, _)| is_path_prefix(next_bytes, path_bytes));
            let direct_parent_fd = if parent_bytes.is_empty() {
                Some(self.root.as_raw_fd())
            } else {
                stack
                    .last()
                    .filter(|(top_bytes, _)| *top_bytes == parent_bytes)
                    .map(|(_, dir)| dir.as_raw_fd())
            };

            if !next_is_descendant
                && let Some(parent_fd) = direct_parent_fd
                && let Some(leaf) = path.file_name()
            {
                let name = CString::new(leaf.as_bytes()).map_err(invalid_path)?;
                let st = match stat_at(parent_fd, &name) {
                    Ok(st) => st,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Err(changed_directory(path));
                    }
                    Err(error) => return Err(path_error(error, path)),
                };
                if st.st_mode & libc::S_IFMT != libc::S_IFDIR
                    || Identity::from_stat(&st) != expected_identity
                {
                    return Err(changed_directory(path));
                }
                if let Some(list) = stamps.as_mut() {
                    match dir_stamp_from_stat(path, &st) {
                        Some(stamp) => list.push(stamp),
                        None => stamps = None,
                    }
                }
                continue;
            }

            let opened_dir = if let Some(parent_fd) = direct_parent_fd
                && let Some(leaf) = path.file_name()
            {
                let name = CString::new(leaf.as_bytes()).map_err(invalid_path)?;
                match open_directory(parent_fd, &name) {
                    Ok(directory) => {
                        let metadata = directory.metadata()?;
                        if Identity::from_metadata(&metadata) != expected_identity {
                            return Err(changed_directory(path));
                        }
                        Some((directory, metadata))
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Err(changed_directory(path));
                    }
                    Err(error) if is_descriptor_exhaustion(&error) && !stack.is_empty() => {
                        stack.clear();
                        if let Some((directory, _)) = open_known_parent(&self.root, path)? {
                            let metadata = directory.metadata()?;
                            if Identity::from_metadata(&metadata) != expected_identity {
                                return Err(changed_directory(path));
                            }
                            Some((directory, metadata))
                        } else {
                            self.open_recorded_directory(path)?
                                .map(|directory| {
                                    let metadata = directory.metadata()?;
                                    Ok::<_, io::Error>((directory, metadata))
                                })
                                .transpose()?
                        }
                    }
                    Err(error) => return Err(path_error(error, path)),
                }
            } else if let Some((directory, _)) = open_known_parent(&self.root, path)? {
                let metadata = directory.metadata()?;
                if Identity::from_metadata(&metadata) != expected_identity {
                    return Err(changed_directory(path));
                }
                Some((directory, metadata))
            } else {
                self.open_recorded_directory(path)?
                    .map(|directory| {
                        let metadata = directory.metadata()?;
                        Ok::<_, io::Error>((directory, metadata))
                    })
                    .transpose()?
            };

            if let Some((directory, metadata)) = opened_dir {
                if let Some(list) = stamps.as_mut() {
                    match dir_stamp_from_metadata(path, &metadata) {
                        Some(stamp) => list.push(stamp),
                        None => stamps = None,
                    }
                }
                if next_is_descendant && stack.len() < validate_stack_cap {
                    stack.push((path_bytes, directory));
                }
            }
        }
        Ok(stamps)
    }

    pub(crate) fn accepted_file_identity(&self, path: &Path) -> Result<Identity, LpmError> {
        let directory = self
            .parent
            .as_ref()
            .map_or(&self.root, |parent| &parent.file);
        let leaf = path.file_name().ok_or_else(|| changed_directory(path))?;
        let name = CString::new(leaf.as_bytes()).map_err(invalid_path)?;
        let metadata = stat_at(directory.as_raw_fd(), &name)?;
        if metadata.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(changed_file(path));
        }
        Ok(Identity::from_stat(&metadata))
    }

    pub(crate) fn cleanup<E: ExtractionRecord>(
        &mut self,
        files: &[E],
        identities: &[Option<Identity>],
    ) {
        self.parent = None;
        self.recent_parents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        if files.len() != identities.len() {
            return;
        }
        let root_intact_for_unpinned = self.private_staging && self.validate_root().is_ok();
        for (record, identity) in files.iter().zip(identities).rev() {
            let path = record.relative_path();
            let Some(parent) = path.parent() else {
                continue;
            };
            let Some(leaf) = path.file_name() else {
                continue;
            };
            if let Ok(directory) = self.open_recorded_directory(parent)
                && let Ok(name) = CString::new(leaf.as_bytes())
            {
                let base = directory.as_ref().unwrap_or(&self.root).as_raw_fd();
                let should_unlink = match identity {
                    Some(expected) => stat_at(base, &name)
                        .is_ok_and(|metadata| *expected == Identity::from_stat(&metadata)),
                    None => {
                        root_intact_for_unpinned
                            && stat_at(base, &name).is_ok_and(|metadata| {
                                metadata.st_mode & libc::S_IFMT == libc::S_IFREG
                            })
                    }
                };
                if should_unlink {
                    let _ = unlink(base, &name, 0);
                }
            }
        }
        let mut created = self
            .directories
            .iter()
            .filter_map(|(path, record)| record.created.then_some(path_from_bytes(path)))
            .collect::<Vec<_>>();
        created.sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
        for path in created {
            let Some(parent) = path.parent() else {
                continue;
            };
            let Some(leaf) = path.file_name() else {
                continue;
            };
            if let Ok(directory) = self.open_recorded_directory(parent)
                && let Ok(name) = CString::new(leaf.as_bytes())
            {
                let base = directory.as_ref().unwrap_or(&self.root).as_raw_fd();
                if let Ok(metadata) = stat_at(base, &name)
                    && metadata.st_mode & libc::S_IFMT == libc::S_IFDIR
                    && self
                        .directories
                        .get(path.as_os_str().as_bytes())
                        .is_some_and(|record| record.identity == Identity::from_stat(&metadata))
                {
                    let _ = unlink(base, &name, libc::AT_REMOVEDIR);
                }
            }
        }
    }
}

/// A regular file to create in a verified extraction directory.
pub(crate) struct NewFile {
    directory: Arc<File>,
    name: CString,
    path: PathBuf,
    recent_parents: Weak<Mutex<ParentCache>>,
    private_staging: bool,
    skip_source_stamp: bool,
    #[cfg(target_os = "linux")]
    process_umask: Option<u32>,
}

impl NewFile {
    /// Create a brand-new regular file without following a symlink or
    /// overwriting an already-existing aliased entry (e.g. APFS NFC/NFD).
    pub(crate) fn create_with_mode(self, mode: u32) -> Result<PendingFile, LpmError> {
        self.open(libc::O_EXCL, mode)
    }

    /// Remove the regular file an earlier entry wrote at this name, then create it.
    fn replace_with_mode(self, mode: u32) -> Result<PendingFile, LpmError> {
        let base = self.directory.as_raw_fd();
        let metadata = stat_at(base, &self.name)?;
        if metadata.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(LpmError::Archive(format!(
                "non-file path blocks duplicate tarball entry: {}",
                self.path.display()
            )));
        }
        unlink(base, &self.name, 0)?;
        self.open(libc::O_EXCL, mode)
    }

    fn open(self, mode_flag: i32, mode: u32) -> Result<PendingFile, LpmError> {
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW | mode_flag;
        let base = self.directory.as_raw_fd();
        let open_result = match open_at(base, &self.name, flags, mode) {
            Ok(file) => Ok(file),
            Err(error) if is_descriptor_exhaustion(&error) => {
                let evicted = self.recent_parents.upgrade().is_some_and(|cache| {
                    let mut recent = cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let had_entries = !recent.index.is_empty();
                    recent.clear();
                    had_entries
                });
                if evicted {
                    open_at(base, &self.name, flags, mode)
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        };
        let file = open_result.map_err(|error| {
            // POSIX specifies EEXIST for O_CREAT|O_EXCL|O_NOFOLLOW on an
            // existing symlink; classify symlinks as ELOOP so callers still
            // receive LpmError::PathTraversal.
            if error.kind() == io::ErrorKind::AlreadyExists {
                if let Ok(meta) = stat_at(base, &self.name)
                    && (meta.st_mode & libc::S_IFMT) == libc::S_IFLNK
                {
                    return path_error(io::Error::from_raw_os_error(libc::ELOOP), &self.path);
                }
                return LpmError::Archive(format!(
                    "path collision in tarball (filesystem alias or Unicode normalization conflict): {}",
                    self.path.display()
                ));
            }
            path_error(error, &self.path)
        })?;
        Ok(PendingFile {
            file,
            directory: self.directory,
            name: self.name,
            committed: false,
            private_staging: self.private_staging,
            skip_source_stamp: self.skip_source_stamp,
            #[cfg(target_os = "linux")]
            process_umask: self.process_umask,
        })
    }
}

fn unix_timespec_to_ns(secs: i64, nsec: i64) -> Option<u64> {
    u64::try_from(secs)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(nsec).ok()?)
}

fn dir_stamp_from_metadata(path: &Path, meta: &Metadata) -> Option<ExtractedDirStamp> {
    Some(ExtractedDirStamp {
        relative_path: path.to_path_buf(),
        size: meta.len(),
        mode: meta.mode() & 0o7777,
        mtime_ns: unix_timespec_to_ns(meta.mtime(), meta.mtime_nsec())?,
        ctime_ns: unix_timespec_to_ns(meta.ctime(), meta.ctime_nsec())?,
    })
}

#[allow(clippy::unnecessary_cast)]
fn dir_stamp_from_stat(path: &Path, st: &libc::stat) -> Option<ExtractedDirStamp> {
    Some(ExtractedDirStamp {
        relative_path: path.to_path_buf(),
        size: u64::try_from(st.st_size).ok()?,
        mode: (st.st_mode as u32) & 0o7777,
        mtime_ns: unix_timespec_to_ns(st.st_mtime as i64, st.st_mtime_nsec as i64)?,
        ctime_ns: unix_timespec_to_ns(st.st_ctime as i64, st.st_ctime_nsec as i64)?,
    })
}

fn unix_stamp_from_metadata(meta: &Metadata) -> Option<ExtractedFileStamp> {
    Some(ExtractedFileStamp {
        identity: lpm_common::FileIdentity {
            volume: meta.dev(),
            file_id: u128::from(meta.ino()),
        },
        size: meta.len(),
        mode: meta.mode() & 0o7777,
        mtime_ns: unix_timespec_to_ns(meta.mtime(), meta.mtime_nsec())?,
        ctime_ns: unix_timespec_to_ns(meta.ctime(), meta.ctime_nsec())?,
    })
}

fn unix_stamp_from_stat(current: &libc::stat) -> Option<ExtractedFileStamp> {
    let volume = u64::try_from(i128::from(current.st_dev)).ok()?;
    let ino = u64::try_from(i128::from(current.st_ino)).ok()?;
    let size = u64::try_from(i128::from(current.st_size)).ok()?;
    let mode = u32::try_from(i128::from(current.st_mode)).ok()? & 0o7777;
    let mtime = i64::try_from(i128::from(current.st_mtime)).ok()?;
    let mtime_nsec = i64::try_from(i128::from(current.st_mtime_nsec)).ok()?;
    let ctime = i64::try_from(i128::from(current.st_ctime)).ok()?;
    let ctime_nsec = i64::try_from(i128::from(current.st_ctime_nsec)).ok()?;
    Some(ExtractedFileStamp {
        identity: lpm_common::FileIdentity {
            volume,
            file_id: u128::from(ino),
        },
        size,
        mode,
        mtime_ns: unix_timespec_to_ns(mtime, mtime_nsec)?,
        ctime_ns: unix_timespec_to_ns(ctime, ctime_nsec)?,
    })
}

pub(crate) struct PendingFile {
    pub(crate) file: File,
    directory: Arc<File>,
    name: CString,
    committed: bool,
    private_staging: bool,
    skip_source_stamp: bool,
    #[cfg(target_os = "linux")]
    process_umask: Option<u32>,
}
impl PendingFile {
    pub(crate) fn validate(&self) -> Result<(), LpmError> {
        let written = self.file.metadata()?;
        let current = stat_at(self.directory.as_raw_fd(), &self.name)?;
        if current.st_mode & libc::S_IFMT != libc::S_IFREG
            || Identity::from_metadata(&written) != Identity::from_stat(&current)
        {
            return Err(LpmError::Archive(
                "tarball output file changed before inspection".into(),
            ));
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn complete(self) -> Result<CompletedFile, LpmError> {
        self.complete_with_mode(None)
    }
    pub(crate) fn complete_with_mode(
        self,
        desired_mode: Option<u32>,
    ) -> Result<CompletedFile, LpmError> {
        if self.skip_source_stamp {
            if let Some(desired) = desired_mode {
                use std::os::unix::fs::PermissionsExt;
                #[cfg(target_os = "linux")]
                let needs_chmod = self
                    .process_umask
                    .is_none_or(|umask| (desired & umask) != 0);
                #[cfg(not(target_os = "linux"))]
                let needs_chmod = true;
                if needs_chmod {
                    self.file
                        .set_permissions(std::fs::Permissions::from_mode(desired))?;
                }
            }
            return Ok(CompletedFile {
                pending: self,
                identity: None,
                prechecked_stamp: Some(None),
            });
        }
        let mut meta = self.file.metadata()?;
        if let Some(desired) = desired_mode {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o7777) != desired {
                self.file
                    .set_permissions(std::fs::Permissions::from_mode(desired))?;
                meta = self.file.metadata()?;
            }
        }
        let identity = Identity::from_metadata(&meta);
        let prechecked_stamp = self
            .private_staging
            .then(|| unix_stamp_from_metadata(&meta));
        Ok(CompletedFile {
            pending: self,
            identity: Some(identity),
            prechecked_stamp,
        })
    }
    pub(crate) fn commit_with_stamp_and_mode(
        mut self,
        desired_mode: Option<u32>,
    ) -> Result<(Identity, Option<ExtractedFileStamp>), LpmError> {
        let mut meta = self.file.metadata()?;
        if let Some(desired) = desired_mode {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o7777) != desired {
                self.file
                    .set_permissions(std::fs::Permissions::from_mode(desired))?;
                meta = self.file.metadata()?;
            }
        }
        let identity = Identity::from_metadata(&meta);
        let stamp = unix_stamp_from_metadata(&meta);
        self.committed = true;
        Ok((identity, stamp))
    }
    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}
impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.committed
            && let Ok(written) = self.file.metadata()
            && let Ok(current) = stat_at(self.directory.as_raw_fd(), &self.name)
            && Identity::from_metadata(&written) == Identity::from_stat(&current)
        {
            let _ = unlink(self.directory.as_raw_fd(), &self.name, 0);
        }
    }
}

fn invalid_path(_: std::ffi::NulError) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "tarball target contains a NUL byte",
    )
}
fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(invalid_path)
}
pub(crate) struct CompletedFile {
    // Pin the original file identity until ordered acceptance or rollback.
    pending: PendingFile,
    identity: Option<Identity>,
    prechecked_stamp: Option<Option<ExtractedFileStamp>>,
}

impl CompletedFile {
    pub(crate) fn verify_for_commit(&self) -> Result<Option<ExtractedFileStamp>, LpmError> {
        if let Some(stamp) = self.prechecked_stamp {
            return Ok(stamp);
        }
        let current = stat_at(self.pending.directory.as_raw_fd(), &self.pending.name)?;
        if current.st_mode & libc::S_IFMT != libc::S_IFREG
            || self.identity != Some(Identity::from_stat(&current))
        {
            return Err(LpmError::Archive(
                "tarball output file changed before acceptance".into(),
            ));
        }
        Ok(unix_stamp_from_stat(&current))
    }

    pub(crate) fn finish_commit(self) -> Option<Identity> {
        let identity = self.identity;
        self.pending.commit();
        identity
    }

    #[cfg(test)]
    pub(crate) fn commit(self) -> Result<(Option<Identity>, Option<ExtractedFileStamp>), LpmError> {
        let stamp = self.verify_for_commit()?;
        Ok((self.finish_commit(), stamp))
    }
}

#[cfg(test)]
#[path = "completed_tests.rs"]
mod completed_tests;

fn changed_directory(path: &Path) -> LpmError {
    LpmError::Archive(format!(
        "tarball extraction directory changed: {}",
        path.display()
    ))
}
fn changed_file(path: &Path) -> LpmError {
    LpmError::Archive(format!(
        "tarball output file changed after inspection: {}",
        path.display()
    ))
}
fn path_error(error: io::Error, path: &Path) -> LpmError {
    if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
        LpmError::Archive(format!(
            "path traversal detected or non-directory in tarball target: {}",
            path.display()
        ))
    } else {
        LpmError::Io(error)
    }
}
fn owned_file(descriptor: RawFd) -> io::Result<File> {
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: The successful open returned a new descriptor owned by this File.
        File::from_raw_fd(descriptor)
    })
}
fn open_directory(base: RawFd, name: &CStr) -> io::Result<File> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let access = libc::O_PATH;
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix"
    ))]
    let access = libc::O_SEARCH;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix"
    )))]
    let access = libc::O_RDONLY;
    open_at(
        base,
        name,
        access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
}

#[cfg(target_vendor = "apple")]
fn open_known_parent(root: &File, path: &Path) -> io::Result<Option<(File, CString)>> {
    let path = c_path(path)?;
    match open_at(
        root.as_raw_fd(),
        &path,
        libc::O_SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW_ANY,
        0,
    ) {
        Ok(directory) => Ok(Some((directory, path))),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::EINVAL | libc::ENOTSUP | libc::ENAMETOOLONG)
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn open_known_parent(root: &File, path: &Path) -> io::Result<Option<(File, CString)>> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};

    let path = c_path(path)?;
    match rustix::fs::openat2(
        root,
        path.as_c_str(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(directory) => Ok(Some((File::from(directory), path))),
        Err(error) if confined_open_unavailable(error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os = "linux")]
fn confined_open_unavailable(error: rustix::io::Errno) -> bool {
    // Some sandbox filters report an unavailable syscall as EPERM.
    matches!(
        error,
        rustix::io::Errno::NOSYS
            | rustix::io::Errno::INVAL
            | rustix::io::Errno::NOTSUP
            | rustix::io::Errno::PERM
            | rustix::io::Errno::NAMETOOLONG
    )
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
fn open_known_parent(_root: &File, _path: &Path) -> io::Result<Option<(File, CString)>> {
    Ok(None)
}
fn mkdir(base: RawFd, name: &CStr) -> io::Result<()> {
    retry_syscall(|| unsafe {
        // SAFETY: The base descriptor is live and name is NUL-terminated.
        libc::mkdirat(base, name.as_ptr(), 0o755)
    })
}
fn unlink(base: RawFd, name: &CStr, flags: i32) -> io::Result<()> {
    retry_syscall(|| unsafe {
        // SAFETY: The base descriptor is live and name is NUL-terminated.
        libc::unlinkat(base, name.as_ptr(), flags)
    })
}
fn stat_at(base: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    retry_syscall(|| unsafe {
        // SAFETY: name is NUL-terminated and metadata points to writable stat storage.
        libc::fstatat(
            base,
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(unsafe {
        // SAFETY: Successful fstatat initialized the entire structure.
        metadata.assume_init()
    })
}
fn open_at(base: RawFd, name: &CStr, flags: i32, mode: u32) -> io::Result<File> {
    loop {
        let descriptor = unsafe {
            // SAFETY: The base descriptor is live and name is NUL-terminated.
            libc::openat(base, name.as_ptr(), flags, mode as libc::c_uint)
        };
        match owned_file(descriptor) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn retry_syscall(mut syscall: impl FnMut() -> i32) -> io::Result<()> {
    loop {
        if syscall() >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use rustix::fs::{Mode, OFlags, ResolveFlags};

    fn kernel_supports_confined_open(root: &File) -> bool {
        match rustix::fs::openat2(
            root,
            c".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(_) => true,
            Err(
                rustix::io::Errno::NOSYS
                | rustix::io::Errno::INVAL
                | rustix::io::Errno::NOTSUP
                | rustix::io::Errno::PERM,
            ) => false,
            Err(error) => panic!("cannot probe confined directory opening: {error}"),
        }
    }

    #[test]
    fn known_parent_reopen_uses_kernel_confinement_when_available() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("lib/inner")).unwrap();
        let root = File::open(dir.path()).unwrap();
        if !kernel_supports_confined_open(&root) {
            return;
        }
        let (opened, _) = open_known_parent(&root, Path::new("lib/inner"))
            .unwrap()
            .expect("supported kernels must use the confined directory open");
        assert!(
            Identity::from_metadata(&opened.metadata().unwrap())
                == Identity::from_metadata(
                    &std::fs::metadata(dir.path().join("lib/inner")).unwrap()
                )
        );
    }

    #[test]
    fn known_parent_reopen_rejects_symlink_components() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("lib/inner")).unwrap();
        let root = File::open(dir.path()).unwrap();
        if !kernel_supports_confined_open(&root) {
            return;
        }
        std::fs::rename(dir.path().join("lib"), dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("moved"), dir.path().join("lib")).unwrap();
        let result = open_known_parent(&root, Path::new("lib/inner"));
        assert!(matches!(result, Err(error) if error.raw_os_error() == Some(libc::ELOOP)));
    }

    #[test]
    fn confined_open_falls_back_only_for_unavailable_capabilities() {
        use rustix::io::Errno;
        for error in [Errno::NOSYS, Errno::INVAL, Errno::NOTSUP, Errno::PERM] {
            assert!(confined_open_unavailable(error), "{error}");
        }
        for error in [
            Errno::AGAIN,
            Errno::LOOP,
            Errno::XDEV,
            Errno::NOENT,
            Errno::NOTDIR,
            Errno::ACCESS,
            Errno::IO,
        ] {
            assert!(!confined_open_unavailable(error), "{error}");
        }
    }
}

#[cfg(test)]
mod parent_cache_tests {
    use super::*;

    fn dummy_parent(file: &Arc<File>, name: &str, inode: i128) -> Parent {
        Parent {
            path: PathBuf::from(name),
            name: CString::new(name).unwrap(),
            file: Arc::clone(file),
            identity: Identity { device: 1, inode },
        }
    }

    #[test]
    fn parent_cache_evicts_least_recently_used_entry_in_constant_time() {
        let dir = tempfile::tempdir().unwrap();
        let file = Arc::new(File::open(dir.path()).unwrap());
        let mut cache = ParentCache::with_capacity(3);
        cache.insert(dummy_parent(&file, "a", 1));
        cache.insert(dummy_parent(&file, "b", 2));
        cache.insert(dummy_parent(&file, "c", 3));

        // Promote `a` by taking and re-inserting it, then insert `d` so `b` is evicted.
        let promoted = cache.take(b"a").unwrap();
        assert_eq!(promoted.identity.inode, 1);
        cache.insert(promoted);
        cache.insert(dummy_parent(&file, "d", 4));

        assert!(cache.take(b"b").is_none());
        assert_eq!(cache.take(b"a").unwrap().identity.inode, 1);
        assert_eq!(cache.take(b"c").unwrap().identity.inode, 3);
        assert_eq!(cache.take(b"d").unwrap().identity.inode, 4);
    }

    #[test]
    fn parent_cache_capacity_leaves_descriptor_headroom_for_concurrent_extractions() {
        let at_512 = parent_cache_capacity_for_limit(512, 8);
        assert!(
            at_512 * 8 <= 128,
            "8 concurrent extractions at RLIMIT_NOFILE=512 must stay within 25% of soft limit, got {at_512} each"
        );
        assert_eq!(parent_cache_capacity_for_limit(64, 8), MIN_CACHED_PARENTS);
        assert_eq!(
            parent_cache_capacity_for_limit(10_240, 4),
            MAX_CACHED_PARENTS
        );
    }

    #[test]
    fn root_file_creation_evicts_cached_parent_dirfds_on_emfile() {
        const CHILD: &str = "LPM_TEST_ROOT_FILE_EMFILE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "output::unix::parent_cache_tests::root_file_creation_evicts_cached_parent_dirfds_on_emfile",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is valid writable storage for `getrlimit`.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        let tight = libc::rlimit {
            rlim_cur: 64.min(limit.rlim_max),
            rlim_max: limit.rlim_max,
        };
        // SAFETY: lowering soft limit to <= hard limit in this isolated child process.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight) }, 0);

        let mut output =
            OutputTree::new(dir.path().to_path_buf(), dir.path().to_path_buf()).unwrap();
        let mut budget = PathLedgerBudget::new(1024 * 1024);
        for idx in 0..16 {
            let rel = PathBuf::from(format!("sub{idx}/file.js"));
            output.prepare_parent(&rel, &mut budget).unwrap();
            let pending = output.create_file(&rel, false, 0o644).unwrap();
            pending.commit();
        }
        // Park the last parent into recent_parents by preparing a root-level file.
        let root_file = Path::new("root-entry.js");
        output.prepare_parent(root_file, &mut budget).unwrap();

        // Exhaust all remaining file descriptors until opening fails with EMFILE.
        let mut fillers = Vec::new();
        while let Ok(f) = File::open(dir.path()) {
            fillers.push(f);
        }

        // Creating the root-level file must evict cached parent dirfds and succeed.
        let pending = output
            .create_file(root_file, false, 0o644)
            .expect("file creation must evict cached parent dirfds on EMFILE");
        pending.commit();
        drop(fillers);
    }

    #[test]
    fn validate_handles_depth_beyond_fd_stack_cap_and_detects_swapped_leaf_dir() {
        let dir = tempfile::tempdir().unwrap();
        let mut output =
            OutputTree::new(dir.path().to_path_buf(), dir.path().to_path_buf()).unwrap();
        let mut budget = PathLedgerBudget::new(1024 * 1024);

        // Build a 40-deep nested path (exceeds the per-extraction parent cache cap)
        // plus sibling leaf dirs sharing cached ancestors.
        let mut deep = PathBuf::new();
        for i in 0..40 {
            deep.push(format!("d{i:02}"));
        }
        let deep_file = deep.join("leaf.js");
        output.prepare_parent(&deep_file, &mut budget).unwrap();
        output
            .create_file(&deep_file, false, 0o644)
            .unwrap()
            .commit();

        let sibling_a = PathBuf::from("d00/d01/sib-a/a.js");
        let sibling_b = PathBuf::from("d00/d01/sib-b/b.js");
        output.prepare_parent(&sibling_a, &mut budget).unwrap();
        output
            .create_file(&sibling_a, false, 0o644)
            .unwrap()
            .commit();
        output.prepare_parent(&sibling_b, &mut budget).unwrap();
        output
            .create_file(&sibling_b, false, 0o644)
            .unwrap()
            .commit();

        // Build a long nested path (>1024 bytes total so root-relative `openat`
        // hits `ENAMETOOLONG` on macOS when the fd stack cap is exceeded).
        let mut long_path = PathBuf::new();
        for i in 0..12 {
            long_path.push(format!("seg_{i:02}_{}", "x".repeat(95)));
        }
        let long_file = long_path.join("deep.js");
        output.prepare_parent(&long_file, &mut budget).unwrap();
        output
            .create_file(&long_file, false, 0o644)
            .unwrap()
            .commit();

        let stamps = output
            .validate()
            .expect("unmodified deep and long-path tree must validate");
        assert!(stamps.is_some());

        // Rename the leaf directory aside before creating a replacement so filesystems
        // like ext4 cannot immediately reuse the freed inode number.
        let swapped = dir.path().join("d00/d01/sib-b");
        let displaced = dir.path().join("d00/d01/sib-b-old");
        std::fs::rename(&swapped, &displaced).unwrap();
        std::fs::create_dir(&swapped).unwrap();
        assert!(
            output.validate().is_err(),
            "swapped leaf directory must fail validation"
        );
        std::fs::remove_dir_all(&displaced).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_default_acl_probe_and_proc_status_umask_parsing_handle_boundaries_and_eintr() {
        struct ScriptedReader {
            chunks: std::collections::VecDeque<io::Result<Vec<u8>>>,
        }

        impl io::Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.chunks.pop_front() {
                    None => Ok(0),
                    Some(Err(err)) => Err(err),
                    Some(Ok(chunk)) => {
                        let take = chunk.len().min(buf.len());
                        buf[..take].copy_from_slice(&chunk[..take]);
                        if take < chunk.len() {
                            self.chunks.push_front(Ok(chunk[take..].to_vec()));
                        }
                        Ok(take)
                    }
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("pkg-1");
        std::fs::create_dir_all(&child).unwrap();
        let child_file = open_directory(libc::AT_FDCWD, &c_path(&child).unwrap()).unwrap();
        let _ = dir_may_have_posix_default_acl(&child_file);

        // Split `Umask:\t0027\n` right across the 256-byte head boundary: scanning
        // past the last newline would misparse `00` instead of `0027`.
        let prefix = format!("Name:\t{}\n", "a".repeat(240));
        let mut head = prefix.into_bytes();
        head.extend_from_slice(b"Umask:\t00");
        assert_eq!(head.len(), 256);
        let mut split_reader = ScriptedReader {
            chunks: std::collections::VecDeque::from([
                Err(io::Error::from(io::ErrorKind::Interrupted)),
                Ok(head),
                Err(io::Error::from(io::ErrorKind::Interrupted)),
                Ok(b"27\nState:\tR\n".to_vec()),
            ]),
        };
        assert_eq!(
            read_linux_process_umask_from_reader(&mut split_reader),
            Some(0o027),
            "Umask split across the 256-byte boundary must wait for the complete line"
        );

        // Umask line appearing after a >256-byte prefix must still parse on fallback.
        let mut late_reader = ScriptedReader {
            chunks: std::collections::VecDeque::from([
                Ok(format!("Name:\t{}\n", "b".repeat(260)).into_bytes()),
                Ok(b"Umask:\t0077\n".to_vec()),
            ]),
        };
        assert_eq!(
            read_linux_process_umask_from_reader(&mut late_reader),
            Some(0o077),
            "fallback read_to_end must retain head bytes and parse late Umask"
        );

        // Single short line without a trailing newline must still parse via fallback.
        let mut no_newline_reader = ScriptedReader {
            chunks: std::collections::VecDeque::from([Ok(b"Umask:\t0022".to_vec())]),
        };
        assert_eq!(
            read_linux_process_umask_from_reader(&mut no_newline_reader),
            Some(0o022)
        );

        // Live process umask read from /proc/self/status must return a valid 9-bit mask.
        let mask = read_linux_process_umask().expect("Linux /proc/self/status must report Umask");
        assert!(mask <= 0o777, "umask must fit within 0o777, got {mask:#o}");
    }
}
