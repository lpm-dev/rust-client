use crate::{ExtractedFileStamp, ExtractionRecord, PathLedgerBudget};
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use lpm_common::LpmError;
use std::{
    collections::HashMap,
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Identity(lpm_common::FileIdentity);

#[cfg(not(windows))]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Identity(u64, u64);

impl Identity {
    fn from_cap(metadata: &cap_std::fs::Metadata) -> Self {
        #[cfg(windows)]
        {
            Self(lpm_common::FileIdentity {
                volume: metadata.dev(),
                file_id: u128::from(metadata.ino()),
            })
        }
        #[cfg(not(windows))]
        {
            Self(metadata.dev(), metadata.ino())
        }
    }

    fn from_dir(dir: &Dir) -> io::Result<Self> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            if let Ok(id) = lpm_common::FileIdentity::from_borrowed_handle(dir.as_handle()) {
                return Ok(Self(id));
            }
        }
        Ok(Self::from_cap(&dir.dir_metadata()?))
    }

    fn from_std_file(file: &File) -> io::Result<Self> {
        #[cfg(windows)]
        {
            if let Ok(id) = lpm_common::FileIdentity::from_open_file(file) {
                return Ok(Self(id));
            }
        }
        Ok(Self::from_cap(&cap_std::fs::Metadata::from_file(file)?))
    }

    fn from_regular_entry(dir: &Dir, name: &Path) -> io::Result<Option<Self>> {
        #[cfg(windows)]
        {
            // Open with `FILE_READ_ATTRIBUTES` instead of `GENERIC_READ` so
            // identity verification does not trigger Windows Defender content
            // scans on every extracted file.
            let file = lpm_common::windows_open_cap_file_attributes_nofollow(dir, name)?;
            let meta = file.metadata()?;
            if !meta.file_type().is_file() || lpm_common::is_symlink_or_junction(&meta) {
                return Ok(None);
            }
            Ok(Some(Self::from_std_file(&file)?))
        }
        #[cfg(not(windows))]
        {
            let metadata = dir.symlink_metadata(name)?;
            Ok(metadata.is_file().then(|| Self::from_cap(&metadata)))
        }
    }
}

#[cfg(windows)]
fn open_read_pin_nofollow(
    dir: &Dir,
    name: &Path,
    expected_identity: Identity,
) -> Result<File, LpmError> {
    // Attribute-only pin handle (`FILE_READ_ATTRIBUTES`): keeps the inode
    // pinned across write-handle close without triggering a second Defender
    // AV content scan.
    let file = lpm_common::windows_open_cap_file_attributes_nofollow(dir, name)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || lpm_common::is_symlink_or_junction(&meta)
        || Identity::from_std_file(&file)? != expected_identity
    {
        return Err(LpmError::Archive(
            "tarball output file changed before acceptance".into(),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn stamp_from_closed_writer_pin(pin: &File) -> Option<ExtractedFileStamp> {
    let meta = pin.metadata().ok()?;
    let stamp = lpm_common::windows_regular_file_stamp_from_open_file(pin)?;
    let mode = if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    };
    Some(ExtractedFileStamp {
        identity: stamp.identity,
        size: stamp.len,
        mode,
        mtime_ns: stamp.mtime_ns,
        ctime_ns: stamp.ctime_ns,
    })
}

struct DirectoryRecord {
    identity: Identity,
    created: bool,
}

struct Parent {
    path: PathBuf,
    directory: Arc<Dir>,
    identity: Identity,
}

const MAX_CACHED_PARENTS: usize = 256;

struct LruNode {
    parent: Parent,
    prev: Option<usize>,
    next: Option<usize>,
}

struct ParentCache {
    nodes: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    index: HashMap<PathBuf, usize>,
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
            index: HashMap::with_capacity(initial),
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

    fn take(&mut self, path: &Path) -> Option<Parent> {
        let slot = self.index.remove(path)?;
        Some(self.unlink(slot))
    }

    fn insert(&mut self, parent: Parent) {
        if self.capacity == 0 {
            return;
        }
        if let Some(existing) = self.index.remove(&parent.path) {
            let _ = self.unlink(existing);
        } else if self.index.len() >= self.capacity
            && let Some(lru_slot) = self.tail
        {
            let evicted = self.unlink(lru_slot);
            self.index.remove(&evicted.path);
        }
        let path_key = parent.path.clone();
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
    root: Arc<Dir>,
    root_identity: Identity,
    root_created_at_nanos: Option<i128>,
    directories: HashMap<PathBuf, DirectoryRecord>,
    directory_identities: HashMap<Identity, PathBuf>,
    parent: Option<Parent>,
    recent_parents: ParentCache,
    private_staging: bool,
    skip_source_stamp: bool,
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
        let root = Dir::open_ambient_dir(&root_path, ambient_authority())?;
        let root_identity = Identity::from_dir(&root)?;
        let root_created_at_nanos = root
            .dir_metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| {
                i128::try_from(
                    modified
                        .into_std()
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()?
                        .as_nanos(),
                )
                .ok()
            });
        let mut directory_identities = HashMap::with_capacity(16);
        directory_identities.insert(root_identity, PathBuf::new());
        // On Windows, enable private-staging fast path only when `root`
        // actually carries an owner-only DACL (inherited from `objects/` on
        // NTFS/ReFS); keep `verify_for_commit` active on unprotected or
        // non-ACL volumes (FAT32/exFAT).
        #[cfg(windows)]
        let effective_private_staging =
            private_staging && lpm_common::owner_only::directory_keeps_others_out(&root);
        #[cfg(not(windows))]
        let effective_private_staging = private_staging;
        Ok(Self {
            root_path,
            visible_root_path,
            root: Arc::new(root),
            root_identity,
            root_created_at_nanos,
            directories: HashMap::with_capacity(16),
            directory_identities,
            parent: None,
            recent_parents: ParentCache::with_capacity(MAX_CACHED_PARENTS),
            private_staging: effective_private_staging,
            skip_source_stamp: effective_private_staging && !needs_source_stamp,
        })
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn directory_paths(&self) -> Vec<PathBuf> {
        self.directories.keys().cloned().collect()
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn root_created_at_nanos(&self) -> Option<i128> {
        self.root_created_at_nanos
    }

    fn park_current_parent(&mut self) {
        let Some(previous) = self.parent.take() else {
            return;
        };
        self.recent_parents.insert(previous);
    }

    pub(crate) fn prepare_parent(
        &mut self,
        path: &Path,
        budget: &mut PathLedgerBudget,
    ) -> Result<(), LpmError> {
        let parent = path.parent().unwrap_or(Path::new(""));
        if parent.as_os_str().is_empty() {
            self.park_current_parent();
            return Ok(());
        }
        if self
            .parent
            .as_ref()
            .is_some_and(|cached| cached.path == parent)
        {
            return Ok(());
        }
        self.park_current_parent();
        if let Some(cached) = self.recent_parents.take(parent)
            && self
                .directories
                .get(parent)
                .is_some_and(|record| record.identity == cached.identity)
        {
            self.parent = Some(cached);
            return Ok(());
        }

        let mut current = None::<Dir>;
        let mut prefix = PathBuf::with_capacity(parent.as_os_str().len());
        let mut identity = self.root_identity;
        for component in parent.components() {
            prefix.push(component);
            let name = Path::new(component.as_os_str());
            let base = current.as_ref().unwrap_or(&self.root);
            let known = self.directories.get(&prefix);
            let (next, created) = match base.open_dir_nofollow(name) {
                Ok(next) => (next, false),
                Err(error) if error.kind() == io::ErrorKind::NotFound && known.is_none() => {
                    budget.reserve(&prefix)?;
                    base.create_dir(name)?;
                    match base.open_dir_nofollow(name) {
                        Ok(directory) => (directory, true),
                        Err(error) => {
                            let _ = base.remove_dir(name);
                            return Err(path_error(error, &prefix));
                        }
                    }
                }
                Err(error) => return Err(path_error(error, &prefix)),
            };
            identity = Identity::from_dir(&next)?;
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
                if !created {
                    budget.reserve(&prefix)?;
                }
                self.directories
                    .insert(prefix.clone(), DirectoryRecord { identity, created });
                self.directory_identities.insert(identity, prefix.clone());
            }
            current = Some(next);
        }
        if let Some(directory) = current {
            self.parent = Some(Parent {
                path: prefix,
                directory: Arc::new(directory),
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
            file.replace(mode)
        } else {
            file.create_with_mode(mode)
        }
    }

    /// Resolve `path` in the prepared parent without touching the filesystem,
    /// so another thread can create the file.
    pub(crate) fn new_file(&self, path: &Path) -> Result<NewFile, LpmError> {
        let directory = self.parent.as_ref().map_or(&self.root, |p| &p.directory);
        let name = path.file_name().ok_or_else(|| changed_directory(path))?;
        Ok(NewFile {
            directory: Arc::clone(directory),
            name: PathBuf::from(name),
            path: path.to_path_buf(),
            private_staging: self.private_staging,
            skip_source_stamp: self.skip_source_stamp,
        })
    }

    fn validate_root(&self) -> Result<(), LpmError> {
        let current = Dir::open_ambient_dir(&self.root_path, ambient_authority())?;
        if Identity::from_dir(&current)? != self.root_identity {
            return Err(changed_directory(&self.root_path));
        }
        let visible = Dir::open_ambient_dir(&self.visible_root_path, ambient_authority())?;
        if Identity::from_dir(&visible)? != self.root_identity {
            return Err(changed_directory(&self.visible_root_path));
        }
        Ok(())
    }

    pub(crate) fn validate_parent_for_inspection(&self) -> Result<(), LpmError> {
        self.validate_root()?;
        if let Some(parent) = &self.parent {
            let current = self
                .open_recorded_directory(&parent.path)?
                .ok_or_else(|| changed_directory(&parent.path))?;
            if Identity::from_dir(&current)? != parent.identity {
                return Err(changed_directory(&parent.path));
            }
        }
        Ok(())
    }

    fn open_recorded_directory(&self, path: &Path) -> Result<Option<Dir>, LpmError> {
        let mut current = None::<Dir>;
        let mut prefix = PathBuf::with_capacity(path.as_os_str().len());
        for component in path.components() {
            prefix.push(component);
            let record = self
                .directories
                .get(&prefix)
                .ok_or_else(|| changed_directory(&prefix))?;
            let base = current.as_ref().unwrap_or(&self.root);
            let next = base
                .open_dir_nofollow(Path::new(component.as_os_str()))
                .map_err(|error| path_error(error, &prefix))?;
            if Identity::from_dir(&next)? != record.identity {
                return Err(changed_directory(&prefix));
            }
            current = Some(next);
        }
        Ok(current)
    }

    /// Checks every directory the extraction created is still the one it
    /// created. On Windows, when file stamps were collected (`!skip_source_stamp`),
    /// also returns directory stamps from the already-opened validated handles
    /// so `lpm-store` can compute tree metadata integrity without re-walking the
    /// extracted directory tree.
    pub(crate) fn validate(&mut self) -> Result<Option<Vec<crate::ExtractedDirStamp>>, LpmError> {
        self.parent = None;
        self.recent_parents.clear();
        self.validate_root()?;
        if self.skip_source_stamp {
            return Ok(None);
        }
        #[cfg(windows)]
        let collect_stamps = !self.skip_source_stamp;
        if self.directories.is_empty() {
            #[cfg(windows)]
            if collect_stamps {
                return Ok(Some(Vec::new()));
            }
            return Ok(None);
        }
        #[cfg(windows)]
        let mut dir_stamps = if collect_stamps {
            Some(Vec::with_capacity(self.directories.len()))
        } else {
            None
        };
        // Sort lexicographically so every recorded ancestor precedes its
        // descendants, allowing each directory to be opened once from an
        // already-validated parent handle instead of re-walking from root.
        let mut paths: Vec<&Path> = self.directories.keys().map(PathBuf::as_path).collect();
        paths.sort_unstable();
        let mut stack: Vec<(&Path, Dir)> = Vec::new();
        for path in paths {
            let record = self
                .directories
                .get(path)
                .ok_or_else(|| changed_directory(path))?;
            let parent_path = path.parent().unwrap_or(Path::new(""));
            while stack
                .last()
                .is_some_and(|(top_path, _)| *top_path != parent_path)
            {
                stack.pop();
            }
            let opened = if let Some((_, parent_dir)) = stack.last() {
                let leaf = path.file_name().ok_or_else(|| changed_directory(path))?;
                let next = parent_dir
                    .open_dir_nofollow(Path::new(leaf))
                    .map_err(|error| path_error(error, path))?;
                if Identity::from_dir(&next)? != record.identity {
                    return Err(changed_directory(path));
                }
                next
            } else if parent_path.as_os_str().is_empty() {
                let leaf = path.file_name().ok_or_else(|| changed_directory(path))?;
                let next = self
                    .root
                    .open_dir_nofollow(Path::new(leaf))
                    .map_err(|error| path_error(error, path))?;
                if Identity::from_dir(&next)? != record.identity {
                    return Err(changed_directory(path));
                }
                next
            } else {
                self.open_recorded_directory(path)?
                    .ok_or_else(|| changed_directory(path))?
            };
            #[cfg(windows)]
            if let Some(stamps) = dir_stamps.as_mut() {
                let stamp = opened.dir_metadata().ok().and_then(|meta| {
                    let modified = meta.modified().ok()?.into_std();
                    let mtime_ns = u64::try_from(
                        modified
                            .duration_since(std::time::UNIX_EPOCH)
                            .ok()?
                            .as_nanos(),
                    )
                    .ok()?;
                    Some(crate::ExtractedDirStamp {
                        relative_path: path.to_path_buf(),
                        mode: u32::from(meta.permissions().readonly()),
                        size: meta.len(),
                        mtime_ns,
                        ctime_ns: 0,
                    })
                });
                if let Some(stamp) = stamp {
                    stamps.push(stamp);
                } else {
                    dir_stamps = None;
                }
            }
            stack.push((path, opened));
        }
        #[cfg(windows)]
        {
            Ok(dir_stamps)
        }
        #[cfg(not(windows))]
        {
            Ok(None)
        }
    }

    pub(crate) fn accepted_file_identity(&self, path: &Path) -> Result<Identity, LpmError> {
        let directory = self
            .parent
            .as_ref()
            .map_or(&self.root, |parent| &parent.directory);
        let leaf = path.file_name().ok_or_else(|| changed_directory(path))?;
        Identity::from_regular_entry(directory, Path::new(leaf))?.ok_or_else(|| changed_file(path))
    }

    pub(crate) fn cleanup<E: ExtractionRecord>(
        &mut self,
        files: &[E],
        identities: &[Option<Identity>],
    ) {
        self.parent = None;
        self.recent_parents.clear();
        if files.len() != identities.len() {
            return;
        }
        let root_intact_for_unpinned = self.private_staging && self.validate_root().is_ok();
        for (record, identity) in files.iter().zip(identities).rev() {
            let path = record.relative_path();
            let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
                continue;
            };
            if let Ok(directory) = self.open_recorded_directory(parent) {
                let base = directory.as_ref().unwrap_or(&self.root);
                let should_unlink = match identity {
                    Some(expected) => Identity::from_regular_entry(base, Path::new(leaf))
                        .ok()
                        .flatten()
                        .is_some_and(|live| live == *expected),
                    None => {
                        root_intact_for_unpinned
                            && base.symlink_metadata(leaf).is_ok_and(|meta| meta.is_file())
                    }
                };
                if should_unlink {
                    let _ = base.remove_file(leaf);
                }
            }
        }

        let mut created = self
            .directories
            .iter()
            .filter_map(|(path, record)| record.created.then_some(path.as_path()))
            .collect::<Vec<_>>();
        created.sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
        for path in created {
            let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
                continue;
            };
            if let Ok(directory) = self.open_recorded_directory(parent) {
                let base = directory.as_ref().unwrap_or(&self.root);
                let matches_recorded = base
                    .open_dir_nofollow(Path::new(leaf))
                    .ok()
                    .and_then(|dir| Identity::from_dir(&dir).ok())
                    .is_some_and(|live| {
                        self.directories
                            .get(path)
                            .is_some_and(|record| record.identity == live)
                    });
                if matches_recorded {
                    let _ = base.remove_dir(leaf);
                }
            }
        }
    }
}

/// A regular file to create in a verified extraction directory.
pub(crate) struct NewFile {
    directory: Arc<Dir>,
    name: PathBuf,
    path: PathBuf,
    private_staging: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    skip_source_stamp: bool,
}

impl NewFile {
    /// Create a brand-new regular file without following a symlink or
    /// overwriting an already-existing aliased entry (e.g. 8.3 short names).
    ///
    /// On Windows, when `mode & 0o222 == 0` (set under `with_read_only_file_mode(true)`
    /// for immutable local-NTFS CAS objects), creates the file atomically with
    /// the No-Write-Data owner-only DACL via `NtCreateFile`.
    pub(crate) fn create_with_mode(self, mode: u32) -> Result<PendingFile, LpmError> {
        #[cfg(windows)]
        if mode & 0o222 == 0 {
            return self.open_immutable_windows();
        }
        #[cfg(not(windows))]
        let _ = mode;
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No);
        self.open(&options)
    }

    /// Remove the regular file an earlier entry wrote at this name, then create it.
    fn replace(self, mode: u32) -> Result<PendingFile, LpmError> {
        let metadata = self.directory.symlink_metadata(&self.name)?;
        if !metadata.is_file() {
            return Err(LpmError::Archive(format!(
                "non-file path blocks duplicate tarball entry: {}",
                self.path.display()
            )));
        }
        self.directory.remove_file(&self.name)?;
        self.create_with_mode(mode)
    }

    #[cfg(windows)]
    fn open_immutable_windows(self) -> Result<PendingFile, LpmError> {
        let file =
            lpm_common::owner_only::create_immutable_file_in_dir(&self.directory, &self.name)
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        if let Ok(meta) = self.directory.symlink_metadata(&self.name)
                            && meta.file_type().is_symlink()
                        {
                            return path_error(
                                io::Error::new(io::ErrorKind::InvalidInput, error),
                                &self.path,
                            );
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
        })
    }

    fn open(self, options: &OpenOptions) -> Result<PendingFile, LpmError> {
        let file = self
            .directory
            .open_with(&self.name, options)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    if let Ok(meta) = self.directory.symlink_metadata(&self.name)
                        && meta.file_type().is_symlink()
                    {
                        return path_error(
                            io::Error::new(io::ErrorKind::InvalidInput, error),
                            &self.path,
                        );
                    }
                    return LpmError::Archive(format!(
                        "path collision in tarball (filesystem alias or Unicode normalization conflict): {}",
                        self.path.display()
                    ));
                }
                path_error(error, &self.path)
            })?
            .into_std();
        Ok(PendingFile {
            file,
            directory: self.directory,
            name: self.name,
            committed: false,
            private_staging: self.private_staging,
            skip_source_stamp: self.skip_source_stamp,
        })
    }
}

pub(crate) struct PendingFile {
    pub(crate) file: File,
    directory: Arc<Dir>,
    name: PathBuf,
    committed: bool,
    private_staging: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    skip_source_stamp: bool,
}

impl PendingFile {
    pub(crate) fn identity(&self) -> Result<Identity, LpmError> {
        Ok(Identity::from_std_file(&self.file)?)
    }
    pub(crate) fn validate(&self) -> Result<(), LpmError> {
        let written = Identity::from_std_file(&self.file)?;
        if Identity::from_regular_entry(&self.directory, &self.name)? != Some(written) {
            return Err(LpmError::Archive(
                "tarball output file changed before inspection".into(),
            ));
        }
        Ok(())
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn commit_with_stamp_and_mode(
        self,
        _desired_mode: Option<u32>,
    ) -> Result<(Identity, Option<ExtractedFileStamp>), LpmError> {
        self.commit_with_stamp()
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn complete_with_mode(
        self,
        _desired_mode: Option<u32>,
    ) -> Result<CompletedFile, LpmError> {
        self.complete()
    }

    pub(crate) fn complete(self) -> Result<CompletedFile, LpmError> {
        #[cfg(windows)]
        {
            let mut pending = self;
            let private_staging = pending.private_staging;
            let skip_source_stamp = pending.skip_source_stamp;
            // Under private staging when the caller does not consume
            // `source_stamp` (v2 default Source-policy store), skip both
            // `GetFileInformationByHandle` and the read-pin open/close/query
            // (~7 filtered NTFS ops/file under Defender) while preserving
            // stamps for v3 CAS and digest callers.
            let (identity, pin) = if skip_source_stamp {
                (None, None)
            } else {
                let id = pending.identity()?;
                let pin = open_read_pin_nofollow(&pending.directory, &pending.name, id)?;
                (Some(id), Some(pin))
            };
            let directory = Arc::clone(&pending.directory);
            let name = std::mem::take(&mut pending.name);
            pending.committed = true;
            drop(pending);
            Ok(CompletedFile {
                directory,
                name,
                pin,
                identity,
                committed: false,
                private_staging,
            })
        }
        #[cfg(not(windows))]
        {
            let private_staging = self.private_staging;
            let identity = if self.skip_source_stamp {
                None
            } else {
                Some(self.identity()?)
            };
            Ok(CompletedFile {
                pending: self,
                identity,
                private_staging,
            })
        }
    }

    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn commit_with_stamp(
        mut self,
    ) -> Result<(Identity, Option<ExtractedFileStamp>), LpmError> {
        let identity = self.identity()?;
        #[cfg(windows)]
        let stamp = if self.skip_source_stamp {
            self.committed = true;
            drop(self);
            None
        } else {
            // Only capture a post-close stamp when the path still resolves to
            // the written file identity; otherwise commit the original identity
            // with `None` (matching Unix) so callers rehash and rollback never
            // deletes a replacement leaf.
            let pin = open_read_pin_nofollow(&self.directory, &self.name, identity).ok();
            self.committed = true;
            drop(self);
            pin.as_ref().and_then(stamp_from_closed_writer_pin)
        };
        #[cfg(not(windows))]
        let stamp = {
            self.committed = true;
            drop(self);
            None
        };
        Ok((identity, stamp))
    }

    #[cfg(any(test, not(windows)))]
    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.committed
            && let Ok(written) = Identity::from_std_file(&self.file)
            && Identity::from_regular_entry(&self.directory, &self.name)
                .ok()
                .flatten()
                .is_some_and(|current| current == written)
        {
            let _ = self.directory.remove_file(&self.name);
        }
    }
}

#[cfg(windows)]
pub(crate) struct CompletedFile {
    directory: Arc<Dir>,
    name: PathBuf,
    pin: Option<File>,
    identity: Option<Identity>,
    committed: bool,
    private_staging: bool,
}

#[cfg(not(windows))]
pub(crate) struct CompletedFile {
    // Pin the original file identity until ordered acceptance or rollback.
    pending: PendingFile,
    identity: Option<Identity>,
    private_staging: bool,
}

impl CompletedFile {
    pub(crate) fn verify_for_commit(&self) -> Result<Option<ExtractedFileStamp>, LpmError> {
        #[cfg(windows)]
        {
            if !self.private_staging
                && (self.identity.is_none()
                    || Identity::from_regular_entry(&self.directory, &self.name)? != self.identity)
            {
                return Err(LpmError::Archive(
                    "tarball output file changed before acceptance".into(),
                ));
            }
            Ok(self.pin.as_ref().and_then(stamp_from_closed_writer_pin))
        }
        #[cfg(not(windows))]
        {
            if self.private_staging {
                return Ok(None);
            }
            let current = self
                .pending
                .directory
                .symlink_metadata(&self.pending.name)?;
            if !current.is_file() || self.identity != Some(Identity::from_cap(&current)) {
                return Err(LpmError::Archive(
                    "tarball output file changed before acceptance".into(),
                ));
            }
            Ok(None)
        }
    }

    pub(crate) fn finish_commit(self) -> Option<Identity> {
        #[cfg(windows)]
        {
            let mut this = self;
            let identity = this.identity;
            this.committed = true;
            this.pin.take();
            identity
        }
        #[cfg(not(windows))]
        {
            let identity = self.identity;
            self.pending.commit();
            identity
        }
    }

    #[cfg(test)]
    pub(crate) fn commit(self) -> Result<(Option<Identity>, Option<ExtractedFileStamp>), LpmError> {
        let stamp = self.verify_for_commit()?;
        Ok((self.finish_commit(), stamp))
    }
}

#[cfg(windows)]
impl Drop for CompletedFile {
    fn drop(&mut self) {
        if !self.committed {
            self.pin.take();
            let should_unlink = match self.identity {
                Some(expected) => Identity::from_regular_entry(&self.directory, &self.name)
                    .ok()
                    .flatten()
                    .is_some_and(|current| current == expected),
                None => {
                    self.private_staging
                        && self
                            .directory
                            .symlink_metadata(&self.name)
                            .is_ok_and(|meta| meta.is_file())
                }
            };
            if should_unlink {
                let _ = self.directory.remove_file(&self.name);
            }
        }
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
    if matches!(
        error.kind(),
        io::ErrorKind::NotADirectory | io::ErrorKind::InvalidInput
    ) {
        LpmError::Archive(format!(
            "path traversal detected or non-directory in tarball target: {}",
            path.display()
        ))
    } else {
        LpmError::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaced_parent_cannot_redirect_a_later_write_or_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = Path::new("lib/file");
        let mut output = OutputTree::new(root.clone(), root.clone()).unwrap();
        output
            .prepare_parent(path, &mut PathLedgerBudget::new(usize::MAX))
            .unwrap();
        let pending = output.create_file(path, false, 0o644).unwrap();
        let written_identity = pending.identity().unwrap();
        pending.validate().unwrap();
        output.validate_parent_for_inspection().unwrap();
        pending.commit();
        let identity = output.accepted_file_identity(path).unwrap();
        assert!(identity == written_identity);
        let mut budget = PathLedgerBudget::new(usize::MAX);
        for index in 0..=MAX_CACHED_PARENTS {
            output
                .prepare_parent(&PathBuf::from(format!("evict-{index}/file")), &mut budget)
                .unwrap();
        }
        std::fs::rename(root.join("lib"), root.join("moved")).unwrap();
        std::fs::create_dir(root.join("lib")).unwrap();
        std::fs::write(root.join(path), b"keep").unwrap();
        output.cleanup(&[path.to_path_buf()], &[Some(identity)]);
        assert_eq!(std::fs::read(root.join(path)).unwrap(), b"keep");
        let result = output
            .prepare_parent(
                Path::new("lib/second"),
                &mut PathLedgerBudget::new(usize::MAX),
            )
            .and_then(|()| {
                output
                    .create_file(Path::new("lib/second"), false, 0o644)
                    .map(|p| p.commit())
            })
            .and_then(|()| output.validate());
        assert!(result.is_err());
        assert!(!root.join("lib/second").exists());
    }

    #[cfg(windows)]
    #[test]
    fn cached_parent_handle_prevents_directory_replacement_until_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut output = OutputTree::new(root.clone(), root.clone()).unwrap();
        let mut budget = PathLedgerBudget::new(usize::MAX);
        output
            .prepare_parent(Path::new("lib/file"), &mut budget)
            .unwrap();
        let error = std::fs::rename(root.join("lib"), root.join("moved")).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(32));
        output
            .prepare_parent(Path::new("root-file"), &mut budget)
            .unwrap();
        let parked_error = std::fs::rename(root.join("lib"), root.join("moved")).unwrap_err();
        assert_eq!(parked_error.raw_os_error(), Some(32));
        for index in 0..MAX_CACHED_PARENTS {
            output
                .prepare_parent(&PathBuf::from(format!("evict-{index}/file")), &mut budget)
                .unwrap();
        }
        let tail_error = std::fs::rename(root.join("lib"), root.join("moved")).unwrap_err();
        assert_eq!(tail_error.raw_os_error(), Some(32));
        output
            .prepare_parent(
                &PathBuf::from(format!("evict-{MAX_CACHED_PARENTS}/file")),
                &mut budget,
            )
            .unwrap();
        std::fs::rename(root.join("lib"), root.join("moved")).unwrap();
        assert!(output.validate().is_err());
    }

    #[test]
    fn partial_cleanup_preserves_a_replacement_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let path = Path::new("partial");
        let root = dir.path().canonicalize().unwrap();
        let output = OutputTree::new(root.clone(), root.clone()).unwrap();
        let pending = output.create_file(path, false, 0o644).unwrap();
        std::fs::rename(root.join(path), root.join("moved")).unwrap();
        std::fs::write(root.join(path), b"keep").unwrap();
        assert!(pending.validate().is_err());
        drop(pending);
        assert_eq!(std::fs::read(root.join(path)).unwrap(), b"keep");
    }
}
