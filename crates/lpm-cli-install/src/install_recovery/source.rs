use super::{digest, invalid, read_regular, sync_directory, write_record};
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use cap_std::fs::Dir;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

pub(super) const DIRECTORY: &str = "sources";
const RESTORED: &str = "restored";
pub(super) const CHECKPOINT_PREFIX: &str = "sources-before-";
const FILE_LIMIT: u64 = 1024 * 1024 * 1024;
const ENTRY_LIMIT: usize = 20_000;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Fingerprint {
    digest: [u8; 32],
    mode: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    path: PathBuf,
    original: Option<Fingerprint>,
    written: Vec<Option<Fingerprint>>,
}

impl Record {
    fn key(&self) -> String {
        hex::encode(digest(self.path.as_os_str().as_encoded_bytes()))
    }

    fn accepts(&self, current: Option<Fingerprint>) -> bool {
        self.original == current || self.written.contains(&current)
    }

    /// The directory holding the recorded file, or `None` when it's gone and
    /// the file didn't exist before delivery, so there's nothing to restore.
    fn open_parent(&self, root: &Dir) -> io::Result<Option<Dir>> {
        match parent(root, &self.path) {
            Ok(parent) => Ok(Some(parent)),
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.original.is_none() => {
                Ok(None)
            }
            Err(_) if parent_replaced(root, &self.path) => Err(invalid(format!(
                "Interrupted source delivery found a symlink or file in place of a directory on the path of {}. Your edits were preserved. Original files remain in the source recovery journal. Put the directory back, then retry.",
                self.path.display()
            ))),
            Err(error) => Err(error),
        }
    }
}

#[derive(Default)]
pub(super) struct Sources {
    records: BTreeMap<PathBuf, Record>,
    folded_records: HashMap<String, Vec<PathBuf>>,
    directories: BTreeSet<PathBuf>,
    limits: Limits,
    record_sizes: HashMap<OsString, usize>,
}

#[derive(Default)]
struct Limits {
    files: BTreeSet<PathBuf>,
    folded_files: HashMap<String, Vec<PathBuf>>,
    directories: BTreeSet<PathBuf>,
    metadata_bytes: usize,
}

fn validate_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || !path.components().all(|part| matches!(part, Component::Normal(_)))
        || path.components().any(|part| {
            matches!(part, Component::Normal(name) if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case("node_modules"))
        })
    {
        return Err(invalid("source recovery contains an invalid project path"));
    }
    if path.starts_with(".lpm")
        && path != Path::new(".lpm/added-sources.json")
        && !path.starts_with(".lpm/added-source-backups")
    {
        return Err(invalid("source recovery targets reserved project state"));
    }
    Ok(())
}

fn parent(root: &Dir, path: &Path) -> io::Result<Dir> {
    validate_path(path)?;
    let mut directory = root.try_clone()?;
    for component in path.parent().unwrap_or(Path::new("")).components() {
        directory = directory.open_dir_nofollow(component.as_os_str())?;
    }
    Ok(directory)
}

/// Whether `path`, or a directory on the way to it, is no longer a plain
/// directory, as when a symlink or a file took its place. Such a recorded
/// directory isn't the one recovery created, so it's left alone, and nothing
/// is removed through the link.
fn replaced_by_non_directory(root: &Dir, path: &Path) -> bool {
    let Ok(mut directory) = root.try_clone() else {
        return false;
    };
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        let name = component.as_os_str();
        match directory.symlink_metadata(name) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => return true,
            Err(_) => return false,
        }
        if components.peek().is_some() {
            match directory.open_dir_nofollow(name) {
                Ok(next) => directory = next,
                Err(_) => return false,
            }
        }
    }
    false
}

/// Whether a directory on the way to the file at `path` is no longer a plain
/// directory.
fn parent_replaced(root: &Dir, path: &Path) -> bool {
    path.parent()
        .is_some_and(|parent| replaced_by_non_directory(root, parent))
}

fn open_regular(directory: &Dir, name: &OsStr) -> io::Result<cap_std::fs::File> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = directory.open_with(name, &options)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > FILE_LIMIT {
        return Err(invalid("source recovery requires a bounded regular file"));
    }
    Ok(file)
}

fn fingerprint(file: &mut cap_std::fs::File) -> io::Result<Fingerprint> {
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > FILE_LIMIT {
            return Err(invalid("source recovery file exceeds its size limit"));
        }
        hash.update(&buffer[..read]);
    }
    #[cfg(unix)]
    let mode = {
        use cap_std::fs::PermissionsExt as _;
        Some(file.metadata()?.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let mode = None;
    Ok(Fingerprint {
        digest: hash.finalize().into(),
        mode,
    })
}

fn current(directory: &Dir, name: &OsStr) -> io::Result<Option<Fingerprint>> {
    match open_regular(directory, name) {
        Ok(mut file) => fingerprint(&mut file).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn create_file(directory: &Dir, name: &str) -> io::Result<cap_std::fs::File> {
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
    directory.open_with(name, &options)
}

#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "Unix sets the mode, which can fail"
    )
)]
fn set_mode(file: &cap_std::fs::File, mode: Option<u32>) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(mode) = mode {
        use cap_std::fs::PermissionsExt as _;
        file.set_permissions(cap_std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (file, mode);
    Ok(())
}

fn remove_optional(directory: &Dir, name: impl AsRef<Path>) -> io::Result<()> {
    match directory.remove_file(name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) fn directory(state: &Dir) -> io::Result<Dir> {
    match state.open_dir_nofollow(DIRECTORY) {
        Ok(directory) => Ok(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            state.create_dir(DIRECTORY)?;
            sync_directory(state)?;
            state.open_dir_nofollow(DIRECTORY)
        }
        Err(error) => Err(error),
    }
}

impl Sources {
    pub(super) fn next_epoch(self) -> Self {
        Self {
            limits: self.limits,
            ..Self::default()
        }
    }

    pub(super) fn contains(&self, root: &Path, path: &Path) -> bool {
        if self.limits.files.contains(path) {
            return true;
        }
        let key = lpm_common::project_git::folded_path_key(path);
        let Some(cands) = self.limits.folded_files.get(&key) else {
            return false;
        };
        let full_path = root.join(path);
        for cand in cands {
            if lpm_common::project_git::same_entry(&full_path, &root.join(cand)) {
                return true;
            }
        }
        for cand in cands {
            if lpm_common::project_git::missing_paths_alias(&full_path, &root.join(cand)) {
                return true;
            }
        }
        false
    }

    fn write_metadata(&mut self, state: &Dir, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        let previous = self.record_sizes.get(name).copied().unwrap_or(0);
        let total = self
            .limits
            .metadata_bytes
            .saturating_sub(previous)
            .saturating_add(bytes.len());
        if bytes.len() as u64 > super::RECORD_LIMIT || total > super::TOTAL_LIMIT {
            return Err(invalid("source recovery metadata exceeds its size limit"));
        }
        write_record(state, name, bytes)?;
        self.record_sizes.insert(name.to_os_string(), bytes.len());
        self.limits.metadata_bytes = total;
        Ok(())
    }
    pub(super) fn record_directories(&mut self, state: &Dir, paths: &[PathBuf]) -> io::Result<()> {
        for path in paths {
            validate_path(path)?;
        }
        self.limits.directories.extend(paths.iter().cloned());
        if self.limits.directories.len() > ENTRY_LIMIT {
            return Err(invalid("too many source recovery directories"));
        }
        self.directories.extend(paths.iter().cloned());
        self.write_metadata(
            state,
            OsStr::new("directories.json"),
            &serde_json::to_vec(&self.directories)?,
        )
    }

    fn dir_ignore_marks(dir: &Dir) -> bool {
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::io::AsRawFd as _;
            // SAFETY: an all-zero `statfs` is valid storage for `fstatfs` to fill.
            let mut volume: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: `dir.as_raw_fd()` is a live open directory descriptor.
            if unsafe { libc::fstatfs(dir.as_raw_fd(), &mut volume) } == 0 {
                // SAFETY: `fstatfs` NUL-terminates `f_fstypename` within its length.
                let name = unsafe { std::ffi::CStr::from_ptr(volume.f_fstypename.as_ptr()) };
                return name.to_bytes() == b"hfs";
            }
            false
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd as _;
            const FS_CASEFOLD_FL: libc::c_int = 0x4000_0000;
            let mut flags: libc::c_int = 0;
            // SAFETY: `dir.as_raw_fd()` is a live open directory descriptor.
            let read = unsafe { libc::ioctl(dir.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
            read == 0 && flags & FS_CASEFOLD_FL != 0
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = dir;
            false
        }
    }

    #[cfg(any(all(unix, not(target_os = "macos")), windows))]
    fn probe_dir_case_entry(dir: &Dir, name: &OsStr) -> Option<bool> {
        let s = name.to_str()?;
        let swapped: String = s
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        if swapped == s {
            return None;
        }
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt as _;
            let m1 = dir.symlink_metadata(name).ok()?;
            match dir.symlink_metadata(&swapped) {
                Ok(m2) => Some(m1.dev() == m2.dev() && m1.ino() == m2.ino()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
                Err(_) => None,
            }
        }
        #[cfg(windows)]
        {
            let m1 = dir.symlink_metadata(name).ok()?;
            if m1.file_type().is_symlink() {
                return None;
            }
            match dir.symlink_metadata(&swapped) {
                Ok(m2) => {
                    if m2.file_type().is_symlink() {
                        return None;
                    }
                    if m1.is_dir() && m2.is_dir() {
                        match (dir.open_dir_nofollow(name), dir.open_dir_nofollow(&swapped)) {
                            (Ok(d1), Ok(d2)) => match (
                                lpm_common::atomic_write::dir_identity(&d1),
                                lpm_common::atomic_write::dir_identity(&d2),
                            ) {
                                (Ok(a), Ok(b)) => Some(a == b),
                                _ => None,
                            },
                            _ => None,
                        }
                    } else if m1.is_file() && m2.is_file() {
                        match (
                            open_regular(dir, name),
                            open_regular(dir, OsStr::new(&swapped)),
                        ) {
                            (Ok(f1), Ok(f2)) => match (
                                lpm_common::atomic_write::file_identity(&f1.into_std()),
                                lpm_common::atomic_write::file_identity(&f2.into_std()),
                            ) {
                                (Ok(a), Ok(b)) => Some(a == b),
                                _ => None,
                            },
                            _ => None,
                        }
                    } else if (m1.is_dir() && m2.is_file()) || (m1.is_file() && m2.is_dir()) {
                        Some(false)
                    } else {
                        None
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
                Err(_) => None,
            }
        }
    }

    fn dir_ignores_case(root: &Dir, dir: &Dir, parent_rel: &Path) -> bool {
        #[cfg(target_os = "macos")]
        {
            let _ = (root, parent_rel);
            use std::os::unix::io::AsRawFd as _;
            // SAFETY: `dir.as_raw_fd()` is a live open directory descriptor.
            let val = unsafe { libc::fpathconf(dir.as_raw_fd(), libc::_PC_CASE_SENSITIVE) };
            if val >= 0 {
                return val == 0;
            }
        }
        #[cfg(target_os = "linux")]
        {
            if Self::dir_ignore_marks(dir) {
                return true;
            }
        }
        #[cfg(any(all(unix, not(target_os = "macos")), windows))]
        {
            if let Ok(entries) = dir.entries() {
                for entry in entries.flatten() {
                    if let Some(ignores) = Self::probe_dir_case_entry(dir, &entry.file_name()) {
                        return ignores;
                    }
                }
            }
            // Directory is empty or has no ASCII-letter entries: probe the
            // directory's own name (and ancestors) in their parent directory.
            let mut cur = parent_rel;
            while let Some(name) = cur.file_name() {
                if let Ok(anc_parent) = parent(root, cur)
                    && let Some(ignores) = Self::probe_dir_case_entry(&anc_parent, name)
                {
                    return ignores;
                }
                let Some(next) = cur.parent() else {
                    break;
                };
                cur = next;
            }
            return cfg!(windows);
        }
        #[allow(unreachable_code)]
        false
    }

    fn same_dir_in_root(root: &Dir, parent_a: &Dir, path_a: &Path, path_b: &Path) -> bool {
        if path_a.parent() == path_b.parent() {
            return true;
        }
        let Ok(parent_b) = parent(root, path_b) else {
            return false;
        };
        matches!(
            (
                lpm_common::atomic_write::dir_identity(parent_a),
                lpm_common::atomic_write::dir_identity(&parent_b),
            ),
            (Ok(a), Ok(b)) if a == b
        )
    }

    fn exists_in_root(root: &Dir, dir: &Dir, path: &Path, other: &Path) -> bool {
        let Some(other_name) = other.file_name() else {
            return false;
        };
        let meta = if other.parent() == path.parent() {
            dir.symlink_metadata(other_name)
        } else {
            match parent(root, other) {
                Ok(ep) => ep.symlink_metadata(other_name),
                Err(_) => return false,
            }
        };
        meta.is_ok()
    }

    fn existing_physical_alias(
        &self,
        root: &Dir,
        dir: &Dir,
        path: &Path,
        name: &OsStr,
        exists: bool,
    ) -> Option<PathBuf> {
        let folded = lpm_common::project_git::folded_path_key(path);
        let cands = self.folded_records.get(&folded)?;
        if exists {
            let target_file = open_regular(dir, name).ok()?;
            let target_id =
                lpm_common::atomic_write::file_identity(&target_file.into_std()).ok()?;
            for existing_path in cands {
                if existing_path == path {
                    continue;
                }
                let Some(existing_name) = existing_path.file_name() else {
                    continue;
                };
                let existing_file = if existing_path.parent() == path.parent() {
                    open_regular(dir, existing_name).ok()
                } else {
                    parent(root, existing_path)
                        .ok()
                        .and_then(|ep| open_regular(&ep, existing_name).ok())
                };
                if let Some(ef) = existing_file
                    && lpm_common::atomic_write::file_identity(&ef.into_std()).ok()
                        == Some(target_id)
                {
                    return Some(existing_path.clone());
                }
            }
            return None;
        }
        let parent_rel = path.parent().unwrap_or(Path::new(""));
        let mut cached_ci: Option<bool> = None;
        let mut cached_marks: Option<bool> = None;
        for existing_path in cands {
            if existing_path == path {
                continue;
            }
            if Self::exists_in_root(root, dir, path, existing_path) {
                continue;
            }
            if !Self::same_dir_in_root(root, dir, path, existing_path) {
                continue;
            }
            let Some(existing_name) = existing_path.file_name() else {
                continue;
            };
            if existing_name == name {
                return Some(existing_path.clone());
            }
            let ignores_case =
                *cached_ci.get_or_insert_with(|| Self::dir_ignores_case(root, dir, parent_rel));
            let ignore_marks = *cached_marks.get_or_insert_with(|| Self::dir_ignore_marks(dir));
            if lpm_common::project_git::missing_names_alias(
                existing_name,
                name,
                ignores_case,
                ignore_marks,
            ) {
                return Some(existing_path.clone());
            }
        }
        None
    }

    pub(super) fn write<T>(
        &mut self,
        root: &Dir,
        state: &Dir,
        path: PathBuf,
        mode: Option<u32>,
        write: impl FnOnce(&mut std::fs::File) -> io::Result<T>,
    ) -> io::Result<T> {
        let parent = parent(root, &path)?;
        let name = path
            .file_name()
            .ok_or_else(|| invalid("source recovery path has no name"))?;
        let expected = current(&parent, name)?;
        let record_path = if self.records.contains_key(&path) {
            path.clone()
        } else {
            self.existing_physical_alias(root, &parent, &path, name, expected.is_some())
                .unwrap_or_else(|| path.clone())
        };
        self.prepare(&parent, state, &record_path, expected)?;
        let record = self
            .records
            .get_mut(&record_path)
            .ok_or_else(|| invalid("missing source recovery record"))?;
        let key = record.key();
        let stage = format!("{key}.next");
        remove_optional(state, &stage)?;
        let mut file = create_file(state, &stage)?.into_std();
        let result = write(&mut file)?;
        let mut file = cap_std::fs::File::from_std(file);
        set_mode(
            &file,
            mode.or(expected.and_then(|value| value.mode))
                .or(Some(0o644)),
        )?;
        file.sync_all()?;
        let written = fingerprint(&mut file)?;
        drop(file);
        if !record.written.contains(&Some(written)) {
            record.written.push(Some(written));
        }
        if record.written.len() > 128 {
            return Err(invalid("too many source writes in one transaction"));
        }
        let bytes = serde_json::to_vec(record)?;
        self.write_metadata(state, OsStr::new(&format!("{key}.json")), &bytes)?;
        if current(&parent, name)? != expected {
            return Err(invalid(
                "source destination changed during delivery; retry after reconciling your edits",
            ));
        }
        state.rename(&stage, &parent, name)?;
        sync_directory(&parent)?;
        if cfg!(debug_assertions)
            && std::env::var_os("LPM_TEST_SOURCE_RECOVERY_PATH")
                .is_some_and(|value| Path::new(&value) == path)
        {
            super::test_pause("after-source-write");
        }
        Ok(result)
    }

    pub(super) fn remove(&mut self, root: &Dir, state: &Dir, path: PathBuf) -> io::Result<()> {
        let parent = parent(root, &path)?;
        let name = path
            .file_name()
            .ok_or_else(|| invalid("source recovery path has no name"))?;
        let expected = current(&parent, name)?;
        let record_path = if self.records.contains_key(&path) {
            path.clone()
        } else {
            self.existing_physical_alias(root, &parent, &path, name, expected.is_some())
                .unwrap_or_else(|| path.clone())
        };
        self.prepare(&parent, state, &record_path, expected)?;
        let record = self
            .records
            .get_mut(&record_path)
            .ok_or_else(|| invalid("missing source recovery record"))?;
        if !record.written.contains(&None) {
            record.written.push(None);
        }
        let record_name = format!("{}.json", record.key());
        let bytes = serde_json::to_vec(record)?;
        self.write_metadata(state, OsStr::new(&record_name), &bytes)?;
        if current(&parent, name)? != expected {
            return Err(invalid("source destination changed during removal"));
        }
        remove_optional(&parent, name)?;
        sync_directory(&parent)
    }

    fn prepare(
        &mut self,
        parent: &Dir,
        state: &Dir,
        path: &Path,
        original: Option<Fingerprint>,
    ) -> io::Result<()> {
        if self.records.contains_key(path) {
            return Ok(());
        }
        if !self.limits.files.contains(path) && self.limits.files.len() >= ENTRY_LIMIT {
            return Err(invalid("too many source recovery files"));
        }
        if self.limits.files.insert(path.to_path_buf()) {
            self.limits
                .folded_files
                .entry(lpm_common::project_git::folded_path_key(path))
                .or_default()
                .push(path.to_path_buf());
        }
        let record = Record {
            path: path.to_path_buf(),
            original,
            written: Vec::new(),
        };
        let key = record.key();
        if let Some(original) = original {
            let mut source = open_regular(
                parent,
                path.file_name()
                    .ok_or_else(|| invalid("missing source name"))?,
            )?;
            let mut backup = create_file(state, &format!("{key}.original"))?;
            io::copy(&mut source, &mut backup)?;
            backup.sync_all()?;
            if fingerprint(&mut backup)?.digest != original.digest {
                return Err(invalid("source changed while saving its recovery backup"));
            }
        }
        self.write_metadata(
            state,
            OsStr::new(&format!("{key}.json")),
            &serde_json::to_vec(&record)?,
        )?;
        self.records.insert(path.to_path_buf(), record);
        self.folded_records
            .entry(lpm_common::project_git::folded_path_key(path))
            .or_default()
            .push(path.to_path_buf());
        Ok(())
    }

    pub(super) fn load(state: &Dir) -> io::Result<Self> {
        let mut result = Self::default();
        let mut total_bytes = 0usize;
        for entry in state.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            if name == "directories.json" {
                result.directories =
                    serde_json::from_slice(&read_metadata(state, &name, &mut total_bytes)?)?;
                if result.directories.len() > ENTRY_LIMIT {
                    return Err(invalid("too many source recovery directories"));
                }
                for path in &result.directories {
                    validate_path(path)?;
                }
            } else if name.to_str().is_some_and(|name| name.ends_with(".json")) {
                let record: Record =
                    serde_json::from_slice(&read_metadata(state, &name, &mut total_bytes)?)?;
                validate_path(&record.path)?;
                if name != format!("{}.json", record.key()).as_str()
                    || record.written.len() > 128
                    || result.records.len() >= ENTRY_LIMIT
                {
                    return Err(invalid("invalid source recovery record"));
                }
                let folded = lpm_common::project_git::folded_path_key(&record.path);
                if result.limits.files.insert(record.path.clone()) {
                    result
                        .limits
                        .folded_files
                        .entry(folded.clone())
                        .or_default()
                        .push(record.path.clone());
                }
                result
                    .folded_records
                    .entry(folded)
                    .or_default()
                    .push(record.path.clone());
                result.records.insert(record.path.clone(), record);
            } else if !name.to_str().is_some_and(|name| {
                name.ends_with(".original")
                    || name.ends_with(".next")
                    || lpm_common::atomic_write::is_atomic_temp_name(name)
            }) {
                return Err(invalid("unexpected source recovery entry"));
            }
        }
        Ok(result)
    }

    pub(super) fn validate(&self, root: &Dir, state: &Dir) -> io::Result<()> {
        for record in self.records.values() {
            let Some(parent) = record.open_parent(root)? else {
                continue;
            };
            if !record.accepts(current(
                &parent,
                record
                    .path
                    .file_name()
                    .ok_or_else(|| invalid("missing source name"))?,
            )?) {
                return Err(invalid(format!(
                    "Interrupted source delivery found later edits in {}. Your edits were preserved. Original files remain in the source recovery journal. Reconcile this file with its backup, then retry.",
                    record.path.display()
                )));
            }
            if let Some(original) = record.original {
                let mut backup =
                    open_regular(state, OsStr::new(&format!("{}.original", record.key())))?;
                if fingerprint(&mut backup)?.digest != original.digest {
                    return Err(invalid(
                        "source recovery backup failed integrity verification",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn restore(&self, root: &Dir, state: &Dir) -> io::Result<()> {
        for record in self.records.values() {
            let Some(parent) = record.open_parent(root)? else {
                continue;
            };
            let name = record
                .path
                .file_name()
                .ok_or_else(|| invalid("missing source name"))?;
            let actual = current(&parent, name)?;
            if !record.accepts(actual) {
                return Err(invalid(
                    "source changed during recovery; your edits were preserved",
                ));
            }
            if actual == record.original {
                continue;
            }
            if let Some(original) = record.original {
                let key = record.key();
                let stage = format!("{key}.next");
                remove_optional(state, &stage)?;
                let mut backup = open_regular(state, OsStr::new(&format!("{key}.original")))?;
                let mut file = create_file(state, &stage)?;
                io::copy(&mut backup, &mut file)?;
                set_mode(&file, original.mode)?;
                file.sync_all()?;
                drop(file);
                state.rename(&stage, &parent, name)?;
            } else {
                remove_optional(&parent, name)?;
            }
            sync_directory(&parent)?;
        }
        let mut directories: Vec<_> = self.directories.iter().collect();
        directories.sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
        for path in directories {
            // Before removing: on Windows, removing a junction or directory
            // symlink removes the link itself.
            if replaced_by_non_directory(root, path) {
                continue;
            }
            match parent(root, path).and_then(|parent| {
                parent.remove_dir(path.file_name().unwrap_or_default())?;
                sync_directory(&parent)
            }) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(_) if replaced_by_non_directory(root, path) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

fn read_metadata(state: &Dir, name: &OsStr, total: &mut usize) -> io::Result<Vec<u8>> {
    let bytes = read_regular(state, name, super::RECORD_LIMIT)?;
    *total = total.saturating_add(bytes.len());
    if *total > super::TOTAL_LIMIT {
        return Err(invalid("source recovery metadata exceeds its size limit"));
    }
    Ok(bytes)
}

pub(super) fn checkpoint_name(sequence: u64) -> String {
    format!("{CHECKPOINT_PREFIX}{sequence:020}")
}

pub(super) fn checkpoint(state: &Dir, sequence: u64) -> io::Result<bool> {
    match state.open_dir_nofollow(DIRECTORY) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    crate::directory_transaction::publish_entry_noreplace(
        state,
        OsStr::new(DIRECTORY),
        state,
        OsStr::new(&checkpoint_name(sequence)),
    )?;
    sync_directory(state)?;
    super::test_pause("after-source-checkpoint");
    Ok(true)
}

pub(super) fn recover(root: &Dir, state: &Dir, location: &Path) -> io::Result<()> {
    match read_regular(state, OsStr::new(RESTORED), 16) {
        Ok(bytes) if bytes == b"1\n" => return Ok(()),
        Ok(_) => return Err(invalid("invalid source recovery restoration marker")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let sources = Sources::load(state)?;
    sources
        .validate(root, state)
        .and_then(|()| sources.restore(root, state))
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("{error}. Recovery files: {}", location.display()),
            )
        })?;
    super::test_pause("after-source-epoch-restore");
    // An older move can reuse these paths, so this epoch must never replay twice.
    write_record(state, OsStr::new(RESTORED), b"1\n")?;
    super::test_pause("after-source-epoch");
    Ok(())
}

pub(super) fn cleanup(state: Dir) -> io::Result<()> {
    for entry in state.entries()? {
        state.remove_file(entry?.file_name())?;
    }
    sync_directory(&state)?;
    state.remove_open_dir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn fixture() -> (tempfile::TempDir, Dir, Dir) {
        let temp = tempfile::tempdir().unwrap();
        let root = Dir::open_ambient_dir(temp.path(), cap_std::ambient_authority()).unwrap();
        root.create_dir("journal").unwrap();
        let state = root.open_dir("journal").unwrap();
        (temp, root, state)
    }

    fn replace(sources: &mut Sources, root: &Dir, state: &Dir, path: &str, bytes: &[u8]) {
        sources
            .write(root, state, PathBuf::from(path), None, |file| {
                file.write_all(bytes)
            })
            .unwrap();
    }

    #[test]
    fn later_edits_prevent_recovery_without_changing_other_files() {
        let (_temp, root, state) = fixture();
        root.write("original.js", b"original").unwrap();
        let mut sources = Sources::default();
        replace(&mut sources, &root, &state, "original.js", b"replacement");
        replace(&mut sources, &root, &state, "new.js", b"new");
        root.write("new.js", b"user edits").unwrap();
        let loaded = Sources::load(&state).unwrap();
        let error = loaded.validate(&root, &state).unwrap_err();
        assert!(error.to_string().contains("later edits in new.js"));
        assert_eq!(root.read("original.js").unwrap(), b"replacement");
        assert_eq!(root.read("new.js").unwrap(), b"user edits");
    }

    #[test]
    fn corrupt_backup_stops_recovery_before_restoration() {
        let (_temp, root, state) = fixture();
        root.write("original.js", b"original").unwrap();
        let mut sources = Sources::default();
        replace(&mut sources, &root, &state, "original.js", b"replacement");
        let key = sources.records[Path::new("original.js")].key();
        state.write(format!("{key}.original"), b"corrupt").unwrap();
        assert!(
            Sources::load(&state)
                .unwrap()
                .validate(&root, &state)
                .unwrap_err()
                .to_string()
                .contains("integrity")
        );
        assert_eq!(root.read("original.js").unwrap(), b"replacement");
    }

    #[test]
    fn restoration_can_repeat_after_some_originals_are_restored() {
        let (_temp, root, state) = fixture();
        root.create_dir("vendor").unwrap();
        root.write("original.js", b"original").unwrap();
        let mut sources = Sources::default();
        sources
            .record_directories(&state, &[PathBuf::from("vendor")])
            .unwrap();
        replace(&mut sources, &root, &state, "original.js", b"replacement");
        replace(&mut sources, &root, &state, "vendor/new.js", b"new");
        root.write("original.js", b"original").unwrap();
        for _ in 0..2 {
            let loaded = Sources::load(&state).unwrap();
            loaded.validate(&root, &state).unwrap();
            loaded.restore(&root, &state).unwrap();
        }
        assert_eq!(root.read("original.js").unwrap(), b"original");
        assert!(!root.exists("vendor"));
    }

    #[test]
    fn removal_recovers_original_bytes() {
        let (_temp, root, state) = fixture();
        root.write("original.js", b"original").unwrap();
        let mut sources = Sources::default();
        sources
            .remove(&root, &state, PathBuf::from("original.js"))
            .unwrap();
        assert!(!root.exists("original.js"));
        let loaded = Sources::load(&state).unwrap();
        loaded.validate(&root, &state).unwrap();
        loaded.restore(&root, &state).unwrap();
        assert_eq!(root.read("original.js").unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_is_rejected_during_recovery() {
        let (temp, root, state) = fixture();
        root.create_dir("vendor").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut sources = Sources::default();
        replace(&mut sources, &root, &state, "vendor/new.js", b"new");
        root.rename("vendor", &root, "saved-vendor").unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("vendor")).unwrap();
        let error = Sources::load(&state)
            .unwrap()
            .validate(&root, &state)
            .unwrap_err()
            .to_string();
        assert!(error.contains("vendor/new.js"), "{error}");
        assert!(error.contains("Your edits were preserved"), "{error}");
        assert_eq!(root.read("saved-vendor/new.js").unwrap(), b"new");
        assert!(!outside.path().join("new.js").exists());
    }
    #[cfg(unix)]
    #[test]
    fn a_recorded_directory_a_symlink_took_the_place_of_is_left_alone() {
        let (temp, root, state) = fixture();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(outside.path().join("b")).unwrap();
        let mut sources = Sources::default();
        sources
            .record_directories(
                &state,
                &[
                    PathBuf::from("vendor"),
                    PathBuf::from("a"),
                    PathBuf::from("a/b"),
                ],
            )
            .unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("vendor")).unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("a")).unwrap();

        let loaded = Sources::load(&state).unwrap();
        loaded.validate(&root, &state).unwrap();
        loaded.restore(&root, &state).unwrap();

        assert!(temp.path().join("vendor").symlink_metadata().is_ok());
        assert!(temp.path().join("a").symlink_metadata().is_ok());
        assert!(outside.path().join("b").is_dir());
    }

    #[cfg(windows)]
    #[test]
    fn a_recorded_directory_a_junction_took_the_place_of_is_left_alone() {
        let (temp, root, state) = fixture();
        let outside = tempfile::tempdir().unwrap();
        let mut sources = Sources::default();
        sources
            .record_directories(&state, &[PathBuf::from("vendor")])
            .unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(temp.path().join("vendor"))
            .arg(outside.path())
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        let loaded = Sources::load(&state).unwrap();
        loaded.validate(&root, &state).unwrap();
        loaded.restore(&root, &state).unwrap();

        assert!(temp.path().join("vendor").symlink_metadata().is_ok());
        assert!(outside.path().is_dir());
    }

    #[test]
    fn oversized_directory_metadata_is_rejected_before_publication() {
        let (_temp, _root, state) = fixture();
        let mut sources = Sources::default();
        let padding = "a".repeat(1700);
        let directories: Vec<_> = (0..20_000)
            .map(|index| PathBuf::from(format!("{padding}/{index}")))
            .collect();
        assert!(sources.record_directories(&state, &directories).is_err());
        assert!(!state.try_exists("directories.json").unwrap());
    }

    #[test]
    fn source_file_limits_survive_epoch_checkpoints() {
        let (_temp, root, state) = fixture();
        let mut sources = Sources::default();
        sources
            .limits
            .files
            .extend((0..ENTRY_LIMIT).map(|i| PathBuf::from(format!("old-{i}"))));
        let mut next = sources.next_epoch();
        assert!(
            next.write(&root, &state, PathBuf::from("new.js"), None, |file| file
                .write_all(b"new"))
                .is_err()
        );
        assert!(!root.try_exists("new.js").unwrap());
    }

    #[test]
    fn source_metadata_limits_survive_epoch_checkpoints() {
        let (_temp, root, state) = fixture();
        let mut sources = Sources::default();
        sources.limits.metadata_bytes = super::super::TOTAL_LIMIT - 1;
        let mut next = sources.next_epoch();
        assert!(
            next.write(&root, &state, PathBuf::from("new.js"), None, |file| file
                .write_all(b"new"))
                .is_err()
        );
        assert!(!root.try_exists("new.js").unwrap());
    }

    #[test]
    fn case_alias_writes_and_removals_coalesce_write_ahead_and_track_all_aliases_in_limits() {
        let (temp, root, state) = fixture();
        if !lpm_common::project_git::directory_ignores_case(temp.path()) {
            return;
        }
        root.create_dir_all("src/ui").unwrap();
        std::fs::write(temp.path().join("src/ui/Foo.tsx"), b"orig").unwrap();

        let mut sources = Sources::default();
        sources
            .remove(&root, &state, PathBuf::from("src/ui/Foo.tsx"))
            .unwrap();
        // Second removal on the case alias while missing must coalesce into the
        // single existing record rather than creating a conflicting duplicate.
        sources
            .remove(&root, &state, PathBuf::from("src/ui/foo.tsx"))
            .unwrap();
        assert_eq!(sources.records.len(), 1);
        assert!(sources.contains(temp.path(), Path::new("src/ui/foo.tsx")));

        // Recreating via the case alias (and via a parent-dir case alias) must
        // coalesce write-ahead into the single record and preserve `orig` on restore.
        sources
            .write(&root, &state, PathBuf::from("src/UI/foo.tsx"), None, |f| {
                f.write_all(b"orig")
            })
            .unwrap();
        assert_eq!(sources.records.len(), 1);
        assert!(sources.contains(temp.path(), Path::new("src/UI/foo.tsx")));
        assert!(sources.contains(temp.path(), Path::new("src/ui/foo.tsx")));

        // Distinct Unicode filenames (`ı.tsx` vs `I.tsx`) must never coalesce
        // and must both roll back cleanly.
        sources
            .write(
                &root,
                &state,
                PathBuf::from("src/ui/\u{0131}.tsx"),
                None,
                |f| f.write_all(b"dotless"),
            )
            .unwrap();
        sources
            .write(&root, &state, PathBuf::from("src/ui/I.tsx"), None, |f| {
                f.write_all(b"ascii-i")
            })
            .unwrap();
        assert_eq!(sources.records.len(), 3);

        // True APFS Unicode case aliases (`ẞ.tsx` vs `ß.tsx`) must coalesce
        // into one record without duplicate conflicts.
        if cfg!(target_os = "macos") {
            std::fs::write(temp.path().join("src/ui/\u{1E9E}.tsx"), b"orig-sz").unwrap();
            sources
                .write(
                    &root,
                    &state,
                    PathBuf::from("src/ui/\u{1E9E}.tsx"),
                    None,
                    |f| f.write_all(b"v1"),
                )
                .unwrap();
            sources
                .write(
                    &root,
                    &state,
                    PathBuf::from("src/ui/\u{00DF}.tsx"),
                    None,
                    |f| f.write_all(b"v2"),
                )
                .unwrap();
            assert_eq!(sources.records.len(), 4);
        }

        let loaded = Sources::load(&state).unwrap();
        assert_eq!(loaded.records.len(), sources.records.len());
        loaded.validate(&root, &state).unwrap();
        loaded.restore(&root, &state).unwrap();
        assert_eq!(
            std::fs::read(temp.path().join("src/ui/Foo.tsx")).unwrap(),
            b"orig"
        );
        assert!(!temp.path().join("src/ui/\u{0131}.tsx").exists());
        assert!(!temp.path().join("src/ui/I.tsx").exists());
        if cfg!(target_os = "macos") {
            assert_eq!(
                std::fs::read(temp.path().join("src/ui/\u{1E9E}.tsx")).unwrap(),
                b"orig-sz"
            );
        }
    }
}
