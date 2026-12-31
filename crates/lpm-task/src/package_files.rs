//! The files a task depends on when it declares no `inputs`: every file of
//! its package that Git doesn't ignore, except what the package's tasks write.

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use lpm_common::LpmError;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::git_index::TrackedFiles;
use crate::watch::OutputGlobs;

/// What a task's cache key covers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskInputs {
    pub globs: Vec<String>,
    /// Adds the files of the package that Git doesn't ignore, leaving out
    /// those these output globs match.
    pub package_files_except: Option<Vec<String>>,
    /// When `package_files_except` is set, walk all package files including
    /// gitignored ones (used for scriptless upstream source packages).
    pub include_gitignored_package_files: bool,
    /// Adds the `.env` files at the package root, and with the package's
    /// files the ones beside them, which Git usually ignores and build tools
    /// read themselves.
    pub dotenv_files: bool,
    /// Other files that decide the variables of the task's tools, relative to
    /// the package. They can be outside it, and needn't exist. They may hold
    /// secrets under any name, so no digest of them is kept on disk.
    pub env_files: Vec<PathBuf>,
}

impl From<&[String]> for TaskInputs {
    fn from(globs: &[String]) -> Self {
        Self {
            globs: globs.to_vec(),
            package_files_except: None,
            include_gitignored_package_files: false,
            dotenv_files: false,
            env_files: Vec::new(),
        }
    }
}

/// Whether nothing under a directory of this name is ever a task input.
pub(crate) fn is_state_directory(name: &std::ffi::OsStr) -> bool {
    name == ".git" || name == "node_modules" || name == ".lpm"
}

/// Files tools and editors leave behind, which no task reads as source and
/// projects without a matching `.gitignore` would otherwise key on.
pub(crate) fn is_tool_residue(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes == b".DS_Store"
        || bytes == b"Thumbs.db"
        || bytes.ends_with(b".tsbuildinfo")
        || bytes.ends_with(b".swp")
        || bytes.ends_with(b"~")
}

const SOURCE_FOLDERS: &[&str] = &["app", "bin", "components", "lib", "pages", "scripts", "src"];
const ROOT_SCRIPTS: &[&str] = &["js", "cjs", "mjs", "ts", "tsx", "jsx"];

/// Folders that hold a package's source, and the files beside them that
/// configure its tools. Code generated into them is part of what a task reads,
/// though projects often have Git ignore it.
pub fn holds_source(relative: &Path) -> bool {
    let mut parts = relative.iter();
    let Some(first) = parts.next().and_then(|part| part.to_str()) else {
        return false;
    };
    if SOURCE_FOLDERS.contains(&first) {
        return true;
    }
    parts.next().is_none()
        && (first
            .rsplit_once('.')
            .is_some_and(|(_, extension)| ROOT_SCRIPTS.contains(&extension))
            || (first.starts_with("tsconfig") && first.ends_with(".json")))
}

/// Whether an output glob can match files [`holds_source`] is about.
pub fn may_match_source(glob: &str) -> bool {
    let glob = glob.strip_prefix('!').unwrap_or(glob);
    let glob = glob.strip_prefix("./").unwrap_or(glob);
    let first = glob.split('/').next().unwrap_or(glob);
    first.contains(['*', '?', '[', '{']) || holds_source(Path::new(glob))
}

fn is_source_folder_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|first| SOURCE_FOLDERS.contains(&first))
}

fn is_root_source_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|first| {
        SOURCE_FOLDERS.contains(&first)
            || first
                .rsplit_once('.')
                .is_some_and(|(_, extension)| ROOT_SCRIPTS.contains(&extension))
            || (first.starts_with("tsconfig") && first.ends_with(".json"))
    })
}

fn global_gitignore() -> Arc<Gitignore> {
    #[cfg(not(test))]
    {
        static GLOBAL: OnceLock<Arc<Gitignore>> = OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(|| Arc::new(Gitignore::global().0)))
    }
    #[cfg(test)]
    {
        Arc::new(Gitignore::global().0)
    }
}

/// Finds the repository containing `root` and `root`'s path within it.
fn find_repository(root: &Path) -> Option<(PathBuf, PathBuf)> {
    for directory in root.ancestors() {
        if directory.join(".git").exists() {
            return root
                .strip_prefix(directory)
                .ok()
                .map(|package| (directory.to_path_buf(), package.to_path_buf()));
        }
    }
    None
}

/// Whether any of `dotenv` is untracked by Git in the repository containing
/// `root` (without loading any gitignore rules).
pub fn has_private_dotenv_files(root: &Path, dotenv: &[PathBuf]) -> bool {
    if dotenv.is_empty() {
        return false;
    }
    let Some((repo_root, package)) = find_repository(root) else {
        return true;
    };
    let Some(tracked) = TrackedFiles::of(&repo_root) else {
        return true;
    };
    !dotenv.iter().all(|relative| {
        in_repository(&package, relative).is_some_and(|path| tracked.has_contents_of(&path))
    })
}

/// Where `relative`, a path from `package` that may leave it, is in the
/// repository.
fn in_repository(package: &Path, relative: &Path) -> Option<PathBuf> {
    let mut path = package.to_path_buf();
    for part in relative.components() {
        match part {
            std::path::Component::Normal(name) => path.push(name),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir if path.pop() => {}
            _ => return None,
        }
    }
    Some(path)
}

/// Outer ignore rules (above the package, `info/exclude`, and global excludes)
/// plus the lazily loaded repository index. Shared read-only across walk workers.
struct OuterIgnore {
    root: PathBuf,
    outer: Vec<Arc<Gitignore>>,
    repository: Option<(PathBuf, PathBuf)>,
    tracked: OnceLock<Option<Arc<TrackedFiles>>>,
}

impl OuterIgnore {
    fn load(root: &Path) -> Self {
        let mut ignore = Self {
            root: root.to_path_buf(),
            outer: Vec::new(),
            repository: None,
            tracked: OnceLock::new(),
        };
        let mut above = Vec::new();
        for directory in root.ancestors() {
            if directory != root
                && let Some(rules) = read_rules(directory, ".gitignore")
            {
                above.push(Arc::new(rules));
            }
            if directory.join(".git").exists() {
                ignore.repository = root
                    .strip_prefix(directory)
                    .ok()
                    .map(|package| (directory.to_path_buf(), package.to_path_buf()));
                ignore.outer = above;
                if let Some(rules) = crate::git_index::exclude_file(directory)
                    .and_then(|file| read_rules_file(directory, file))
                {
                    ignore.outer.push(Arc::new(rules));
                }
                break;
            }
        }
        // A package kept in a folder its repository ignores, such as a scratch
        // checkout, still builds from its own files.
        if ignore.matches_outer(&root.join("package.json"), false) {
            ignore.outer.clear();
        }
        let global = global_gitignore();
        if !global.is_empty() {
            ignore.outer.push(global);
        }
        ignore
    }

    fn matches_outer(&self, path: &Path, is_directory: bool) -> bool {
        self.outer
            .iter()
            .find_map(|rules| decided(rules.matched(path, is_directory)))
            .unwrap_or(false)
    }

    fn tracks(&self, relative: &Path) -> bool {
        self.repository_index()
            .is_some_and(|(package, tracked)| tracked.contains(&package.join(relative)))
    }

    fn has_contents_of(&self, relative: &Path) -> bool {
        self.repository_index()
            .is_some_and(|(package, tracked)| tracked.has_contents_of(&package.join(relative)))
    }

    fn repository_index(&self) -> Option<(&Path, &TrackedFiles)> {
        let (root, package) = self.repository.as_ref()?;
        let tracked = self
            .tracked
            .get_or_init(|| TrackedFiles::of(root))
            .as_ref()?;
        Some((package, tracked))
    }
}

/// Git's ignore rules for the files of one package (used by the file watcher,
/// which checks arbitrary event paths outside a tree walk).
pub(crate) struct PackageIgnore {
    inner: OuterIgnore,
    directories: Mutex<HashMap<PathBuf, Option<Arc<Gitignore>>>>,
}

impl PackageIgnore {
    /// Reads the rules that apply to the package at the canonical `root`.
    pub(crate) fn load(root: &Path) -> Self {
        Self {
            inner: OuterIgnore::load(root),
            directories: Mutex::new(HashMap::new()),
        }
    }

    /// Whether Git ignores `relative`, a path below the package whose parent
    /// directories Git doesn't ignore, and nothing suggests a task reads it.
    pub(crate) fn ignores(&self, relative: &Path, is_directory: bool) -> bool {
        if holds_source(relative) {
            return false;
        }
        let path = self.inner.root.join(relative);
        relative
            .ancestors()
            .skip(1)
            .find_map(|directory| {
                self.directory_rules(directory)
                    .and_then(|rules| decided(rules.matched(&path, is_directory)))
            })
            .unwrap_or_else(|| self.inner.matches_outer(&path, is_directory))
    }

    pub(crate) fn tracks(&self, relative: &Path) -> bool {
        self.inner.tracks(relative)
    }

    /// Whether Git ignores `relative` or a directory it is in.
    pub(crate) fn ignores_path_or_parent(&self, relative: &Path, is_directory: bool) -> bool {
        self.rules_ignore_path_or_parent(relative, is_directory) && !self.tracks(relative)
    }

    fn rules_ignore_path_or_parent(&self, relative: &Path, is_directory: bool) -> bool {
        if holds_source(relative) {
            return false;
        }
        if relative.as_os_str().is_empty() {
            return self.ignores(relative, is_directory);
        }
        let mut stack: Vec<Arc<Gitignore>> = Vec::new();
        if let Some(rules) = self.directory_rules(Path::new("")) {
            stack.push(rules);
        }
        let mut dir_rel = PathBuf::with_capacity(relative.as_os_str().len());
        let mut full_path = self.inner.root.clone();
        let mut parts = relative.iter().peekable();
        while let Some(part) = parts.next() {
            let is_last = parts.peek().is_none();
            let entry_is_dir = if is_last { is_directory } else { true };
            dir_rel.push(part);
            full_path.push(part);
            let ignored = stack
                .iter()
                .rev()
                .find_map(|rules| decided(rules.matched(&full_path, entry_is_dir)))
                .unwrap_or_else(|| self.inner.matches_outer(&full_path, entry_is_dir));
            if ignored {
                return true;
            }
            if !is_last && let Some(rules) = self.directory_rules(&dir_rel) {
                stack.push(rules);
            }
        }
        false
    }

    fn directory_rules(&self, relative: &Path) -> Option<Arc<Gitignore>> {
        let mut directories = self
            .directories
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(rules) = directories.get(relative) {
            return rules.clone();
        }
        let rules = read_rules(&self.inner.root.join(relative), ".gitignore").map(Arc::new);
        directories.insert(relative.to_path_buf(), rules.clone());
        rules
    }
}

fn decided<T>(matched: Match<T>) -> Option<bool> {
    match matched {
        Match::None => None,
        Match::Ignore(_) => Some(true),
        Match::Whitelist(_) => Some(false),
    }
}

/// The rules in `directory/name`, which match paths below `directory`. Git
/// skips a pattern it can't parse, and so does this.
fn read_rules(directory: &Path, name: &str) -> Option<Gitignore> {
    read_rules_file(directory, directory.join(name))
}

/// The rules `file` has for what is in `directory`.
fn read_rules_file(directory: &Path, file: PathBuf) -> Option<Gitignore> {
    if !file.is_file() {
        return None;
    }
    let mut builder = GitignoreBuilder::new(directory);
    let _ = builder.add(file);
    builder.build().ok().filter(|rules| !rules.is_empty())
}

#[cfg(target_os = "macos")]
pub(crate) use macos_bulk::BulkStat;

#[cfg(target_os = "macos")]
mod macos_bulk {
    use std::ffi::{OsString, c_int, c_uint, c_void};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStringExt as _;

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_DEVID: u32 = 0x0000_0002;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
    const ATTR_CMN_CHGTIME: u32 = 0x0000_0800;
    const ATTR_CMN_ACCESSMASK: u32 = 0x0002_0000;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

    const REQUIRED_COMMON: u32 = ATTR_CMN_NAME
        | ATTR_CMN_DEVID
        | ATTR_CMN_OBJTYPE
        | ATTR_CMN_MODTIME
        | ATTR_CMN_CHGTIME
        | ATTR_CMN_ACCESSMASK
        | ATTR_CMN_FILEID;

    const VREG: u32 = 1;
    const VDIR: u32 = 2;
    const VBLK: u32 = 3;
    const VCHR: u32 = 4;
    const VLNK: u32 = 5;
    const VSOCK: u32 = 6;
    const VFIFO: u32 = 7;

    const S_IFIFO: u32 = 0o010000;
    const S_IFCHR: u32 = 0o020000;
    const S_IFDIR: u32 = 0o040000;
    const S_IFBLK: u32 = 0o060000;
    const S_IFREG: u32 = 0o100000;
    const S_IFLNK: u32 = 0o120000;
    const S_IFSOCK: u32 = 0o140000;

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    unsafe extern "C" {
        fn getattrlistbulk(
            dirfd: c_int,
            attrlist: *mut AttrList,
            attrbuf: *mut c_void,
            bufsize: usize,
            options: u64,
        ) -> c_int;
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct BulkStat {
        pub(crate) dev: i32,
        pub(crate) ino: u64,
        pub(crate) mode: u32,
        pub(crate) size: u64,
        pub(crate) mtime_sec: i64,
        pub(crate) mtime_nsec: i64,
        pub(crate) ctime_sec: i64,
        pub(crate) ctime_nsec: i64,
        pub(crate) is_dir: bool,
        pub(crate) is_file: bool,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum BulkEntryKind {
        File,
        Dir,
        Symlink,
        Other,
    }

    pub(crate) struct BulkDirEntry {
        pub(crate) name: OsString,
        pub(crate) kind: BulkEntryKind,
        pub(crate) stat: Option<BulkStat>,
    }

    fn objtype_to_ifmt(obj_type: u32) -> Option<u32> {
        match obj_type {
            VREG => Some(S_IFREG),
            VDIR => Some(S_IFDIR),
            VLNK => Some(S_IFLNK),
            VBLK => Some(S_IFBLK),
            VCHR => Some(S_IFCHR),
            VFIFO => Some(S_IFIFO),
            VSOCK => Some(S_IFSOCK),
            _ => None,
        }
    }

    #[inline]
    fn read_u32(buf: &[u8], pos: &mut usize, end: usize) -> Option<u32> {
        let next = (*pos).checked_add(4)?;
        if next > end {
            return None;
        }
        let val = u32::from_ne_bytes(buf[*pos..next].try_into().ok()?);
        *pos = next;
        Some(val)
    }

    #[inline]
    fn read_i32(buf: &[u8], pos: &mut usize, end: usize) -> Option<i32> {
        let next = (*pos).checked_add(4)?;
        if next > end {
            return None;
        }
        let val = i32::from_ne_bytes(buf[*pos..next].try_into().ok()?);
        *pos = next;
        Some(val)
    }

    #[inline]
    fn read_u64(buf: &[u8], pos: &mut usize, end: usize) -> Option<u64> {
        let next = (*pos).checked_add(8)?;
        if next > end {
            return None;
        }
        let val = u64::from_ne_bytes(buf[*pos..next].try_into().ok()?);
        *pos = next;
        Some(val)
    }

    #[inline]
    fn read_i64(buf: &[u8], pos: &mut usize, end: usize) -> Option<i64> {
        let next = (*pos).checked_add(8)?;
        if next > end {
            return None;
        }
        let val = i64::from_ne_bytes(buf[*pos..next].try_into().ok()?);
        *pos = next;
        Some(val)
    }

    /// Reads every entry of `dir_fd` along with its `stat`-equivalent metadata
    /// using macOS `getattrlistbulk(2)`. Returns `Ok(None)` when the underlying
    /// filesystem does not support all requested attributes so callers can fall
    /// back to `std::fs::read_dir`.
    pub(crate) fn read_directory_bulk(
        dir_fd: rustix::fd::BorrowedFd<'_>,
    ) -> std::io::Result<Option<Vec<BulkDirEntry>>> {
        let mut attrlist = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS | REQUIRED_COMMON,
            volattr: 0,
            dirattr: 0,
            fileattr: ATTR_FILE_DATALENGTH,
            forkattr: 0,
        };
        let mut buf = [0u8; 32 * 1024];
        let mut out = Vec::new();
        loop {
            // SAFETY: `dir_fd` is an open directory, and the kernel reads one
            // `AttrList` and writes at most `buf.len()` bytes to `buf`.
            let count = unsafe {
                getattrlistbulk(
                    dir_fd.as_raw_fd(),
                    &mut attrlist,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len(),
                    0,
                )
            };
            if count < 0 {
                let err = std::io::Error::last_os_error();
                let raw = err.raw_os_error().unwrap_or(0);
                // ENOTSUP (45), EINVAL (22), EOPNOTSUPP (102) on non-APFS mounts
                if raw == 45 || raw == 22 || raw == 102 {
                    return Ok(None);
                }
                return Err(err);
            }
            if count == 0 {
                return Ok(Some(out));
            }
            let mut offset = 0usize;
            for _ in 0..(count as c_uint) {
                let Some(entry_len_u32) = read_u32(&buf, &mut offset, buf.len()) else {
                    return Ok(None);
                };
                let entry_len = entry_len_u32 as usize;
                let entry_start = offset - 4;
                let Some(entry_end) = entry_start.checked_add(entry_len) else {
                    return Ok(None);
                };
                if entry_len < 24 || entry_end > buf.len() {
                    return Ok(None);
                }
                let mut cur = offset;
                let Some(ret_common) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(_ret_vol) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(_ret_dir) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(ret_file) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(_ret_fork) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                if (ret_common & REQUIRED_COMMON) != REQUIRED_COMMON {
                    return Ok(None);
                }

                let name_ref_start = cur;
                let Some(name_offset) = read_i32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(name_length) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                if name_offset < 0 {
                    return Ok(None);
                }
                let Some(name_start) = name_ref_start.checked_add(name_offset as usize) else {
                    return Ok(None);
                };
                let Some(name_end) = name_start.checked_add(name_length as usize) else {
                    return Ok(None);
                };
                if name_end > entry_end {
                    return Ok(None);
                }
                let mut name_bytes = &buf[name_start..name_end];
                if name_bytes.last() == Some(&0) {
                    name_bytes = &name_bytes[..name_bytes.len() - 1];
                }
                if name_bytes.is_empty() || name_bytes == b"." || name_bytes == b".." {
                    offset = entry_end;
                    continue;
                }

                let Some(dev) = read_i32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(obj_type) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(mtime_sec) = read_i64(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(mtime_nsec) = read_i64(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(ctime_sec) = read_i64(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(ctime_nsec) = read_i64(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(accessmask) = read_u32(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };
                let Some(ino) = read_u64(&buf, &mut cur, entry_end) else {
                    return Ok(None);
                };

                let datalength = if (ret_file & ATTR_FILE_DATALENGTH) != 0 {
                    let Some(len) = read_i64(&buf, &mut cur, entry_end) else {
                        return Ok(None);
                    };
                    Some(len)
                } else {
                    None
                };

                let kind = match obj_type {
                    VREG => BulkEntryKind::File,
                    VDIR => BulkEntryKind::Dir,
                    VLNK => BulkEntryKind::Symlink,
                    _ => BulkEntryKind::Other,
                };
                let stat = match (kind, objtype_to_ifmt(obj_type)) {
                    (BulkEntryKind::File, Some(ifmt)) => datalength.and_then(|len| {
                        u64::try_from(len).ok().map(|size| BulkStat {
                            dev,
                            ino,
                            mode: (accessmask & 0o7777) | ifmt,
                            size,
                            mtime_sec,
                            mtime_nsec,
                            ctime_sec,
                            ctime_nsec,
                            is_dir: false,
                            is_file: true,
                        })
                    }),
                    (BulkEntryKind::Dir, Some(ifmt)) => Some(BulkStat {
                        dev,
                        ino,
                        mode: (accessmask & 0o7777) | ifmt,
                        size: 0,
                        mtime_sec,
                        mtime_nsec,
                        ctime_sec,
                        ctime_nsec,
                        is_dir: true,
                        is_file: false,
                    }),
                    _ => None,
                };

                out.push(BulkDirEntry {
                    name: OsString::from_vec(name_bytes.to_vec()),
                    kind,
                    stat,
                });
                offset = entry_end;
            }
        }
    }
}

/// What a walk of a package's files found.
#[derive(Default)]
pub(crate) struct PackageFiles {
    /// Files, relative to the package.
    pub(crate) files: Vec<PathBuf>,
    /// Links, with where each points.
    pub(crate) links: Vec<(PathBuf, PathBuf)>,
    /// Files a link of the package reaches that aren't in `files`: they are
    /// outside the package, or Git ignores them where they are. With the path
    /// the package knows each by.
    pub(crate) behind_links: Vec<(PathBuf, PathBuf)>,
    /// Files dotenv tools read, whether or not Git ignores them, since it
    /// usually does.
    pub(crate) dotenv: Vec<PathBuf>,
    /// Whether Git lacks the contents of any file in `dotenv`.
    pub(crate) has_private_dotenv_files: bool,
    #[cfg(target_os = "macos")]
    pub(crate) pre_statted: Vec<(PathBuf, BulkStat)>,
    #[cfg(target_os = "macos")]
    pub(crate) behind_link_stats: Vec<(PathBuf, BulkStat)>,
}

/// The files of the package at the canonical `root` that Git doesn't ignore
/// and `outputs` don't match.
pub(crate) fn package_files(root: &Path, outputs: &[String]) -> Result<PackageFiles, LpmError> {
    Walk {
        root,
        outputs: OutputGlobs::new_expanding_bare_dirs_in(root, outputs).map_err(LpmError::Task)?,
        enters_other_packages: true,
        respect_gitignore: true,
        ignore: OuterIgnore::load(root),
        found: PackageFiles::default(),
        linked_directories: Vec::new(),
    }
    .run()
}

/// Every file of the package at the canonical `root` (including gitignored
/// files, excluding state directories and tool residue), handling external
/// symlinks and broken symlinks identically to [`package_files`].
pub(crate) fn package_source_files(root: &Path) -> Result<PackageFiles, LpmError> {
    Walk {
        root,
        outputs: OutputGlobs::new(&[]).map_err(LpmError::Task)?,
        enters_other_packages: true,
        respect_gitignore: false,
        ignore: OuterIgnore::load(root),
        found: PackageFiles::default(),
        linked_directories: Vec::new(),
    }
    .run()
}

/// The files of the package in `root` that Git tracks or doesn't ignore,
/// relative to it and without those below its links. Nested packages are left
/// out.
pub fn own_files(root: &Path) -> Result<Vec<PathBuf>, LpmError> {
    let root = root
        .canonicalize()
        .map_err(|error| unreadable(root, &error))?;
    let walk = Walk {
        root: &root,
        outputs: OutputGlobs::new(&[]).map_err(LpmError::Task)?,
        enters_other_packages: false,
        respect_gitignore: true,
        ignore: OuterIgnore::load(&root),
        found: PackageFiles::default(),
        linked_directories: Vec::new(),
    };
    let walked = walk.visit()?;
    let mut files = walked.files;
    files.extend(walked.dotenv);
    let mut is_other_package: HashMap<PathBuf, bool> = HashMap::new();
    for tracked in walk.tracked_among(&walked.ignored) {
        let is_in_other_package = tracked
            .ancestors()
            .skip(1)
            .filter(|folder| !folder.as_os_str().is_empty())
            .any(|folder| {
                *is_other_package
                    .entry(folder.to_path_buf())
                    .or_insert_with(|| {
                        let manifest = root.join(folder).join("package.json");
                        manifest.is_file() && names_a_package(&manifest)
                    })
            });
        if !is_in_other_package
            && std::fs::symlink_metadata(root.join(&tracked)).is_ok_and(|found| found.is_file())
        {
            files.push(tracked);
        }
    }
    Ok(files)
}

/// Whether a manifest is a package's own. One without a name only sets how the
/// files beside it load, such as their module type.
fn names_a_package(manifest: &Path) -> bool {
    lpm_common::read_file_capped(manifest, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).map_or(
        true,
        |content| {
            serde_json::from_slice::<serde_json::Value>(lpm_common::strip_utf8_bom_bytes(&content))
                .map_or(true, |manifest| manifest.get("name").is_some())
        },
    )
}

/// Beyond this many files behind its links, listing and hashing them on every
/// run costs more than most tasks.
const MAX_FILES_BEHIND_LINKS: usize = 5_000;

/// A shallow directory with at least this many subdirectories is walked on
/// several threads, and a small package on one.
const PARALLEL_WALK_DIR_THRESHOLD: usize = 4;

struct Walk<'a> {
    root: &'a Path,
    outputs: OutputGlobs,
    enters_other_packages: bool,
    respect_gitignore: bool,
    ignore: OuterIgnore,
    found: PackageFiles,
    /// Links to a directory, with where each leads.
    linked_directories: Vec<(PathBuf, PathBuf)>,
}

#[derive(Default)]
struct WalkChunk {
    files: Vec<PathBuf>,
    symlinks: Vec<PathBuf>,
    dotenv: Vec<PathBuf>,
    ignored: Vec<PathBuf>,
    #[cfg(target_os = "macos")]
    pre_statted: Vec<(PathBuf, BulkStat)>,
}

impl WalkChunk {
    fn entries(&self) -> usize {
        self.files.len() + self.symlinks.len() + self.dotenv.len() + self.ignored.len()
    }

    fn extend(&mut self, other: Self) {
        self.files.extend(other.files);
        self.symlinks.extend(other.symlinks);
        self.dotenv.extend(other.dotenv);
        self.ignored.extend(other.ignored);
        #[cfg(target_os = "macos")]
        self.pre_statted.extend(other.pre_statted);
    }
}

impl Walk<'_> {
    /// Whether a folder below the root holds a package the walk stays out of.
    fn stays_out_of(&self, folder: &Path, depth: usize, has_manifest: bool) -> bool {
        !self.enters_other_packages
            && depth > 0
            && has_manifest
            && names_a_package(&folder.join("package.json"))
    }

    fn visit(&self) -> Result<WalkChunk, LpmError> {
        let mut full_path = self.root.to_path_buf();
        let mut relative = PathBuf::new();
        let mut local_rules = Vec::new();
        let mut chunk = WalkChunk::default();
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsFd as _;
            let root_fd = rustix::fs::openat(
                rustix::fs::CWD,
                self.root,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| {
                unreadable(
                    self.root,
                    &std::io::Error::from_raw_os_error(errno.raw_os_error()),
                )
            })?;
            self.visit_directory_macos(
                Some(root_fd.as_fd()),
                &mut full_path,
                &mut relative,
                0,
                false,
                &mut local_rules,
                &mut chunk,
            )?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.visit_directory(
                &mut full_path,
                &mut relative,
                0,
                false,
                &mut local_rules,
                &mut chunk,
            )?;
        }
        Ok(chunk)
    }

    /// What Git tracks of the files and folders its rules ignore.
    fn tracked_among(&self, ignored: &[PathBuf]) -> Vec<PathBuf> {
        if ignored.is_empty() {
            return Vec::new();
        }
        let Some((package, tracked)) = self.ignore.repository_index() else {
            return Vec::new();
        };
        ignored
            .iter()
            .flat_map(|relative| tracked.at_or_below(&package.join(relative)))
            .filter_map(|path| Some(path.strip_prefix(package).ok()?.to_path_buf()))
            .collect()
    }

    fn run(mut self) -> Result<PackageFiles, LpmError> {
        let chunk = self.visit()?;
        #[cfg(target_os = "macos")]
        {
            self.found.pre_statted = chunk.pre_statted;
        }
        self.found.files = chunk.files;
        self.found.dotenv = chunk.dotenv;
        for link in chunk.symlinks {
            self.follow_link(link)?;
        }
        for tracked in self.tracked_among(&chunk.ignored) {
            self.add_tracked(tracked)?;
        }
        self.follow_linked_directories()?;
        self.found.has_private_dotenv_files = !self.found.dotenv.is_empty()
            && !self
                .found
                .dotenv
                .iter()
                .all(|relative| self.ignore.has_contents_of(relative));
        Ok(self.found)
    }

    #[cfg(target_os = "macos")]
    #[allow(clippy::too_many_arguments)]
    fn visit_directory_macos(
        &self,
        dir_fd: Option<rustix::fd::BorrowedFd<'_>>,
        full_path: &mut PathBuf,
        relative: &mut PathBuf,
        depth: usize,
        in_source_folder: bool,
        local_rules: &mut Vec<Arc<Gitignore>>,
        chunk: &mut WalkChunk,
    ) -> Result<(), LpmError> {
        use std::os::fd::AsFd as _;

        let bulk_entries = match dir_fd {
            Some(fd) => macos_bulk::read_directory_bulk(fd)
                .map_err(|error| unreadable(full_path, &error))?,
            None => None,
        };
        let Some(entries) = bulk_entries else {
            return self.visit_directory(
                full_path,
                relative,
                depth,
                in_source_folder,
                local_rules,
                chunk,
            );
        };
        let has_manifest = entries.iter().any(|entry| entry.name == "package.json");
        if self.stays_out_of(full_path, depth, has_manifest) {
            return Ok(());
        }
        let has_gitignore = entries.iter().any(|entry| entry.name == ".gitignore");
        let pushed_rules = if self.respect_gitignore
            && !in_source_folder
            && has_gitignore
            && let Some(rules) = read_rules(full_path, ".gitignore")
        {
            local_rules.push(Arc::new(rules));
            true
        } else {
            false
        };

        let at_root = depth == 0;
        let mut subdirs: Vec<(std::ffi::OsString, bool)> = Vec::new();
        for entry in entries {
            let name = entry.name;
            let is_dir = entry.kind == macos_bulk::BulkEntryKind::Dir;
            relative.push(&name);
            if self.never_an_input(&name, relative, is_dir, at_root) {
                relative.pop();
                continue;
            }
            full_path.push(&name);
            if is_dotenv_name(&name)
                && (entry.kind == macos_bulk::BulkEntryKind::File
                    || (entry.kind == macos_bulk::BulkEntryKind::Symlink && full_path.is_file()))
            {
                chunk.dotenv.push(relative.clone());
            } else {
                let entry_holds_source = if at_root {
                    is_root_source_name(&name)
                } else {
                    in_source_folder
                };
                if !entry_holds_source && self.is_ignored(full_path, is_dir, local_rules) {
                    chunk.ignored.push(relative.clone());
                } else if is_dir {
                    let child_in_source = if at_root {
                        is_source_folder_name(&name)
                    } else {
                        in_source_folder
                    };
                    if let Some(stat) = entry.stat {
                        chunk.pre_statted.push((relative.clone(), stat));
                    }
                    subdirs.push((name, child_in_source));
                } else if entry.kind == macos_bulk::BulkEntryKind::Symlink {
                    chunk.symlinks.push(relative.clone());
                } else if entry.kind == macos_bulk::BulkEntryKind::File {
                    let rel = relative.clone();
                    if let Some(stat) = entry.stat {
                        chunk.pre_statted.push((rel.clone(), stat));
                    }
                    chunk.files.push(rel);
                }
            }
            full_path.pop();
            relative.pop();
        }

        let parent_fd = dir_fd.expect("bulk entries came from an open directory fd");
        let open_child = |name: &std::ffi::OsStr, child_full: &Path| {
            rustix::fs::openat(
                parent_fd,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| {
                unreadable(
                    child_full,
                    &std::io::Error::from_raw_os_error(errno.raw_os_error()),
                )
            })
        };

        if depth <= 1 && subdirs.len() >= PARALLEL_WALK_DIR_THRESHOLD {
            let base_full = full_path.as_path();
            let base_rel = relative.as_path();
            let rules_slice: &[Arc<Gitignore>] = local_rules.as_slice();
            let sub_chunks = lpm_common::file_pool::map_folders(
                subdirs,
                |(name, child_in_source)| -> Result<WalkChunk, LpmError> {
                    let mut child_full = base_full.join(&name);
                    let mut child_rel = base_rel.join(&name);
                    let child_fd = open_child(&name, &child_full)?;
                    let mut child_rules = rules_slice.to_vec();
                    let mut sub_chunk = WalkChunk::default();
                    self.visit_directory_macos(
                        Some(child_fd.as_fd()),
                        &mut child_full,
                        &mut child_rel,
                        depth + 1,
                        child_in_source,
                        &mut child_rules,
                        &mut sub_chunk,
                    )?;
                    Ok(sub_chunk)
                },
                |chunk| lpm_common::file_pool::time_to_list(chunk.entries()),
            )?;
            for sub_chunk in sub_chunks {
                chunk.extend(sub_chunk);
            }
        } else {
            for (name, child_in_source) in subdirs {
                full_path.push(&name);
                relative.push(&name);
                let child_fd = open_child(&name, full_path)?;
                self.visit_directory_macos(
                    Some(child_fd.as_fd()),
                    full_path,
                    relative,
                    depth + 1,
                    child_in_source,
                    local_rules,
                    chunk,
                )?;
                full_path.pop();
                relative.pop();
            }
        }

        if pushed_rules {
            local_rules.pop();
        }
        Ok(())
    }

    fn visit_directory(
        &self,
        full_path: &mut PathBuf,
        relative: &mut PathBuf,
        depth: usize,
        in_source_folder: bool,
        local_rules: &mut Vec<Arc<Gitignore>>,
        chunk: &mut WalkChunk,
    ) -> Result<(), LpmError> {
        let read_dir =
            std::fs::read_dir(&*full_path).map_err(|error| unreadable(full_path, &error))?;
        let mut entries = Vec::new();
        let mut has_gitignore = false;
        let mut has_manifest = false;
        for entry in read_dir {
            let entry = entry.map_err(|error| unreadable(full_path, &error))?;
            let name = entry.file_name();
            let kind = entry
                .file_type()
                .map_err(|error| unreadable(&entry.path(), &error))?;
            has_gitignore |= name == ".gitignore";
            has_manifest |= name == "package.json";
            entries.push((name, kind));
        }
        if self.stays_out_of(full_path, depth, has_manifest) {
            return Ok(());
        }

        let pushed_rules = if self.respect_gitignore
            && !in_source_folder
            && has_gitignore
            && let Some(rules) = read_rules(full_path, ".gitignore")
        {
            local_rules.push(Arc::new(rules));
            true
        } else {
            false
        };

        let at_root = depth == 0;
        let mut subdirs: Vec<(std::ffi::OsString, bool)> = Vec::new();
        for (name, kind) in entries {
            let is_dir = kind.is_dir();
            relative.push(&name);
            if self.never_an_input(&name, relative, is_dir, at_root) {
                relative.pop();
                continue;
            }
            full_path.push(&name);
            if is_dotenv_name(&name)
                && (kind.is_file() || (kind.is_symlink() && full_path.is_file()))
            {
                chunk.dotenv.push(relative.clone());
            } else {
                let entry_holds_source = if at_root {
                    is_root_source_name(&name)
                } else {
                    in_source_folder
                };
                if !entry_holds_source && self.is_ignored(full_path, is_dir, local_rules) {
                    chunk.ignored.push(relative.clone());
                } else if is_dir {
                    let child_in_source = if at_root {
                        is_source_folder_name(&name)
                    } else {
                        in_source_folder
                    };
                    subdirs.push((name, child_in_source));
                } else if kind.is_symlink() {
                    chunk.symlinks.push(relative.clone());
                } else if kind.is_file() {
                    chunk.files.push(relative.clone());
                }
            }
            full_path.pop();
            relative.pop();
        }

        if depth <= 1 && subdirs.len() >= PARALLEL_WALK_DIR_THRESHOLD {
            let base_full = full_path.as_path();
            let base_rel = relative.as_path();
            let rules_slice: &[Arc<Gitignore>] = local_rules.as_slice();
            let sub_chunks = lpm_common::file_pool::map_folders(
                subdirs,
                |(name, child_in_source)| -> Result<WalkChunk, LpmError> {
                    let mut child_full = base_full.join(&name);
                    let mut child_rel = base_rel.join(&name);
                    let mut child_rules = rules_slice.to_vec();
                    let mut sub_chunk = WalkChunk::default();
                    self.visit_directory(
                        &mut child_full,
                        &mut child_rel,
                        depth + 1,
                        child_in_source,
                        &mut child_rules,
                        &mut sub_chunk,
                    )?;
                    Ok(sub_chunk)
                },
                |chunk| lpm_common::file_pool::time_to_list(chunk.entries()),
            )?;
            for sub_chunk in sub_chunks {
                chunk.extend(sub_chunk);
            }
        } else {
            for (name, child_in_source) in subdirs {
                full_path.push(&name);
                relative.push(&name);
                self.visit_directory(
                    full_path,
                    relative,
                    depth + 1,
                    child_in_source,
                    local_rules,
                    chunk,
                )?;
                full_path.pop();
                relative.pop();
            }
        }

        if pushed_rules {
            local_rules.pop();
        }
        Ok(())
    }

    fn is_ignored(
        &self,
        full_path: &Path,
        is_directory: bool,
        local_rules: &[Arc<Gitignore>],
    ) -> bool {
        if !self.respect_gitignore {
            return false;
        }
        local_rules
            .iter()
            .rev()
            .find_map(|rules| decided(rules.matched(full_path, is_directory)))
            .unwrap_or_else(|| self.ignore.matches_outer(full_path, is_directory))
    }

    fn never_an_input(
        &self,
        name: &std::ffi::OsStr,
        relative: &Path,
        is_directory: bool,
        at_root: bool,
    ) -> bool {
        is_state_directory(name)
            || is_tool_residue(name)
            || self
                .outputs
                .contains_at_depth(name, relative, is_directory, at_root)
    }

    fn add(&mut self, relative: PathBuf, kind: std::fs::FileType) -> Result<(), LpmError> {
        if kind.is_symlink() {
            return self.follow_link(relative);
        }
        if kind.is_file() {
            self.found.files.push(relative);
        }
        Ok(())
    }

    /// Adds a file Git tracks in a place its rules ignore, if it is there.
    fn add_tracked(&mut self, relative: PathBuf) -> Result<(), LpmError> {
        let mut place = PathBuf::new();
        for (index, part) in relative.iter().enumerate() {
            place.push(part);
            if self.never_an_input(part, &place, place != relative, index == 0) {
                return Ok(());
            }
        }
        match std::fs::symlink_metadata(self.root.join(&relative)) {
            Ok(metadata) => self.add(relative, metadata.file_type()),
            Err(_) => Ok(()),
        }
    }

    fn follow_link(&mut self, relative: PathBuf) -> Result<(), LpmError> {
        let path = self.root.join(&relative);
        let target = std::fs::read_link(&path).map_err(|error| unreadable(&path, &error))?;
        let resolved = match path.canonicalize() {
            Ok(resolved) => resolved,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.found.links.push((relative, target));
                return Ok(());
            }
            Err(error) => return Err(unreadable(&path, &error)),
        };
        let metadata =
            std::fs::metadata(&resolved).map_err(|error| unreadable(&resolved, &error))?;
        if metadata.is_file() && resolved.starts_with(self.root) {
            self.found.files.push(relative);
            return Ok(());
        }
        self.found.links.push((relative.clone(), target));
        if metadata.is_file() {
            self.found.behind_links.push((relative, resolved));
        } else if metadata.is_dir() {
            self.linked_directories.push((relative, resolved));
        }
        Ok(())
    }

    fn follow_linked_directories(&mut self) -> Result<(), LpmError> {
        let mut links = std::mem::take(&mut self.linked_directories);
        if links.is_empty() {
            return Ok(());
        }
        links.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let known: HashSet<PathBuf> = self.found.files.iter().cloned().collect();
        for (shown, directory) in links {
            if directory != *self.root && self.root.starts_with(&directory) {
                return Err(LpmError::Task(format!(
                    "{} links to a folder the package is in",
                    shown.display()
                )));
            }
            self.collect_behind_link(&directory, shown, &known, &mut HashSet::new())?;
        }
        Ok(())
    }

    /// Collects the files below `directory`, which a link of the package
    /// reaches at `shown`, but for those the package has where they are.
    fn collect_behind_link(
        &mut self,
        directory: &Path,
        shown: PathBuf,
        known: &HashSet<PathBuf>,
        visited: &mut HashSet<PathBuf>,
    ) -> Result<(), LpmError> {
        if !visited.insert(directory.to_path_buf()) {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsFd as _;
            let dir_fd = rustix::fs::openat(
                rustix::fs::CWD,
                directory,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| {
                unreadable(
                    directory,
                    &std::io::Error::from_raw_os_error(errno.raw_os_error()),
                )
            })?;
            if let Some(mut bulk_entries) = macos_bulk::read_directory_bulk(dir_fd.as_fd())
                .map_err(|error| unreadable(directory, &error))?
            {
                bulk_entries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
                for entry in bulk_entries {
                    let name = entry.name;
                    if is_state_directory(&name) || is_tool_residue(&name) {
                        continue;
                    }
                    let shown = shown.join(&name);
                    let (resolved, is_directory, is_file, bulk_stat) =
                        if entry.kind == macos_bulk::BulkEntryKind::Symlink {
                            let path = directory.join(&name);
                            self.record_link(&shown, &path)?;
                            let resolved = match path.canonicalize() {
                                Ok(resolved) => resolved,
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                    continue;
                                }
                                Err(error) => return Err(unreadable(&path, &error)),
                            };
                            let metadata = match std::fs::metadata(&resolved) {
                                Ok(metadata) => metadata,
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                    continue;
                                }
                                Err(error) => return Err(unreadable(&resolved, &error)),
                            };
                            (resolved, metadata.is_dir(), metadata.is_file(), None)
                        } else {
                            (
                                directory.join(&name),
                                entry.kind == macos_bulk::BulkEntryKind::Dir,
                                entry.kind == macos_bulk::BulkEntryKind::File,
                                entry.stat,
                            )
                        };
                    if let Ok(relative) = resolved.strip_prefix(self.root)
                        && (known.contains(relative)
                            || is_state_directory(&name)
                            || is_tool_residue(&name)
                            || if is_directory {
                                self.outputs.contains_tree(relative)
                            } else {
                                self.outputs.contains(relative)
                            })
                    {
                        continue;
                    }
                    if is_directory {
                        self.collect_behind_link(&resolved, shown, known, visited)?;
                    } else if is_file {
                        if is_dotenv_name(&name) {
                            self.found.dotenv.push(shown);
                        } else {
                            if let Some(stat) = bulk_stat {
                                self.found.behind_link_stats.push((shown.clone(), stat));
                            }
                            self.found.behind_links.push((shown, resolved));
                        }
                        if self.found.behind_links.len() > MAX_FILES_BEHIND_LINKS {
                            return Err(LpmError::Task(format!(
                                "its links reach more than {MAX_FILES_BEHIND_LINKS} files"
                            )));
                        }
                    }
                }
                return Ok(());
            }
        }
        for (name, entry) in read_directory_sorted(directory)? {
            if is_state_directory(&name) || is_tool_residue(&name) {
                continue;
            }
            let kind = entry
                .file_type()
                .map_err(|error| unreadable(&entry.path(), &error))?;
            let shown = shown.join(&name);
            let (resolved, is_directory, is_file) =
                if kind.is_symlink() || (cfg!(windows) && kind.is_dir()) {
                    let path = entry.path();
                    if kind.is_symlink() {
                        self.record_link(&shown, &path)?;
                    }
                    let resolved = match path.canonicalize() {
                        Ok(resolved) => resolved,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(unreadable(&path, &error)),
                    };
                    let metadata = match std::fs::metadata(&resolved) {
                        Ok(metadata) => metadata,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(unreadable(&resolved, &error)),
                    };
                    (resolved, metadata.is_dir(), metadata.is_file())
                } else {
                    // `directory` is canonical and this entry is not a link, so
                    // `directory.join(&name)` is already canonical.
                    (directory.join(&name), kind.is_dir(), kind.is_file())
                };
            if let Ok(relative) = resolved.strip_prefix(self.root)
                && (known.contains(relative)
                    || is_state_directory(&name)
                    || is_tool_residue(&name)
                    || if is_directory {
                        self.outputs.contains_tree(relative)
                    } else {
                        self.outputs.contains(relative)
                    })
            {
                continue;
            }
            if is_directory {
                self.collect_behind_link(&resolved, shown, known, visited)?;
            } else if is_file {
                if is_dotenv_name(&name) {
                    self.found.dotenv.push(shown);
                } else {
                    self.found.behind_links.push((shown, resolved));
                }
                if self.found.behind_links.len() > MAX_FILES_BEHIND_LINKS {
                    return Err(LpmError::Task(format!(
                        "its links reach more than {MAX_FILES_BEHIND_LINKS} files"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Which of the files behind a link another link in it leads to doesn't
    /// show in their contents.
    fn record_link(&mut self, shown: &Path, path: &Path) -> Result<(), LpmError> {
        match std::fs::read_link(path) {
            Ok(target) => {
                self.found.links.push((shown.to_path_buf(), target));
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(unreadable(path, &error)),
        }
    }
}

/// A directory's entries in name order, so a walk doesn't depend on the
/// filesystem's.
fn read_directory_sorted(
    directory: &Path,
) -> Result<Vec<(std::ffi::OsString, std::fs::DirEntry)>, LpmError> {
    let mut entries = std::fs::read_dir(directory)
        .and_then(|iter| {
            iter.map(|entry| entry.map(|entry| (entry.file_name(), entry)))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .map_err(|error| unreadable(directory, &error))?;
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn unreadable(path: &Path, error: &std::io::Error) -> LpmError {
    LpmError::Task(format!(
        "failed to read package file {}: {error}",
        path.display()
    ))
}

/// Whether dotenv tools read `relative`: `.env`, or `.env.` and a mode.
pub(crate) fn is_dotenv_file(relative: &Path) -> bool {
    relative.file_name().is_some_and(is_dotenv_name)
}

/// Where a filesystem ignores case, dotenv tools find `.ENV` as well.
fn is_dotenv_name(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes
        .get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case(b".env"))
        && lpm_common::is_dotenv_file_name(&name.to_string_lossy().to_ascii_lowercase())
}

/// Whether the file usually holds a secret, whose digest is not kept on disk.
pub(crate) fn may_hold_secrets(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    is_dotenv_file(path)
        || bytes
            .len()
            .checked_sub(b".npmrc".len())
            .is_some_and(|start| bytes[start..].eq_ignore_ascii_case(b".npmrc"))
}

/// The files at the package root that dotenv tools read.
pub(crate) fn root_dotenv_files(root: &Path) -> Result<Vec<PathBuf>, LpmError> {
    let read_dir = std::fs::read_dir(root).map_err(|error| unreadable(root, &error))?;
    let mut found = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|error| unreadable(root, &error))?;
        let name = entry.file_name();
        if !is_dotenv_name(&name) {
            continue;
        }
        let kind = entry
            .file_type()
            .map_err(|error| unreadable(&entry.path(), &error))?;
        if kind.is_file() || (kind.is_symlink() && entry.path().is_file()) {
            found.push(PathBuf::from(name));
        }
    }
    found.sort_unstable();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, relative: &str, content: &str) {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn files(root: &Path, outputs: &[&str]) -> Vec<String> {
        let outputs: Vec<String> = outputs.iter().map(|glob| (*glob).to_string()).collect();
        let mut files: Vec<String> = package_files(root, &outputs)
            .unwrap()
            .files
            .iter()
            .map(|path| path.to_string_lossy().replace('\\', "/"))
            .collect();
        files.sort_unstable();
        files
    }

    fn package() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        write(&root, "package.json", "{}");
        (directory, root)
    }

    #[test]
    fn package_files_leave_out_ignored_files_outputs_and_installed_packages() {
        let (_guard, root) = package();
        write(&root, ".gitignore", "coverage/\n*.log\n!keep.log\n");
        for path in [
            "index.html",
            "public/robots.txt",
            "tests/a.test.ts",
            "coverage/index.html",
            "debug.log",
            "keep.log",
            "dist/app.js",
            "node_modules/x/index.js",
            "src/node_modules/y.js",
            ".lpm/state",
            "tsconfig.tsbuildinfo",
        ] {
            write(&root, path, "x");
        }

        assert_eq!(
            files(&root, &["dist/**"]),
            [
                ".gitignore",
                "index.html",
                "keep.log",
                "package.json",
                "public/robots.txt",
                "tests/a.test.ts"
            ]
        );
    }

    #[test]
    fn package_files_keep_a_folder_when_only_some_of_its_files_are_outputs() {
        let (_guard, root) = package();
        for path in ["src/a.ts", "src/a.js", "lib/index.js", "lib/other.js"] {
            write(&root, path, "x");
        }

        assert_eq!(
            files(&root, &["src/**/*.js", "./lib/index.js"]),
            ["lib/other.js", "package.json", "src/a.ts"]
        );
    }

    #[test]
    fn package_files_follow_nested_and_parent_ignore_files_up_to_the_repository() {
        let (_guard, root) = package();
        write(
            &root,
            ".gitignore",
            "generated/\n/packages/app/secret.txt\n",
        );
        let app = root.join("packages/app");
        write(&app, "package.json", "{}");
        write(&app, "src/a.ts", "x");
        write(&app, "src/.gitignore", "*.snap\n");
        write(&app, "src/a.snap", "x");
        write(&app, "docs/.gitignore", "*.snap\n");
        write(&app, "docs/a.snap", "x");
        write(&app, "generated/client.ts", "x");
        write(&app, "secret.txt", "x");

        assert_eq!(
            files(&app, &[]),
            [
                "docs/.gitignore",
                "package.json",
                "src/.gitignore",
                "src/a.snap",
                "src/a.ts"
            ]
        );
    }

    #[test]
    fn code_generated_into_a_source_folder_is_a_package_file_though_git_ignores_it() {
        let (_guard, root) = package();
        write(&root, ".gitignore", "generated/\n*.gen.ts\n");
        for path in [
            "src/generated/client.js",
            "routes.gen.ts",
            "docs/generated/api.md",
        ] {
            write(&root, path, "x");
        }

        assert_eq!(
            files(&root, &["src/generated/types/**"]),
            [
                ".gitignore",
                "package.json",
                "routes.gen.ts",
                "src/generated/client.js"
            ]
        );
        assert_eq!(
            files(&root, &["src/generated/**"]),
            [".gitignore", "package.json", "routes.gen.ts"]
        );
    }

    #[test]
    fn a_package_its_repository_ignores_keeps_its_own_files() {
        let (_guard, root) = package();
        write(&root, ".gitignore", "*\n");
        let scratch = root.join("scratch");
        write(&scratch, "package.json", "{}");
        write(&scratch, "src/a.ts", "x");
        write(&scratch, ".gitignore", "out/\n");
        write(&scratch, "out/a.js", "x");

        assert_eq!(
            files(&scratch, &[]),
            [".gitignore", "package.json", "src/a.ts"]
        );
    }

    #[cfg(unix)]
    fn linked_package() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (guard, root) = package();
        let app = root.join("app");
        write(&app, "package.json", "{}");
        (guard, root, app)
    }

    #[cfg(unix)]
    fn link(target: &str, at: &Path) {
        std::os::unix::fs::symlink(target, at).unwrap();
    }

    #[cfg(unix)]
    fn shown(paths: &[(PathBuf, PathBuf)]) -> Vec<&str> {
        let mut shown: Vec<&str> = paths
            .iter()
            .map(|(path, _)| path.to_str().unwrap())
            .collect();
        shown.sort_unstable();
        shown
    }

    #[cfg(unix)]
    #[test]
    fn package_files_reach_through_links_that_leave_the_package() {
        let (_guard, root, app) = linked_package();
        write(&app, "real/a.txt", "x");
        write(&root, "shared/one.txt", "1");
        write(&root, "shared/deep/two.txt", "2");
        write(&root, "LICENSE", "x");
        link("../shared", &app.join("assets"));
        link("../LICENSE", &app.join("LICENSE"));
        link("real", &app.join("alias"));
        link("missing", &app.join("dangling"));
        link("..", &root.join("shared/deep/loop"));

        let found = package_files(&app, &[]).unwrap();

        assert_eq!(files(&app, &[]), ["package.json", "real/a.txt"]);
        assert_eq!(
            shown(&found.behind_links),
            ["LICENSE", "assets/deep/two.txt", "assets/one.txt"]
        );
        assert_eq!(
            shown(&found.links),
            ["LICENSE", "alias", "assets", "assets/deep/loop", "dangling"]
        );
    }

    #[test]
    fn a_linked_worktree_follows_the_excludes_of_its_repository() {
        let directory = tempfile::tempdir().unwrap();
        let main = directory.path().canonicalize().unwrap().join("main");
        let linked = main.with_file_name("linked");
        write(&main, ".git/info/exclude", "scratch/\n");
        write(&main, ".git/worktrees/linked/commondir", "../..\n");
        write(
            &linked,
            ".git",
            &format!("gitdir: {}\n", main.join(".git/worktrees/linked").display()),
        );
        write(&linked, "package.json", "{}");
        write(&linked, "scratch/log", "x");

        let mut found = files(&linked, &[]);
        found.retain(|file| file != ".git");

        assert_eq!(found, ["package.json"]);
    }

    #[test]
    fn env_files_outside_the_package_are_private_unless_git_has_them() {
        let (_guard, root) = package();
        std::fs::remove_dir(root.join(".git")).unwrap();
        write(&root, "apps/web/package.json", "{}");
        write(&root, "common/.env", "A=1");
        write(&root, "common/.env.local", "A=1");
        for args in [&["init", "-q"][..], &["add", "common/.env"][..]] {
            let status = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let web = root.join("apps/web");
        for (file, private) in [
            ("../../common/.env", false),
            ("../../common/.env.local", true),
            ("../../../elsewhere/.env", true),
        ] {
            assert_eq!(
                has_private_dotenv_files(&web, &[file.into()]),
                private,
                "{file}"
            );
        }
    }

    #[test]
    fn a_glob_may_match_source_unless_it_starts_in_another_folder() {
        for (glob, expected) in [
            ("src/generated/**", true),
            ("./lib/x.js", true),
            ("schema.js", true),
            ("**/*.gen.ts", true),
            ("!src/keep/**", true),
            ("dist/**", false),
            ("dist/index.js", false),
            ("coverage", false),
        ] {
            assert_eq!(may_match_source(glob), expected, "{glob}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_inside_a_linked_folder_is_recorded_with_its_target() {
        let (_guard, root, app) = linked_package();
        write(&root, "targets/a", "same");
        write(&root, "targets/b", "same");
        link("a", &root.join("targets/active"));
        link("../targets", &app.join("link"));
        let links = || package_files(&app, &[]).unwrap().links;
        let before = links();

        std::fs::remove_file(root.join("targets/active")).unwrap();
        link("b", &root.join("targets/active"));

        assert!(
            before.contains(&("link/active".into(), "a".into())),
            "{before:?}"
        );
        assert!(links().contains(&("link/active".into(), "b".into())));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_reaches_the_files_git_ignores_where_they_are() {
        let (_guard, _root, app) = linked_package();
        write(&app, ".gitignore", "generated/\n");
        write(&app, "generated/in.txt", "x");
        write(&app, "dist/out.txt", "x");
        link("generated", &app.join("public"));
        link("dist", &app.join("latest"));

        let found = package_files(&app, &["dist/**".into()]).unwrap();

        assert_eq!(shown(&found.behind_links), ["public/in.txt"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_folder_the_package_is_in_is_refused() {
        let (_guard, _root, app) = linked_package();
        link("..", &app.join("everything"));

        let error = package_files(&app, &[]).err().unwrap().to_string();

        assert!(error.contains("everything links to a folder"), "{error}");
    }

    #[test]
    fn files_git_tracks_are_package_files_though_its_rules_ignore_them() {
        let (_guard, root) = package();
        std::fs::remove_dir(root.join(".git")).unwrap();
        write(&root, ".gitignore", "vendored/\n*.lock\n");
        for path in [
            "vendored/deep/a.js",
            "vendored/b.js",
            "vendored/node_modules/x.js",
            "yarn.lock",
            "vendored/new.js",
        ] {
            write(&root, path, "x");
        }
        for args in [
            &["init", "-q"][..],
            &[
                "add",
                "-f",
                "vendored/deep/a.js",
                "vendored/b.js",
                "vendored/node_modules/x.js",
                "yarn.lock",
            ],
        ] {
            let git = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .unwrap();
            assert!(git.status.success(), "{git:?}");
        }
        std::fs::remove_file(root.join("vendored/b.js")).unwrap();

        assert_eq!(
            files(&root, &[]),
            [
                ".gitignore",
                "package.json",
                "vendored/deep/a.js",
                "yarn.lock"
            ]
        );
        let ignore = PackageIgnore::load(&root);
        assert!(!ignore.ignores_path_or_parent(Path::new("vendored/deep/a.js"), false));
        assert!(ignore.ignores_path_or_parent(Path::new("vendored/new.js"), false));
    }

    #[test]
    fn an_output_pattern_for_a_folders_files_keeps_the_folders_in_it() {
        let (_guard, root) = package();
        write(&root, "src/generated.js", "x");
        write(&root, "src/nested/in.txt", "x");

        assert_eq!(
            files(&root, &["src/*"]),
            ["package.json", "src/nested/in.txt"]
        );
    }

    #[test]
    fn dotenv_files_are_found_apart_from_other_files_though_git_ignores_them() {
        let (_guard, root) = package();
        write(&root, ".gitignore", ".env*\n!.env.example\nprivate/\n");
        for path in [
            ".env",
            ".env.example",
            "config/.env.production",
            "private/.env",
            ".env.generated",
        ] {
            write(&root, path, "x");
        }

        let mut found = package_files(&root, &[".env.generated".into()]).unwrap();
        found.dotenv.sort_unstable();

        assert_eq!(
            found.dotenv,
            [".env", "config/.env.production"].map(PathBuf::from)
        );
        assert_eq!(
            files(&root, &[]),
            [".env.example", ".gitignore", "package.json"]
        );
    }

    #[test]
    fn a_path_inside_an_ignored_directory_is_ignored() {
        let (_guard, root) = package();
        write(&root, ".gitignore", ".next/\n");
        let ignore = PackageIgnore::load(&root);

        assert!(ignore.ignores_path_or_parent(Path::new(".next/cache/x"), false));
        assert!(!ignore.ignores_path_or_parent(Path::new("app/page.tsx"), false));
    }

    #[test]
    fn watch_ignore_check_handles_nested_whitelist_and_ignored_ancestors() {
        let (_guard, root) = package();
        write(&root, ".gitignore", "generated/\n!generated/keep.txt\n");
        write(&root, "sub/.gitignore", "*.tmp\n!important.tmp\n");
        write(&root, "generated/keep.txt", "x");
        write(&root, "sub/a.tmp", "x");
        write(&root, "sub/important.tmp", "x");
        write(&root, "sub/deep/code.ts", "x");
        let ignore = PackageIgnore::load(&root);

        assert!(ignore.ignores_path_or_parent(Path::new("generated/keep.txt"), false));
        assert!(ignore.ignores_path_or_parent(Path::new("sub/a.tmp"), false));
        assert!(!ignore.ignores_path_or_parent(Path::new("sub/important.tmp"), false));
        assert!(!ignore.ignores_path_or_parent(Path::new("sub/deep/code.ts"), false));
    }

    #[test]
    fn parallel_walk_respects_nested_gitignores_and_outputs_across_many_subdirectories() {
        let (_guard, root) = package();
        write(&root, ".gitignore", "*.log\n");
        for i in 0..8 {
            write(&root, &format!("dir{i}/keep.ts"), "ok");
            write(&root, &format!("dir{i}/skip.log"), "noise");
            write(&root, &format!("dir{i}/.gitignore"), "*.local\n");
            write(&root, &format!("dir{i}/secret.local"), "ignored");
        }
        write(&root, "dist/bundle.js", "output");

        let found = files(&root, &["dist/**"]);
        for i in 0..8 {
            assert!(found.contains(&format!("dir{i}/keep.ts")), "{found:?}");
            assert!(!found.contains(&format!("dir{i}/skip.log")), "{found:?}");
            assert!(
                !found.contains(&format!("dir{i}/secret.local")),
                "{found:?}"
            );
        }
        assert!(!found.contains(&"dist/bundle.js".to_string()));
    }
}
