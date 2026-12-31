use crate::{LpmError, LpmRoot, SingleFileExclusiveLockHandle};
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub struct GlobalStateDirectories {
    _home: cap_std::fs::Dir,
    _global: cap_std::fs::Dir,
    _installs: cap_std::fs::Dir,
    _links: cap_std::fs::Dir,
    _bin: cap_std::fs::Dir,
}

impl GlobalStateDirectories {
    pub fn global(&self) -> &cap_std::fs::Dir {
        &self._global
    }
    pub fn links(&self) -> &cap_std::fs::Dir {
        &self._links
    }
    pub fn bin(&self) -> &cap_std::fs::Dir {
        &self._bin
    }

    pub fn open_or_create(root: &LpmRoot) -> Result<Self, LpmError> {
        let resolved_home = resolve_lpm_home_directory(root, true)?
            .expect("create_if_missing must return a resolved LPM home path");
        let home = cap_std::fs::Dir::open_ambient_dir(&resolved_home, cap_std::ambient_authority())
            .map_err(|error| {
                contextual_io_error(error, "LPM home directory", root.root(), "open")
            })?;
        let global = open_or_create_directory(
            &home,
            OsStr::new("global"),
            &root.global_root(),
            "global install directory",
        )?;
        let installs = open_or_create_directory(
            &global,
            OsStr::new("installs"),
            &root.global_installs(),
            "global installs directory",
        )?;
        let links = open_or_create_directory(
            &global,
            OsStr::new("links"),
            &root.global_root().join("links"),
            "global links directory",
        )?;
        let bin = open_or_create_directory(
            &home,
            OsStr::new("bin"),
            &root.bin_dir(),
            "global bin directory",
        )?;
        Ok(Self {
            _home: home,
            _global: global,
            _installs: installs,
            _links: links,
            _bin: bin,
        })
    }
}

#[derive(Debug)]
pub struct GlobalInstallsDirectory {
    directory: cap_std::fs::Dir,
    display: PathBuf,
}

impl GlobalInstallsDirectory {
    pub fn open_or_create(root: &LpmRoot) -> Result<Self, LpmError> {
        let resolved_home = resolve_lpm_home_directory(root, true)?
            .expect("create_if_missing must return a resolved LPM home path");
        let home = cap_std::fs::Dir::open_ambient_dir(&resolved_home, cap_std::ambient_authority())
            .map_err(|error| {
                contextual_io_error(error, "LPM home directory", root.root(), "open")
            })?;
        let global_display = root.global_root();
        let global = open_or_create_directory(
            &home,
            OsStr::new("global"),
            &global_display,
            "global install directory",
        )?;
        let display = root.global_installs();
        let directory = open_or_create_directory(
            &global,
            OsStr::new("installs"),
            &display,
            "global installs directory",
        )?;
        Ok(Self { directory, display })
    }

    pub fn open_or_create_install(&self, leaf: &OsStr) -> Result<GlobalInstallDirectory, LpmError> {
        validate_leaf(leaf)?;
        let display = self.display.join(leaf);
        let directory =
            open_or_create_directory(&self.directory, leaf, &display, "global install root")?;
        Ok(GlobalInstallDirectory { directory, display })
    }

    pub fn open_install_if_exists(
        &self,
        leaf: &OsStr,
    ) -> Result<Option<GlobalInstallDirectory>, LpmError> {
        validate_leaf(leaf)?;
        let display = self.display.join(leaf);
        match self.directory.open_dir_nofollow(Path::new(leaf)) {
            Ok(directory) => Ok(Some(GlobalInstallDirectory { directory, display })),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(contextual_io_error(
                error,
                "global install root",
                &display,
                "open without following filesystem links",
            )),
        }
    }

    pub fn open_if_exists(root: &LpmRoot) -> Result<Option<Self>, LpmError> {
        let Some(global) = open_global_directory(root)? else {
            return Ok(None);
        };
        let display = root.global_installs();
        match global.open_dir_nofollow(Path::new("installs")) {
            Ok(directory) => Ok(Some(Self { directory, display })),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(contextual_io_error(
                error,
                "global installs directory",
                &display,
                "open without following filesystem links",
            )),
        }
    }

    pub fn try_clone(&self) -> Result<Self, LpmError> {
        let directory = self.directory.try_clone().map_err(|error| {
            contextual_io_error(error, "global installs directory", &self.display, "clone")
        })?;
        Ok(Self {
            directory,
            display: self.display.clone(),
        })
    }

    pub fn is_real_dir_entry(&self, leaf: &OsStr) -> std::io::Result<Option<bool>> {
        validate_leaf_io(leaf)?;
        match self.directory.symlink_metadata(Path::new(leaf)) {
            Ok(metadata) => Ok(Some(
                metadata.is_dir() && !crate::symlink::cap_metadata_is_link(&metadata),
            )),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn rename_entry(&self, from: &OsStr, to: &OsStr) -> std::io::Result<()> {
        validate_leaf_io(from)?;
        validate_leaf_io(to)?;
        self.directory
            .rename(Path::new(from), &self.directory, Path::new(to))
    }

    pub fn sync_dir(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        // Reopen through the capability: Linux O_PATH descriptors cannot be synced.
        self.directory.open(".")?.sync_all()?;
        Ok(())
    }

    pub fn try_lock_entry(
        &self,
        leaf: &OsStr,
    ) -> Result<Option<SingleFileExclusiveLockHandle>, LpmError> {
        validate_leaf(leaf)?;
        let display = self.display.join(leaf);
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = self
            .directory
            .open_with(Path::new(leaf), &options)
            .map(cap_std::fs::File::into_std)
            .map_err(|error| contextual_io_error(error, "global sweep lock", &display, "open"))?;
        crate::try_acquire_single_file_exclusive_lock_from_file(file)
    }

    pub fn remove_dir_entry_counting_freed_bytes(&self, leaf: &OsStr) -> std::io::Result<u64> {
        validate_leaf_io(leaf)?;
        let dir = match self.directory.open_dir_nofollow(Path::new(leaf)) {
            Ok(dir) => dir,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let freed = crate::symlink::clear_directory_counting_freed_bytes(&dir)?;
        drop(dir);
        match self.directory.remove_dir(Path::new(leaf)) {
            Ok(()) => Ok(freed),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(freed),
            Err(error) => Err(error),
        }
    }

    pub fn remove_file_entry_if_exists(&self, leaf: &OsStr) -> std::io::Result<()> {
        validate_leaf_io(leaf)?;
        match self.directory.remove_file(Path::new(leaf)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn list_entries_with_prefix(&self, prefix: &str) -> std::io::Result<Vec<(String, bool)>> {
        let mut out = Vec::new();
        for entry in self.directory.entries()? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            if !name.starts_with(prefix) {
                continue;
            }
            let is_real_dir = match self.directory.symlink_metadata(Path::new(&os_name)) {
                Ok(meta) => meta.is_dir() && !crate::symlink::cap_metadata_is_link(&meta),
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(_) => false,
            };
            out.push((name.to_owned(), is_real_dir));
        }
        Ok(out)
    }

    pub fn as_dir(&self) -> &cap_std::fs::Dir {
        &self.directory
    }

    pub fn display_path(&self) -> &Path {
        &self.display
    }
}

/// Opens LPM's global folder, `global` in the LPM home, as global installs
/// open it: follows a user-configured symlink at the LPM home root itself
/// (matching `install`, `ci`, `doctor`, `store clean`, and `cache prune`),
/// while never following symlinks or junctions inside the home directory.
/// `Ok(None)` when either doesn't exist yet.
pub fn open_global_directory(root: &LpmRoot) -> Result<Option<cap_std::fs::Dir>, LpmError> {
    let Some(resolved_home) = resolve_lpm_home_directory(root, false)? else {
        return Ok(None);
    };
    let home = cap_std::fs::Dir::open_ambient_dir(&resolved_home, cap_std::ambient_authority())
        .map_err(|error| contextual_io_error(error, "LPM home directory", root.root(), "open"))?;
    match home.open_dir_nofollow(Path::new("global")) {
        Ok(global) => Ok(Some(global)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(contextual_io_error(
            error,
            "global install directory",
            &root.global_root(),
            "open without following filesystem links",
        )),
    }
}

/// [`open_global_directory`], creating the LPM home and its global folder
/// when missing.
pub fn open_or_create_global_directory(root: &LpmRoot) -> Result<cap_std::fs::Dir, LpmError> {
    let resolved_home = resolve_lpm_home_directory(root, true)?
        .expect("create_if_missing must return a resolved LPM home path");
    let home = cap_std::fs::Dir::open_ambient_dir(&resolved_home, cap_std::ambient_authority())
        .map_err(|error| contextual_io_error(error, "LPM home directory", root.root(), "open"))?;
    open_or_create_directory(
        &home,
        OsStr::new("global"),
        &root.global_root(),
        "global install directory",
    )
}

fn resolve_lpm_home_directory(
    root: &LpmRoot,
    create_if_missing: bool,
) -> Result<Option<PathBuf>, LpmError> {
    let home_path = root.root();
    match std::fs::symlink_metadata(home_path) {
        Ok(sym_meta) if crate::is_symlink_or_junction(&sym_meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                let uid = sym_meta.uid();
                let euid = crate::current_uid();
                if uid != euid && uid != 0 {
                    return Err(LpmError::Io(std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlinked LPM home directory not owned by the current user: {}",
                            home_path.display()
                        ),
                    )));
                }
            }
            let target_meta = match std::fs::metadata(home_path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Err(LpmError::Io(std::io::Error::other(format!(
                        "refusing dangling LPM home directory link: {}",
                        home_path.display()
                    ))));
                }
                Err(error) => {
                    return Err(contextual_io_error(
                        error,
                        "LPM home directory",
                        home_path,
                        "inspect",
                    ));
                }
            };
            if !target_meta.is_dir() {
                return Err(LpmError::Io(std::io::Error::other(format!(
                    "refusing LPM home directory that is not a real directory: {}",
                    home_path.display()
                ))));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                let euid = crate::current_uid();
                let target_uid = target_meta.uid();
                let target_owner_ok = if create_if_missing {
                    target_uid == euid
                } else {
                    target_uid == euid || target_uid == 0
                };
                if !target_owner_ok {
                    return Err(LpmError::Io(std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlinked LPM home directory whose target is not owned by the current user: {}",
                            home_path.display()
                        ),
                    )));
                }
                let target_mode = target_meta.permissions().mode();
                if (target_mode & 0o002) != 0 {
                    return Err(LpmError::Io(std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlinked LPM home directory whose target is world-writable (mode {:04o}): {}",
                            target_mode & 0o7777,
                            home_path.display()
                        ),
                    )));
                }
            }
            let resolved = std::fs::canonicalize(home_path).map_err(|error| {
                contextual_io_error(error, "LPM home directory", home_path, "resolve")
            })?;
            return Ok(Some(resolved));
        }
        Ok(sym_meta) if !sym_meta.is_dir() => {
            return Err(LpmError::Io(std::io::Error::other(format!(
                "refusing LPM home directory that is not a real directory: {}",
                home_path.display()
            ))));
        }
        Ok(_) => return Ok(Some(home_path.to_path_buf())),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            if !create_if_missing {
                return Ok(None);
            }
        }
        Err(error) => {
            return Err(contextual_io_error(
                error,
                "LPM home directory",
                home_path,
                "inspect",
            ));
        }
    }
    ensure_owner_only_dir(home_path)
        .map_err(|error| contextual_io_error(error, "LPM home directory", home_path, "create"))?;
    let metadata = std::fs::symlink_metadata(home_path)
        .map_err(|error| contextual_io_error(error, "LPM home directory", home_path, "inspect"))?;
    if crate::is_symlink_or_junction(&metadata) || !metadata.is_dir() {
        return Err(LpmError::Io(std::io::Error::other(format!(
            "refusing LPM home directory that is not a real directory: {}",
            home_path.display()
        ))));
    }
    Ok(Some(home_path.to_path_buf()))
}

pub(crate) fn wrap_state_dir_io_error(
    path: &Path,
    err: std::io::Error,
    inside_lpm_home: bool,
) -> std::io::Error {
    let kind = err.kind();
    if !matches!(
        kind,
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem | ErrorKind::NotFound
    ) {
        return err;
    }
    let msg = err.to_string();
    let path_str = path.display().to_string();
    if msg.contains(&path_str) {
        return err;
    }
    if inside_lpm_home
        && matches!(
            kind,
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
        )
    {
        std::io::Error::new(
            kind,
            format!("cannot access {path_str}: {err} (set LPM_HOME to a writable directory)"),
        )
    } else {
        std::io::Error::new(kind, format!("cannot access {path_str}: {err}"))
    }
}

pub(crate) fn path_is_inside_lpm_home_from_env(path: &Path) -> bool {
    LpmRoot::from_env()
        .ok()
        .is_some_and(|root| relative_inside_lpm_root(root.root(), path).is_some())
}

/// Create `target` inside `lpm_root` with owner-only `0o700` permissions on
/// Unix, walking every component below `lpm_root` without following symlinks.
///
/// - `lpm_root` itself may be a symlink (for example `LPM_HOME` redirected to
///   another volume); if it already exists, only group/other write bits are
///   removed (`mode & !0o022`) so shared read-only setups keep working while
///   blocking local tampering under loose umasks.
/// - Missing parents above `lpm_root` are created with the process's normal
///   umask; `lpm_root` itself is created `0o700` when absent.
/// - Every subdirectory under `lpm_root` (`store`, `security`, locks, etc.) is
///   created non-recursively and tightened to `0o700` via `O_DIRECTORY |
///   O_NOFOLLOW | O_CLOEXEC` + `fchmod`, so no intermediate symlink can ever
///   be traversed or chmodded.
/// - If `target` lies outside `lpm_root`, missing directories are created
///   without altering permissions on pre-existing external directories.
pub fn ensure_owner_only_state_dir(lpm_root: &Path, target: &Path) -> std::io::Result<()> {
    let Some(rel) = relative_inside_lpm_root(lpm_root, target) else {
        return std::fs::create_dir_all(target)
            .map_err(|e| wrap_state_dir_io_error(target, e, false));
    };
    let resolved_root = ensure_lpm_root_not_group_or_world_writable(lpm_root)?;
    #[cfg(unix)]
    {
        let mut cursor = resolved_root;
        for component in rel.components() {
            match component {
                Component::CurDir => continue,
                Component::Normal(segment) => {
                    cursor.push(segment);
                    create_single_dir_owner_only(&cursor, || true)?;
                    tighten_dir_if_owned(&cursor, 0o700, 0o077, || true)?;
                }
                _ => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing non-normalized path component under LPM state dir: {}",
                            target.display()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let dest = resolved_root.join(rel);
        std::fs::create_dir_all(&dest).map_err(|e| wrap_state_dir_io_error(&dest, e, true))
    }
}

/// Create `target` inside `lpm_root` for store directories with owner-only
/// `0o700` permissions on Unix.
///
/// Unlike [`ensure_owner_only_state_dir`], which strictly refuses symlinks at
/// every component below `lpm_root`, this allows a single user-owned symlink
/// at `<lpm_root>/store` or `<lpm_root>/store/v2` for cross-disk store
/// layouts. The symlink itself and its target are verified to be owned by the
/// current effective user; the target is resolved once, verified to be a real
/// directory that is not world-writable, and tightened to `0o700` via
/// `fchmod`. Every component beneath it is created and validated strictly with
/// `O_NOFOLLOW`.
///
/// Returns `Ok(true)` when `target` lies inside `lpm_root`, or `Ok(false)`
/// when `target` is outside `lpm_root`.
pub fn ensure_owner_only_store_dir(lpm_root: &Path, target: &Path) -> std::io::Result<bool> {
    let Some(rel) = relative_inside_lpm_root(lpm_root, target) else {
        return Ok(false);
    };
    let resolved_root = ensure_lpm_root_not_group_or_world_writable(lpm_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let mut cursor = resolved_root;
        let mut depth = 0usize;
        let mut first_was_store = false;
        let mut resolved_store_symlink = false;
        for component in rel.components() {
            match component {
                Component::CurDir => continue,
                Component::Normal(segment) => {
                    cursor.push(segment);
                    let allows_store_symlink = !resolved_store_symlink
                        && ((depth == 0 && segment == OsStr::new("store"))
                            || (depth == 1 && first_was_store && segment == OsStr::new("v2")));
                    if depth == 0 && segment == OsStr::new("store") {
                        first_was_store = true;
                    }
                    depth += 1;

                    if allows_store_symlink
                        && let Ok(meta) = std::fs::symlink_metadata(&cursor)
                        && meta.file_type().is_symlink()
                    {
                        // SAFETY: `geteuid` has no preconditions and always succeeds.
                        let euid = unsafe { libc::geteuid() };
                        cursor = resolve_and_tighten_user_owned_store_symlink_for_uid(
                            &cursor,
                            meta.uid(),
                            euid,
                        )?;
                        resolved_store_symlink = true;
                        continue;
                    }
                    create_single_dir_owner_only(&cursor, || true)?;
                    tighten_dir_if_owned(&cursor, 0o700, 0o077, || true)?;
                }
                _ => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing non-normalized path component under LPM store dir: {}",
                            target.display()
                        ),
                    ));
                }
            }
        }
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(resolved_root.join(rel))?;
        Ok(true)
    }
}

/// Convenience wrapper for [`ensure_owner_only_store_dir`] using `LpmRoot::from_env()`.
pub fn ensure_owner_only_store_dir_from_env(target: &Path) -> std::io::Result<bool> {
    if let Ok(root) = LpmRoot::from_env() {
        ensure_owner_only_store_dir(root.root(), target)
    } else {
        Ok(false)
    }
}

/// Convenience wrapper for [`ensure_owner_only_state_dir`] using `LpmRoot::from_env()`.
pub fn ensure_owner_only_state_dir_from_env(target: &Path) -> std::io::Result<()> {
    if let Ok(root) = LpmRoot::from_env() {
        ensure_owner_only_state_dir(root.root(), target)
    } else {
        std::fs::create_dir_all(target).map_err(|e| wrap_state_dir_io_error(target, e, true))
    }
}

/// Create `dir` with `0o700` mode on Unix and tighten `dir` itself if owned
/// by the current effective user.
pub fn ensure_owner_only_dir(dir: &Path) -> std::io::Result<()> {
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            wrap_state_dir_io_error(parent, e, path_is_inside_lpm_home_from_env(dir))
        })?;
    }
    create_single_dir_owner_only(dir, || path_is_inside_lpm_home_from_env(dir))?;
    #[cfg(unix)]
    tighten_dir_if_owned(dir, 0o700, 0o077, || path_is_inside_lpm_home_from_env(dir))?;
    Ok(())
}

fn canonicalize_nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut tail = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cursor) {
            let mut result = canon;
            for component in tail.into_iter().rev() {
                result.push(component);
            }
            return Some(result);
        }
        let name = cursor.file_name()?;
        tail.push(name.to_os_string());
        cursor = cursor.parent()?;
    }
}

fn relative_inside_lpm_root(lpm_root: &Path, target: &Path) -> Option<PathBuf> {
    if let Ok(rel) = target.strip_prefix(lpm_root) {
        return Some(rel.to_path_buf());
    }
    let mut root_candidates = Vec::with_capacity(3);
    root_candidates.push(lpm_root.to_path_buf());
    if let Ok(canon_root) = std::fs::canonicalize(lpm_root)
        && !root_candidates.contains(&canon_root)
    {
        if let Ok(rel) = target.strip_prefix(&canon_root) {
            return Some(rel.to_path_buf());
        }
        root_candidates.push(canon_root);
    }
    // Handle OS prefix aliases above `lpm_root` (such as macOS `/var` vs
    // `/private/var`) in both directions without following symlinks inside
    // `lpm_root`.
    if let (Some(parent), Some(name)) = (lpm_root.parent(), lpm_root.file_name())
        && let Some(canon_parent) = canonicalize_nearest_existing_ancestor(parent)
    {
        let alt_root = canon_parent.join(name);
        if !root_candidates.contains(&alt_root) {
            if let Ok(rel) = target.strip_prefix(&alt_root) {
                return Some(rel.to_path_buf());
            }
            root_candidates.push(alt_root);
        }
    }
    // Walk `target` prefixes shallowest-to-deepest so prefix aliases above
    // `lpm_root` resolve before any symlink beneath `lpm_root`.
    let components: Vec<_> = target.components().collect();
    let mut prefix = PathBuf::new();
    for (idx, component) in components.iter().enumerate() {
        prefix.push(component);
        let Ok(canon_prefix) = std::fs::canonicalize(&prefix) else {
            break;
        };
        let mut normalized = canon_prefix;
        for rest in &components[idx + 1..] {
            normalized.push(rest);
        }
        for candidate in &root_candidates {
            if let Ok(rel) = normalized.strip_prefix(candidate) {
                return Some(rel.to_path_buf());
            }
        }
    }
    None
}

#[cfg(unix)]
fn resolve_and_tighten_user_owned_store_symlink_for_uid(
    link: &Path,
    link_uid: u32,
    expected_uid: u32,
) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    if link_uid != expected_uid {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing symlinked store directory {} that is not owned by the current user",
                link.display()
            ),
        ));
    }
    let raw_target = std::fs::read_link(link)?;
    let joined = if raw_target.is_absolute() {
        raw_target
    } else {
        link.parent()
            .unwrap_or_else(|| Path::new(""))
            .join(raw_target)
    };
    // Strip trailing slashes so `O_NOFOLLOW` validates the target itself
    // rather than traversing a second symlink.
    let target: PathBuf = joined.components().collect();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&target)?;
    let meta = file.metadata()?;
    if meta.uid() != expected_uid {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing symlinked store directory {} whose target {} is not owned by the current user",
                link.display(),
                target.display()
            ),
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o002 != 0 {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing symlinked store directory {} whose target {} is world-writable (mode {:04o})",
                link.display(),
                target.display(),
                mode & 0o7777
            ),
        ));
    }
    if mode & 0o077 != 0 {
        // SAFETY: `file` is an open directory fd verified non-symlink and owned by expected_uid.
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    std::fs::canonicalize(&target)
}

fn ensure_lpm_root_not_group_or_world_writable(lpm_root: &Path) -> std::io::Result<PathBuf> {
    if !lpm_root.exists() {
        if let Some(parent) = lpm_root.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| wrap_state_dir_io_error(parent, e, true))?;
        }
        create_single_dir_owner_only(lpm_root, || true)?;
    }
    let resolved =
        std::fs::canonicalize(lpm_root).map_err(|e| wrap_state_dir_io_error(lpm_root, e, true))?;
    #[cfg(unix)]
    strip_group_other_write_if_owned(&resolved)?;
    Ok(resolved)
}

fn create_single_dir_owner_only(
    dir: &Path,
    inside_lpm_home: impl FnOnce() -> bool,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(wrap_state_dir_io_error(dir, err, inside_lpm_home())),
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::create_dir(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(wrap_state_dir_io_error(dir, err, inside_lpm_home())),
        }
    }
}

#[cfg(unix)]
fn tighten_dir_if_owned(
    dir: &Path,
    target_mode: libc::mode_t,
    forbidden_mask: u32,
    inside_lpm_home: impl Fn() -> bool,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| wrap_state_dir_io_error(dir, e, inside_lpm_home()))?;
    let meta = file
        .metadata()
        .map_err(|e| wrap_state_dir_io_error(dir, e, inside_lpm_home()))?;
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() == euid && (meta.permissions().mode() & forbidden_mask) != 0 {
        // SAFETY: `file` is an open directory fd verified non-symlink and owned by euid.
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), target_mode) };
        if rc != 0 {
            return Err(wrap_state_dir_io_error(
                dir,
                std::io::Error::last_os_error(),
                inside_lpm_home(),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn strip_group_other_write_if_owned(dir: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| wrap_state_dir_io_error(dir, e, true))?;
    let meta = file
        .metadata()
        .map_err(|e| wrap_state_dir_io_error(dir, e, true))?;
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    let euid = unsafe { libc::geteuid() };
    let mode = meta.permissions().mode();
    if meta.uid() == euid && (mode & 0o022) != 0 {
        let tightened = (mode & 0o7777 & !0o022) as libc::mode_t;
        // SAFETY: `file` is an open directory fd verified non-symlink and owned by euid.
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), tightened) };
        if rc != 0 {
            return Err(wrap_state_dir_io_error(
                dir,
                std::io::Error::last_os_error(),
                true,
            ));
        }
    }
    Ok(())
}

#[derive(Debug)]
pub struct GlobalInstallDirectory {
    directory: cap_std::fs::Dir,
    display: PathBuf,
}

impl GlobalInstallDirectory {
    pub fn as_dir(&self) -> &cap_std::fs::Dir {
        &self.directory
    }

    pub fn display_path(&self) -> &Path {
        &self.display
    }

    pub fn remove_all(self) -> Result<(), LpmError> {
        let display = self.display;
        self.directory
            .remove_open_dir_all()
            .map_err(|error| contextual_io_error(error, "global install root", &display, "remove"))
    }
}

fn open_or_create_directory(
    parent: &cap_std::fs::Dir,
    component: &OsStr,
    display: &Path,
    role: &str,
) -> Result<cap_std::fs::Dir, LpmError> {
    match parent.open_dir_nofollow(Path::new(component)) {
        Ok(directory) => {
            verify_private_directory_handle(&directory, display, role)?;
            return Ok(directory);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(contextual_io_error(
                error,
                role,
                display,
                "open without following filesystem links",
            ));
        }
    }

    match create_private_child_dir(parent, Path::new(component)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(contextual_io_error(error, role, display, "create")),
    }
    let directory = parent
        .open_dir_nofollow(Path::new(component))
        .map_err(|error| {
            contextual_io_error(
                error,
                role,
                display,
                "open without following filesystem links",
            )
        })?;
    verify_private_directory_handle(&directory, display, role)?;
    Ok(directory)
}

fn create_private_child_dir(parent: &cap_std::fs::Dir, component: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use cap_std::fs::DirBuilderExt as _;
        let mut builder = cap_std::fs::DirBuilder::new();
        builder.mode(0o700);
        parent.create_dir_with(component, &builder)
    }
    #[cfg(not(unix))]
    {
        parent.create_dir(component)
    }
}

#[cfg(unix)]
fn verify_private_directory_handle(
    directory: &cap_std::fs::Dir,
    display: &Path,
    role: &str,
) -> Result<(), LpmError> {
    use cap_std::fs::MetadataExt as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let metadata = directory
        .dir_metadata()
        .map_err(|error| contextual_io_error(error, role, display, "inspect"))?;
    let euid = crate::current_uid();
    if metadata.uid() != euid {
        return Err(LpmError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing {role} {} that is not owned by the current user",
                display.display()
            ),
        )));
    }
    let mode = metadata.mode() & 0o7777;
    if mode & 0o002 != 0 {
        return Err(LpmError::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing world-writable {role} {} (mode {:04o}); restrict write access with `chmod 700 {}`",
                display.display(),
                mode,
                display.display()
            ),
        )));
    }
    if mode & 0o020 != 0 {
        // Reopen `"."` through the opened directory capability: on Linux,
        // `cap_std`'s `open_dir_nofollow` uses `O_PATH`, and `fchmod` on an
        // `O_PATH` descriptor fails with `EBADF`.
        let reopened = directory
            .open(".")
            .map(cap_std::fs::File::into_std)
            .map_err(|error| {
                contextual_io_error(error, role, display, "reopen to tighten permissions")
            })?;
        let reopened_meta = reopened
            .metadata()
            .map_err(|error| contextual_io_error(error, role, display, "inspect"))?;
        if !reopened_meta.is_dir() || reopened_meta.uid() != euid {
            return Err(LpmError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing {role} {} whose ownership or type changed before tightening",
                    display.display()
                ),
            )));
        }
        let reopened_mode = reopened_meta.permissions().mode() & 0o7777;
        if reopened_mode & 0o002 != 0 {
            return Err(LpmError::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing world-writable {role} {} (mode {:04o}); restrict write access with `chmod 700 {}`",
                    display.display(),
                    reopened_mode,
                    display.display()
                ),
            )));
        }
        let tightened = (reopened_mode & !0o020) as libc::mode_t;
        // SAFETY: `reopened` is an open non-O_PATH directory descriptor verified
        // to be a directory owned by `euid`.
        let rc = unsafe { libc::fchmod(reopened.as_raw_fd(), tightened) };
        if rc != 0 {
            let os_err = std::io::Error::last_os_error();
            return Err(LpmError::Io(std::io::Error::new(
                os_err.kind(),
                format!(
                    "failed to tighten permissions on {role} {} (mode {:04o}): {os_err}; restrict write access with `chmod 700 {}`",
                    display.display(),
                    reopened_mode,
                    display.display()
                ),
            )));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "keeps the non-Unix stub signature aligned with the fallible Unix check"
)]
fn verify_private_directory_handle(
    _directory: &cap_std::fs::Dir,
    _display: &Path,
    _role: &str,
) -> Result<(), LpmError> {
    Ok(())
}

fn validate_leaf_io(leaf: &OsStr) -> std::io::Result<()> {
    let path = Path::new(leaf);
    let mut components = path.components();
    let valid = matches!(
        components.next(),
        Some(Component::Normal(component)) if component == leaf
    ) && components.next().is_none();
    if valid {
        return Ok(());
    }
    Err(std::io::Error::new(
        ErrorKind::InvalidInput,
        format!(
            "refusing global install root leaf that is not one normal path component: {:?}",
            leaf
        ),
    ))
}

fn validate_leaf(leaf: &OsStr) -> Result<(), LpmError> {
    validate_leaf_io(leaf).map_err(LpmError::Io)
}

fn contextual_io_error(
    error: std::io::Error,
    role: &str,
    display: &Path,
    operation: &str,
) -> LpmError {
    LpmError::Io(std::io::Error::new(
        error.kind(),
        format!(
            "failed to {operation} {role} {}: {error}",
            display.display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::GlobalInstallsDirectory;
    use crate::LpmRoot;
    use std::ffi::OsStr;
    use tempfile::TempDir;

    #[cfg(unix)]
    use super::GlobalStateDirectories;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn wrap_state_dir_io_error_names_path_and_restricts_lpm_home_hint_to_home_paths() {
        let path = std::path::Path::new("/readonly-home/.lpm/cache");
        let home_err = super::wrap_state_dir_io_error(
            path,
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied"),
            true,
        );
        assert!(home_err.to_string().contains("/readonly-home/.lpm/cache"));
        assert!(home_err.to_string().contains("LPM_HOME"));

        let project_err = super::wrap_state_dir_io_error(
            std::path::Path::new("/project/.lpm/lock"),
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied"),
            false,
        );
        assert!(project_err.to_string().contains("/project/.lpm/lock"));
        assert!(!project_err.to_string().contains("LPM_HOME"));
    }

    #[test]
    fn the_global_folder_opens_only_once_it_exists() {
        let parent = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(parent.path().join("lpm-home"));

        assert!(super::open_global_directory(&root).unwrap().is_none());
        super::open_or_create_global_directory(&root).unwrap();
        assert!(root.global_root().is_dir());
        assert!(super::open_global_directory(&root).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn the_global_folder_never_opens_through_a_link() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        symlink(victim.path(), home.path().join("global")).unwrap();
        let root = LpmRoot::from_dir(home.path());

        let opened = super::open_global_directory(&root).unwrap_err();
        let created = super::open_or_create_global_directory(&root).unwrap_err();

        for error in [opened, created] {
            assert!(
                error
                    .to_string()
                    .contains("open without following filesystem links"),
                "{error}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lpm_home_root_is_accepted_while_dangling_and_nested_symlinks_are_refused() {
        let parent = TempDir::new().unwrap();
        let real_home = TempDir::new().unwrap();
        let home = parent.path().join("lpm-home");
        symlink(real_home.path(), &home).unwrap();
        let root = LpmRoot::from_dir(&home);

        assert!(super::open_global_directory(&root).unwrap().is_none());
        let _state = GlobalStateDirectories::open_or_create(&root)
            .expect("user-owned symlinked LPM_HOME root must be accepted");
        let _installs = GlobalInstallsDirectory::open_or_create(&root)
            .expect("global installs under symlinked LPM_HOME root must open");
        assert!(super::open_global_directory(&root).unwrap().is_some());
        assert!(real_home.path().join("global/installs").is_dir());

        // Symlinked subdirectory inside a symlinked LPM_HOME must still be refused.
        let victim = TempDir::new().unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        std::fs::remove_dir_all(real_home.path().join("global")).unwrap();
        symlink(victim.path(), real_home.path().join("global")).unwrap();
        let nested_err = GlobalInstallsDirectory::open_or_create(&root).unwrap_err();
        assert!(nested_err.to_string().contains("global install directory"));
        assert!(!victim.path().join("installs").exists());

        // World-writable target behind a user-owned LPM_HOME symlink must be refused.
        {
            use std::os::unix::fs::PermissionsExt as _;
            let ww_target = TempDir::new().unwrap();
            std::fs::set_permissions(ww_target.path(), std::fs::Permissions::from_mode(0o777))
                .unwrap();
            let ww_home = parent.path().join("world-writable-home");
            symlink(ww_target.path(), &ww_home).unwrap();
            let ww_root = LpmRoot::from_dir(&ww_home);
            let ww_read_err = super::open_global_directory(&ww_root).unwrap_err();
            assert!(
                ww_read_err.to_string().contains("world-writable"),
                "read path must reject world-writable symlinked LPM_HOME target: {ww_read_err}"
            );
            let ww_write_err = GlobalInstallsDirectory::open_or_create(&ww_root).unwrap_err();
            assert!(
                ww_write_err.to_string().contains("world-writable"),
                "write path must reject world-writable symlinked LPM_HOME target: {ww_write_err}"
            );
            let _ =
                std::fs::set_permissions(ww_target.path(), std::fs::Permissions::from_mode(0o700));
        }

        // Dangling symlink at LPM_HOME must be refused without creating the target.
        let missing_target = parent.path().join("does-not-exist");
        let dangling_home = parent.path().join("dangling-home");
        symlink(&missing_target, &dangling_home).unwrap();
        let dangling_err =
            GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(&dangling_home))
                .unwrap_err();
        assert!(dangling_err.to_string().contains("dangling LPM home"));
        assert!(!missing_target.exists());

        // Symlink to a regular file at LPM_HOME must be refused.
        let regular_file = parent.path().join("not-a-dir");
        std::fs::write(&regular_file, "file").unwrap();
        let file_home = parent.path().join("file-home");
        symlink(&regular_file, &file_home).unwrap();
        let file_err =
            GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(&file_home)).unwrap_err();
        assert!(file_err.to_string().contains("LPM home directory"));
    }

    #[cfg(unix)]
    #[test]
    fn open_or_create_refuses_symlinked_global_directory_without_touching_target() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        symlink(victim.path(), home.path().join("global")).unwrap();

        let error =
            GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(home.path())).unwrap_err();

        assert!(error.to_string().contains("global install directory"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
        assert!(!victim.path().join("installs").exists());
    }

    #[cfg(unix)]
    #[test]
    fn state_guard_refuses_symlinked_bin_directory_without_touching_target() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        symlink(victim.path(), home.path().join("bin")).unwrap();

        let error =
            GlobalStateDirectories::open_or_create(&LpmRoot::from_dir(home.path())).unwrap_err();

        assert!(error.to_string().contains("global bin directory"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn state_guard_refuses_symlinked_links_directory_without_touching_target() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        std::fs::create_dir(home.path().join("global")).unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        symlink(victim.path(), home.path().join("global/links")).unwrap();

        let error =
            GlobalStateDirectories::open_or_create(&LpmRoot::from_dir(home.path())).unwrap_err();

        assert!(error.to_string().contains("global links directory"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_or_create_refuses_symlinked_installs_directory_without_touching_target() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        std::fs::create_dir(home.path().join("global")).unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        symlink(victim.path(), home.path().join("global/installs")).unwrap();

        let error =
            GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(home.path())).unwrap_err();

        assert!(error.to_string().contains("global installs directory"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_or_create_install_refuses_symlinked_install_root_without_touching_target() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        let installs =
            GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(home.path())).unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        symlink(victim.path(), home.path().join("global/installs/pkg@1.0.0")).unwrap();

        let error = installs
            .open_or_create_install(OsStr::new("pkg@1.0.0"))
            .unwrap_err();

        assert!(error.to_string().contains("global install root"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_install_refuses_replaced_symlink_without_removing_target() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        let installs =
            GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(home.path())).unwrap();
        let leaf = OsStr::new("pkg@1.0.0");
        installs.open_or_create_install(leaf).unwrap();
        std::fs::remove_dir(home.path().join("global/installs/pkg@1.0.0")).unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        symlink(victim.path(), home.path().join("global/installs/pkg@1.0.0")).unwrap();

        let error = installs.open_install_if_exists(leaf).unwrap_err();

        assert!(error.to_string().contains("global install root"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
    }

    #[test]
    fn remove_all_deletes_only_the_retained_install_directory() {
        let home = TempDir::new().unwrap();
        let installs =
            GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(home.path())).unwrap();
        let install = installs
            .open_or_create_install(OsStr::new("pkg@1.0.0"))
            .unwrap();
        install.as_dir().create_dir("nested").unwrap();
        install.as_dir().write("nested/file", "contents").unwrap();

        install.remove_all().unwrap();

        assert!(!home.path().join("global/installs/pkg@1.0.0").exists());
        assert!(home.path().join("global/installs").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_owner_only_state_dir_tightens_world_writable_ancestors_under_lpm_home() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = TempDir::new().unwrap();
        let lpm_root = parent.path().join("lpm-home");
        let store_dir = lpm_root.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::set_permissions(&lpm_root, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        let target = store_dir.join("v2").join("objects");
        super::ensure_owner_only_state_dir(&lpm_root, &target).unwrap();

        let root_mode = std::fs::symlink_metadata(&lpm_root)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            root_mode & 0o022,
            0,
            "lpm_root must not remain group/world writable: {root_mode:o}"
        );

        for dir in [&store_dir, &store_dir.join("v2"), &target] {
            let mode = std::fs::symlink_metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o700,
                "expected 0700 on {}, got {mode:o}",
                dir.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_owner_only_state_dir_supports_symlinked_lpm_home_and_rejects_intermediate_symlinks() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = TempDir::new().unwrap();
        let real_home = parent.path().join("disk-lpm-home");
        let linked_home = parent.path().join("lpm-link");
        let victim = parent.path().join("victim");
        std::fs::create_dir_all(&real_home).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&real_home, &linked_home).unwrap();

        let valid_target = linked_home.join("store").join("v2");
        super::ensure_owner_only_state_dir(&linked_home, &valid_target).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(real_home.join("store/v2"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let intermediate_link = linked_home.join("security");
        symlink(&victim, &intermediate_link).unwrap();
        let escaped = intermediate_link.join("nested");
        let err = super::ensure_owner_only_state_dir(&linked_home, &escaped).unwrap_err();
        assert!(
            matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)),
            "expected symlink refusal error, got: {err:?}"
        );
        assert!(
            !victim.join("nested").exists(),
            "intermediate symlink must never be created through"
        );
        assert_eq!(
            std::fs::symlink_metadata(&victim)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_owner_only_state_dir_leaves_external_directories_untouched() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = TempDir::new().unwrap();
        let lpm_root = parent.path().join("lpm-home");
        let external = parent.path().join("project").join(".lpm");
        std::fs::create_dir_all(&external).unwrap();
        std::fs::set_permissions(&external, std::fs::Permissions::from_mode(0o755)).unwrap();

        super::ensure_owner_only_state_dir(&lpm_root, &external).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&external)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_owner_only_store_dir_supports_user_owned_store_and_v2_symlinks_and_rejects_unsafe_targets()
     {
        use std::os::unix::fs::PermissionsExt as _;

        // Symlinked `~/.lpm/store` pointing to a user-owned 0o755 directory is accepted and tightened.
        let parent = TempDir::new().unwrap();
        let lpm_root = parent.path().join("lpm-home");
        let ext_store = parent.path().join("ext-store");
        std::fs::create_dir_all(&lpm_root).unwrap();
        std::fs::create_dir_all(&ext_store).unwrap();
        std::fs::set_permissions(&ext_store, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&ext_store, lpm_root.join("store")).unwrap();

        let handled = super::ensure_owner_only_store_dir(
            &lpm_root,
            &lpm_root.join("store").join("v2").join("objects"),
        )
        .unwrap();
        assert!(handled);
        assert_eq!(
            std::fs::symlink_metadata(&ext_store)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(ext_store.join("v2/objects"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // Symlinked `~/.lpm/store/v2` pointing to a user-owned 0o755 directory is accepted and tightened.
        let lpm_root_v2 = parent.path().join("lpm-home-v2");
        let ext_v2 = parent.path().join("ext-v2");
        std::fs::create_dir_all(lpm_root_v2.join("store")).unwrap();
        std::fs::create_dir_all(&ext_v2).unwrap();
        std::fs::set_permissions(&ext_v2, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&ext_v2, lpm_root_v2.join("store/v2")).unwrap();

        let handled_v2 =
            super::ensure_owner_only_store_dir(&lpm_root_v2, &lpm_root_v2.join("store/v2/links"))
                .unwrap();
        assert!(handled_v2);
        assert_eq!(
            std::fs::symlink_metadata(&ext_v2)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(ext_v2.join("links"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // World-writable target for `~/.lpm/store` is refused without chmodding or creating inside it.
        let lpm_root_ww = parent.path().join("lpm-home-ww");
        let ext_ww = parent.path().join("ext-ww");
        std::fs::create_dir_all(&lpm_root_ww).unwrap();
        std::fs::create_dir_all(&ext_ww).unwrap();
        std::fs::set_permissions(&ext_ww, std::fs::Permissions::from_mode(0o777)).unwrap();
        symlink(&ext_ww, lpm_root_ww.join("store")).unwrap();

        let err =
            super::ensure_owner_only_store_dir(&lpm_root_ww, &lpm_root_ww.join("store/v2/objects"))
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!ext_ww.join("v2").exists());
        assert_eq!(
            std::fs::symlink_metadata(&ext_ww)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o777
        );

        // User-owned group-writable (`0o775`, common under umask 002) target is tightened to `0o700`.
        let lpm_root_gw = parent.path().join("lpm-home-gw");
        let ext_gw = parent.path().join("ext-gw");
        std::fs::create_dir_all(&lpm_root_gw).unwrap();
        std::fs::create_dir_all(&ext_gw).unwrap();
        std::fs::set_permissions(&ext_gw, std::fs::Permissions::from_mode(0o775)).unwrap();
        symlink(&ext_gw, lpm_root_gw.join("store")).unwrap();

        let handled_gw =
            super::ensure_owner_only_store_dir(&lpm_root_gw, &lpm_root_gw.join("store/v2/objects"))
                .unwrap();
        assert!(handled_gw);
        assert_eq!(
            std::fs::symlink_metadata(&ext_gw)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(ext_gw.join("v2/objects"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // Symlinked `security/` remains refused by `ensure_owner_only_state_dir` and `ensure_owner_only_store_dir`.
        let sec_victim = parent.path().join("sec-victim");
        std::fs::create_dir_all(&sec_victim).unwrap();
        std::fs::set_permissions(&sec_victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&sec_victim, lpm_root.join("security")).unwrap();
        let err_state =
            super::ensure_owner_only_state_dir(&lpm_root, &lpm_root.join("security/certs"))
                .unwrap_err();
        assert!(matches!(
            err_state.raw_os_error(),
            Some(libc::ELOOP) | Some(libc::ENOTDIR)
        ));
        assert!(!sec_victim.join("certs").exists());
    }

    #[cfg(unix)]
    #[test]
    fn store_symlink_rejects_foreign_symlink_uid_and_foreign_target_uid_without_chmod() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let parent = TempDir::new().unwrap();
        let lpm_root = parent.path().join("lpm-home");
        let ext_store = parent.path().join("ext-store");
        std::fs::create_dir_all(&lpm_root).unwrap();
        std::fs::create_dir_all(&ext_store).unwrap();
        std::fs::set_permissions(&ext_store, std::fs::Permissions::from_mode(0o775)).unwrap();
        let link = lpm_root.join("store");
        symlink(&ext_store, &link).unwrap();

        let actual_uid = std::fs::symlink_metadata(&link).unwrap().uid();
        let other_uid = actual_uid.wrapping_add(1);

        // Symlink itself owned by another user is refused even when target is user-owned.
        let link_err = super::resolve_and_tighten_user_owned_store_symlink_for_uid(
            &link, other_uid, actual_uid,
        )
        .unwrap_err();
        assert_eq!(link_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::symlink_metadata(&ext_store)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o775
        );

        // Target owned by another user is refused even when symlink UID matches expected UID.
        let target_err = super::resolve_and_tighten_user_owned_store_symlink_for_uid(
            &link, other_uid, other_uid,
        )
        .unwrap_err();
        assert_eq!(target_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::symlink_metadata(&ext_store)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o775
        );
    }

    #[cfg(unix)]
    #[test]
    fn relative_inside_lpm_root_handles_parent_prefix_alias_in_both_directions() {
        let parent = TempDir::new().unwrap();
        let real_base = parent.path().join("real-base");
        let alias_base = parent.path().join("alias-base");
        std::fs::create_dir_all(real_base.join("lpm-home")).unwrap();
        symlink(&real_base, &alias_base).unwrap();

        let canonical_root = std::fs::canonicalize(real_base.join("lpm-home")).unwrap();
        let aliased_root = alias_base.join("lpm-home");

        // Canonical root + aliased target (e.g. macOS `/private/var` root + `/var` target)
        let rel_forward = super::relative_inside_lpm_root(
            &canonical_root,
            &aliased_root.join("store/v2/objects"),
        );
        assert_eq!(
            rel_forward,
            Some(std::path::PathBuf::from("store/v2/objects"))
        );

        // Aliased root + canonical target (e.g. macOS `/var` root + `/private/var` target)
        let rel_reverse = super::relative_inside_lpm_root(
            &aliased_root,
            &canonical_root.join("store/v2/objects"),
        );
        assert_eq!(
            rel_reverse,
            Some(std::path::PathBuf::from("store/v2/objects"))
        );

        // Symlink inside `lpm_root` must still resolve to its relative path rather than escaping.
        let victim = parent.path().join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        symlink(&victim, canonical_root.join("security")).unwrap();
        let rel_inner_link =
            super::relative_inside_lpm_root(&canonical_root, &aliased_root.join("security/nested"));
        assert_eq!(
            rel_inner_link,
            Some(std::path::PathBuf::from("security/nested"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn global_state_directories_creates_owner_only_dirs_and_tightens_existing_group_writable_dirs()
    {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = TempDir::new().unwrap();
        let home = parent.path().join("fresh-home");
        let root = LpmRoot::from_dir(&home);
        let _dirs = GlobalStateDirectories::open_or_create(&root).unwrap();

        for dir in [
            root.global_root(),
            root.global_installs(),
            root.global_root().join("links"),
            root.bin_dir(),
        ] {
            let mode = std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o700,
                "expected 0700 on {}, got {mode:04o}",
                dir.display()
            );
        }

        // Existing user-owned 0775 directories (e.g. created under umask 0002
        // by prior releases or install.sh) must be tightened in place.
        let legacy_home = parent.path().join("legacy-home");
        let legacy_global = legacy_home.join("global");
        let legacy_bin = legacy_home.join("bin");
        std::fs::create_dir_all(&legacy_global).unwrap();
        std::fs::create_dir_all(&legacy_bin).unwrap();
        std::fs::set_permissions(&legacy_global, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::fs::set_permissions(&legacy_bin, std::fs::Permissions::from_mode(0o775)).unwrap();

        let _opened = GlobalStateDirectories::open_or_create(&LpmRoot::from_dir(&legacy_home))
            .expect("existing user-owned 0775 directories must be tightened");
        for dir in [&legacy_global, &legacy_bin] {
            let mode = std::fs::symlink_metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode & 0o022,
                0,
                "group/other write bits must be stripped on {}, got {mode:04o}",
                dir.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn global_state_directories_refuses_world_writable_dirs() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = TempDir::new().unwrap();
        let unsafe_home = parent.path().join("world-writable-home");
        let unsafe_global = unsafe_home.join("global");
        std::fs::create_dir_all(&unsafe_global).unwrap();
        std::fs::set_permissions(&unsafe_global, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err =
            GlobalStateDirectories::open_or_create(&LpmRoot::from_dir(&unsafe_home)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&unsafe_global.display().to_string()) && msg.contains("chmod 700"),
            "expected world-writable refusal naming path and chmod 700, got: {msg}"
        );
    }
}
