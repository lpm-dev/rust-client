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
        ensure_real_lpm_home(root)?;
        let home = cap_std::fs::Dir::open_ambient_dir(root.root(), cap_std::ambient_authority())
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
        ensure_real_lpm_home(root)?;
        let home = cap_std::fs::Dir::open_ambient_dir(root.root(), cap_std::ambient_authority())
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
/// open it: never through a link in place of the home or the folder.
/// `Ok(None)` when either doesn't exist yet.
pub fn open_global_directory(root: &LpmRoot) -> Result<Option<cap_std::fs::Dir>, LpmError> {
    match std::fs::symlink_metadata(root.root()) {
        Ok(metadata) if crate::is_symlink_or_junction(&metadata) || !metadata.is_dir() => {
            return Err(LpmError::Io(std::io::Error::other(format!(
                "refusing LPM home directory that is not a real directory: {}",
                root.root().display()
            ))));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(contextual_io_error(
                error,
                "LPM home directory",
                root.root(),
                "inspect",
            ));
        }
    }
    let home = cap_std::fs::Dir::open_ambient_dir(root.root(), cap_std::ambient_authority())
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
    ensure_real_lpm_home(root)?;
    let home = cap_std::fs::Dir::open_ambient_dir(root.root(), cap_std::ambient_authority())
        .map_err(|error| contextual_io_error(error, "LPM home directory", root.root(), "open"))?;
    open_or_create_directory(
        &home,
        OsStr::new("global"),
        &root.global_root(),
        "global install directory",
    )
}

fn ensure_real_lpm_home(root: &LpmRoot) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(root.root()) {
        Ok(metadata) if crate::is_symlink_or_junction(&metadata) || !metadata.is_dir() => {
            return Err(LpmError::Io(std::io::Error::other(format!(
                "refusing LPM home directory that is not a real directory: {}",
                root.root().display()
            ))));
        }
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(contextual_io_error(
                error,
                "LPM home directory",
                root.root(),
                "inspect",
            ));
        }
    }
    ensure_owner_only_dir(root.root())
        .map_err(|error| contextual_io_error(error, "LPM home directory", root.root(), "create"))?;
    let metadata = std::fs::symlink_metadata(root.root()).map_err(|error| {
        contextual_io_error(error, "LPM home directory", root.root(), "inspect")
    })?;
    if crate::is_symlink_or_junction(&metadata) || !metadata.is_dir() {
        return Err(LpmError::Io(std::io::Error::other(format!(
            "refusing LPM home directory that is not a real directory: {}",
            root.root().display()
        ))));
    }
    Ok(())
}

/// Create `dir` (and any missing parents) with owner-only `0o700` permissions
/// on Unix, and tighten `dir` itself (and every ancestor down from `lpm_root`
/// when `dir` lives inside `lpm_root`) to `0o700` via `fchmod` on a verified
/// non-symlink directory handle owned by the current effective user.
pub fn ensure_owner_only_state_dir(lpm_root: &Path, target: &Path) -> std::io::Result<()> {
    create_dir_all_owner_only(target)?;
    #[cfg(unix)]
    {
        if let Ok(rel) = target.strip_prefix(lpm_root) {
            let mut cursor = lpm_root.to_path_buf();
            tighten_dir_if_owned(&cursor)?;
            for component in rel.components() {
                cursor.push(component);
                tighten_dir_if_owned(&cursor)?;
            }
            return Ok(());
        }
        if let (Ok(canon_root), Ok(canon_target)) = (
            std::fs::canonicalize(lpm_root),
            std::fs::canonicalize(target),
        ) && let Ok(rel) = canon_target.strip_prefix(&canon_root)
        {
            let mut cursor = canon_root;
            tighten_dir_if_owned(&cursor)?;
            for component in rel.components() {
                cursor.push(component);
                tighten_dir_if_owned(&cursor)?;
            }
            return Ok(());
        }
        tighten_dir_if_owned(target)?;
    }
    #[cfg(not(unix))]
    let _ = lpm_root;
    Ok(())
}

/// Create `dir` with `0o700` mode on Unix and tighten `dir` itself if owned
/// by the current effective user.
pub fn ensure_owner_only_dir(dir: &Path) -> std::io::Result<()> {
    create_dir_all_owner_only(dir)?;
    #[cfg(unix)]
    tighten_dir_if_owned(dir)?;
    Ok(())
}

fn create_dir_all_owner_only(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

#[cfg(unix)]
fn tighten_dir_if_owned(dir: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let meta = file.metadata()?;
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() == euid && (meta.permissions().mode() & 0o077) != 0 {
        // SAFETY: `file` is an open directory fd verified non-symlink and owned by euid.
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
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
        Ok(directory) => return Ok(directory),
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

    match parent.create_dir(Path::new(component)) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(contextual_io_error(error, role, display, "create")),
    }
    parent
        .open_dir_nofollow(Path::new(component))
        .map_err(|error| {
            contextual_io_error(
                error,
                role,
                display,
                "open without following filesystem links",
            )
        })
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
    fn open_or_create_refuses_symlinked_lpm_home_without_touching_target() {
        let parent = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        let home = parent.path().join("lpm-home");
        symlink(victim.path(), &home).unwrap();

        let error = GlobalInstallsDirectory::open_or_create(&LpmRoot::from_dir(&home)).unwrap_err();

        assert!(error.to_string().contains("LPM home directory"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
        assert!(!victim.path().join("global").exists());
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

        for dir in [&lpm_root, &store_dir, &store_dir.join("v2"), &target] {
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
    fn ensure_owner_only_state_dir_refuses_symlinked_leaf_without_chmodding_target() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = TempDir::new().unwrap();
        let lpm_root = parent.path().join("lpm-home");
        let victim = parent.path().join("victim");
        std::fs::create_dir_all(&lpm_root).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = lpm_root.join("store");
        symlink(&victim, &link).unwrap();

        let err = super::ensure_owner_only_state_dir(&lpm_root, &link).unwrap_err();
        assert!(
            err.kind() == std::io::ErrorKind::InvalidInput
                || err.raw_os_error() == Some(libc::ELOOP)
                || err.raw_os_error() == Some(libc::ENOTDIR),
            "unexpected error for symlinked state dir: {err:?}"
        );
        let victim_mode = std::fs::symlink_metadata(&victim)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(victim_mode, 0o755);
    }
}
