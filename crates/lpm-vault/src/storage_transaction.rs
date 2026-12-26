use std::ffi::OsStr;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
#[cfg(target_os = "macos")]
use lpm_common::macos_acl;

const TRANSACTION_LOCK_NAME: &str = ".vault-keychain.lock";

#[cfg(target_os = "macos")]
fn clear_extended_acl_if_present(handle: impl std::os::fd::AsFd) -> std::io::Result<()> {
    if macos_acl::has_extended_acl(&handle)? {
        macos_acl::clear_extended_acl(handle)?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// How often this thread has listed a directory to match an entry's exact name.
    pub(crate) static ENTRY_LISTINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// Every directory this thread synced, in order.
    pub(crate) static DIRECTORY_SYNCS: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    /// How many files this thread synced through the unsynced-directory writer.
    pub(crate) static FILE_SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many directory entries this thread's listings returned.
    pub(crate) static ENTRIES_VISITED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_file_sync() {
    FILE_SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
}

#[cfg(test)]
static FORCE_DIRECTORY_SYNC_FAILURE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    /// The label of the one directory sync this thread fails, once.
    pub(crate) static FAIL_DIRECTORY_SYNC_OF: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

struct HomePrivacyCheck {
    directory: Arc<Dir>,
    display: PathBuf,
    /// Lazily evaluated on write paths (`refuse_if_exposed`) so read-only vault
    /// transactions skip volume privacy (`fstatfs`) syscalls.
    unprotected: OnceLock<Option<Arc<str>>>,
}

#[derive(Clone)]
pub(crate) struct VaultStorageDirectory {
    directory: Arc<Dir>,
    display: PathBuf,
    /// Why git could commit what is written here, which refuses writes.
    exposed: Option<Arc<str>>,
    /// Lazy privacy check against the LPM home directory, shared with child dirs.
    home_privacy: Arc<HomePrivacyCheck>,
}

impl VaultStorageDirectory {
    fn open_lpm() -> Result<Self, String> {
        let root = crate::lpm_root_dir().ok_or_else(|| "no home directory".to_owned())?;
        Self::open_root(&root)
    }

    /// Opens an existing LPM home directory read-only without creating any
    /// directories, acquiring locks, or mutating permissions.
    pub(crate) fn open_existing_lpm_readonly() -> Result<Option<Self>, String> {
        let root = crate::lpm_root_dir().ok_or_else(|| "no home directory".to_owned())?;
        let (Some(parent_path), Some(name)) = (root.parent(), root.file_name()) else {
            return Err(format!(
                "the LPM home must name a directory: {}",
                root.display()
            ));
        };
        let parent = match Dir::open_ambient_dir(parent_path, ambient_authority()) {
            Ok(parent) => parent,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "failed to open the LPM home's parent directory {}: {error}",
                    parent_path.display()
                ));
            }
        };
        let Some((directory, display)) =
            Self::open_existing_dir_handle_readonly(&parent, parent_path, name)?
        else {
            return Ok(None);
        };
        let directory = Arc::new(directory);
        let home_privacy = Arc::new(HomePrivacyCheck {
            directory: Arc::clone(&directory),
            display: display.clone(),
            unprotected: OnceLock::new(),
        });
        Ok(Some(Self {
            directory,
            display,
            exposed: None,
            home_privacy,
        }))
    }

    fn open_existing_dir_handle_readonly(
        parent: &Dir,
        parent_path: &Path,
        name: &OsStr,
    ) -> Result<Option<(Dir, PathBuf)>, String> {
        let display = parent_path.join(name);
        let directory = match parent.open_dir_nofollow(name) {
            Ok(dir) => dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "refusing vault directory that is not a real directory at {}: {error}",
                    display.display()
                ));
            }
        };
        let metadata = directory
            .dir_metadata()
            .map_err(|error| format!("failed to inspect {}: {error}", display.display()))?;
        if !metadata.is_dir() || metadata_is_link_or_reparse(&metadata) {
            return Err(format!(
                "refusing vault directory that is not a real directory at {}",
                display.display()
            ));
        }
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt as _;
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(format!(
                    "refusing vault directory not owned by the current user at {}",
                    display.display()
                ));
            }
        }
        Ok(Some((directory, display)))
    }

    /// Opens an existing child directory read-only without creating it or
    /// modifying permissions/ACLs.
    pub(crate) fn open_existing_directory_readonly(
        &self,
        name: &str,
    ) -> Result<Option<Self>, String> {
        validate_name(OsStr::new(name))?;
        let Some((directory, display)) = Self::open_existing_dir_handle_readonly(
            &self.directory,
            &self.display,
            OsStr::new(name),
        )?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            directory: Arc::new(directory),
            display,
            exposed: self.exposed.clone(),
            home_privacy: Arc::clone(&self.home_privacy),
        }))
    }

    fn open_root(root: &Path) -> Result<Self, String> {
        let (Some(parent_path), Some(name)) = (root.parent(), root.file_name()) else {
            return Err(format!(
                "the LPM home must name a directory: {}",
                root.display()
            ));
        };
        std::fs::create_dir_all(parent_path).map_err(|error| {
            format!(
                "failed to create the LPM home's parent directory {}: {error}",
                parent_path.display()
            )
        })?;
        let parent = Dir::open_ambient_dir(parent_path, ambient_authority()).map_err(|error| {
            format!(
                "failed to open the LPM home's parent directory {}: {error}",
                parent_path.display()
            )
        })?;
        let (directory, display) = Self::open_or_create_dir_handle(&parent, parent_path, name)?;
        let directory = Arc::new(directory);
        let exposed = lpm_common::keep_lpm_home_ignored_in(&directory, &display)
            .err()
            .map(Arc::from);
        let home_privacy = Arc::new(HomePrivacyCheck {
            directory: Arc::clone(&directory),
            display: display.clone(),
            unprotected: OnceLock::new(),
        });
        Ok(Self {
            directory,
            display,
            exposed,
            home_privacy,
        })
    }

    pub(crate) fn open_or_create_directory(&self, name: &str) -> Result<Self, String> {
        validate_name(OsStr::new(name))?;
        let (directory, display) =
            Self::open_or_create_dir_handle(&self.directory, &self.display, OsStr::new(name))?;
        Ok(Self {
            directory: Arc::new(directory),
            display,
            exposed: self.exposed.clone(),
            home_privacy: Arc::clone(&self.home_privacy),
        })
    }

    fn refuse_if_exposed(&self) -> Result<(), String> {
        if let Some(reason) = &self.exposed {
            return Err(format!(
                "{reason}, so git could commit the local env secrets saved there; point LPM_HOME at a directory of its own"
            ));
        }
        let unprotected = self.home_privacy.unprotected.get_or_init(|| {
            lpm_common::keep_lpm_home_private_in(
                &self.home_privacy.directory,
                &self.home_privacy.display,
            )
            .err()
            .map(Arc::from)
        });
        match unprotected {
            Some(reason) => Err(format!(
                "{reason}, so LPM won't save local env secrets there; point LPM_HOME at a folder on an NTFS drive"
            )),
            None => Ok(()),
        }
    }

    fn open_or_create_dir_handle(
        parent: &Dir,
        parent_display: &Path,
        name: &OsStr,
    ) -> Result<(Dir, PathBuf), String> {
        validate_name(name)?;
        let display = parent_display.join(name);
        let directory = match parent.open_dir_nofollow(name) {
            Ok(directory) => directory,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                let builder = {
                    use cap_std::fs::DirBuilderExt as _;
                    let mut builder = cap_std::fs::DirBuilder::new();
                    builder.mode(0o700);
                    builder
                };
                #[cfg(not(unix))]
                let builder = cap_std::fs::DirBuilder::new();
                match parent.create_dir_with(name, &builder) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => {
                        return Err(format!(
                            "failed to create protected vault directory {}: {error}",
                            display.display()
                        ));
                    }
                }
                parent.open_dir_nofollow(name).map_err(|error| {
                    format!(
                        "refusing vault directory that is not a real directory at {}: {error}",
                        display.display()
                    )
                })?
            }
            Err(error) => {
                return Err(format!(
                    "refusing vault directory that is not a real directory at {}: {error}",
                    display.display()
                ));
            }
        };

        let metadata = directory
            .dir_metadata()
            .map_err(|error| format!("failed to inspect {}: {error}", display.display()))?;
        if !metadata.is_dir() || metadata_is_link_or_reparse(&metadata) {
            return Err(format!(
                "refusing vault directory that is not a real directory at {}",
                display.display()
            ));
        }
        #[cfg(unix)]
        {
            use cap_std::fs::{MetadataExt as _, Permissions, PermissionsExt as _};

            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(format!(
                    "refusing vault directory not owned by the current user at {}",
                    display.display()
                ));
            }
            #[cfg(target_os = "macos")]
            clear_extended_acl_if_present(&directory).map_err(|error| {
                format!(
                    "failed to remove extended access control from {}: {error}",
                    display.display()
                )
            })?;
            if metadata.permissions().mode() & 0o7777 != 0o700 {
                directory
                    .set_permissions(".", Permissions::from_mode(0o700))
                    .map_err(|error| format!("failed to secure {}: {error}", display.display()))?;
            }
        }
        #[cfg(windows)]
        windows_security::protect_directory(&directory)
            .map_err(|error| format!("failed to secure {}: {error}", display.display()))?;

        Ok((directory, display))
    }

    fn open_lock(&self, name: &str, label: &str) -> Result<std::fs::File, String> {
        validate_name(OsStr::new(name))?;
        let name = OsStr::new(name);
        let mut options = OpenOptions::new();
        options
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .follow(FollowSymlinks::No)
            .nonblock(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
            };

            options
                .access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        let file = {
            const TRANSIENT_NOT_FOUND_RETRIES: usize = 2;
            let mut retries = 0;
            loop {
                match self.directory.open_with(name, &options) {
                    Ok(file) => break file,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            && retries < TRANSIENT_NOT_FOUND_RETRIES =>
                    {
                        retries += 1;
                    }
                    Err(error) => return Err(format!("failed to open {label}: {error}")),
                }
            }
        };
        let metadata = self.validate_regular_file(&file, name, true)?;
        #[cfg(unix)]
        {
            use cap_std::fs::{Permissions, PermissionsExt as _};
            if metadata.permissions().mode() & 0o7777 != 0o600 {
                file.set_permissions(Permissions::from_mode(0o600))
                    .map_err(|error| format!("failed to secure {label}: {error}"))?;
            }
        }
        #[cfg(not(unix))]
        let _ = metadata;
        let file = file.into_std();
        self.validate_lock_path(&file, name, label)?;
        Ok(file)
    }

    #[cfg(unix)]
    fn validate_directory_path(&self) -> Result<(), String> {
        use cap_std::fs::{MetadataExt as _, PermissionsExt as _};
        use std::os::unix::fs::MetadataExt as _;

        let descriptor = self.directory.dir_metadata().map_err(|error| {
            format!("failed to inspect protected vault directory descriptor: {error}")
        })?;
        let path = std::fs::symlink_metadata(&self.display).map_err(|error| {
            format!(
                "failed to inspect protected vault directory path {}: {error}",
                self.display.display()
            )
        })?;
        if !descriptor.is_dir()
            || path.file_type().is_symlink()
            || !path.is_dir()
            || descriptor.uid() != unsafe { libc::geteuid() }
            || path.uid() != unsafe { libc::geteuid() }
            || descriptor.permissions().mode() & 0o777 != 0o700
            || path.mode() & 0o777 != 0o700
            || descriptor.dev() != path.dev()
            || descriptor.ino() != path.ino()
        {
            return Err(format!(
                "protected vault directory path changed at {}",
                self.display.display()
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the Unix implementation, which checks the directory"
    )]
    fn validate_directory_path(&self) -> Result<(), String> {
        Ok(())
    }

    #[cfg(unix)]
    fn validate_lock_path(
        &self,
        file: &std::fs::File,
        name: &OsStr,
        label: &str,
    ) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt as _;

        let descriptor = file
            .metadata()
            .map_err(|error| format!("failed to inspect {label} descriptor: {error}"))?;
        let path_name = self.display.join(name);
        let path = std::fs::symlink_metadata(&path_name)
            .map_err(|error| format!("failed to inspect {label} path: {error}"))?;
        if !descriptor.is_file()
            || path.file_type().is_symlink()
            || !path.is_file()
            || descriptor.uid() != unsafe { libc::geteuid() }
            || path.uid() != unsafe { libc::geteuid() }
            || descriptor.nlink() != 1
            || path.nlink() != 1
            || descriptor.mode() & 0o777 != 0o600
            || path.mode() & 0o777 != 0o600
            || descriptor.dev() != path.dev()
            || descriptor.ino() != path.ino()
        {
            return Err(format!("{label} path changed or is not owner-only"));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the Unix implementation, which checks the lock file"
    )]
    fn validate_lock_path(
        &self,
        _file: &std::fs::File,
        _name: &OsStr,
        _label: &str,
    ) -> Result<(), String> {
        Ok(())
    }

    pub(crate) fn read_owner_only_file(
        &self,
        name: &str,
        label: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        self.read_owner_only_file_capped(name, label, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
    }

    /// [`Self::read_owner_only_file`] for a file that may hold at most
    /// `limit` bytes, refused by its size before any is read.
    pub(crate) fn read_owner_only_file_capped(
        &self,
        name: &str,
        label: &str,
        limit: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        self.read_owner_only_file_within(name, label, limit)?
            .transpose()
            .map_err(|over| over.describe(label))
    }

    /// [`read_owner_only_file_capped`](Self::read_owner_only_file_capped),
    /// telling a file larger than `limit`, which its content decides, apart
    /// from a read that failed, which may work when tried again.
    pub(crate) fn read_owner_only_file_within(
        &self,
        name: &str,
        label: &str,
        limit: u64,
    ) -> Result<Option<Result<Vec<u8>, OverLimit>>, String> {
        validate_name(OsStr::new(name))?;
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Foundation::GENERIC_READ;
            use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

            options.access_mode(GENERIC_READ | READ_CONTROL | WRITE_DAC);
        }
        let file = match self.directory.open_with(name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("failed to open {label}: {error}")),
        };
        self.validate_regular_file(&file, OsStr::new(name), true)?;
        let path = self.display.join(name);
        match lpm_common::read_file_capped_from_open_file(file.into_std(), &path, limit) {
            Ok((data, _)) => Ok(Some(Ok(data))),
            Err(error @ lpm_common::BoundedReadError::TooLarge { .. }) => {
                Ok(Some(Err(OverLimit(error.to_string()))))
            }
            Err(error) => Err(format!("failed to read {label}: {error}")),
        }
    }

    /// Reads an existing regular file strictly read-only without mutating
    /// permissions, ACLs, or Windows DACLs.
    pub(crate) fn read_regular_file_readonly_capped(
        &self,
        name: &str,
        label: &str,
        limit: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        validate_name(OsStr::new(name))?;
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let file = match self.directory.open_with(name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("failed to open {label}: {error}")),
        };
        // On Unix, `owner_only = true` is strictly read-only (uid/mode/ACL
        // inspection); on Windows, `owner_only = true` calls `protect_file`
        // (WRITE_DAC), so pass `cfg!(unix)` to guarantee zero mutations.
        self.validate_regular_file(&file, OsStr::new(name), cfg!(unix))?;
        let path = self.display.join(name);
        match lpm_common::read_file_capped_from_open_file(file.into_std(), &path, limit) {
            Ok((data, _)) => Ok(Some(data)),
            Err(error) => Err(format!("failed to read {label}: {error}")),
        }
    }

    pub(crate) fn sha256_owner_only_file(
        &self,
        name: &str,
        label: &str,
    ) -> Result<Option<[u8; 32]>, String> {
        use sha2::Digest as _;

        validate_name(OsStr::new(name))?;
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Foundation::GENERIC_READ;
            use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

            options.access_mode(GENERIC_READ | READ_CONTROL | WRITE_DAC);
        }
        let file = match self.directory.open_with(name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("failed to open {label}: {error}")),
        };
        self.validate_regular_file(&file, OsStr::new(name), true)?;

        let limit = lpm_common::STATE_FILE_SIZE_CAP_BYTES;
        let mut reader = file.into_std().take(limit.saturating_add(1));
        let mut hasher = sha2::Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|error| format!("failed to read {label}: {error}"))?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > limit {
                return Err(format!("{label} exceeds the {limit}-byte limit"));
            }
            hasher.update(&buffer[..read]);
        }
        Ok(Some(hasher.finalize().into()))
    }

    pub(crate) fn write_owner_only_file(
        &self,
        name: &str,
        contents: &[u8],
        label: &str,
    ) -> Result<(), String> {
        self.refuse_if_exposed()?;
        validate_name(OsStr::new(name))?;
        validate_contents_size(contents, label)?;
        lpm_common::write_file_atomic_in_dir_with(
            &self.directory,
            OsStr::new(name),
            |file| -> std::io::Result<()> {
                #[cfg(unix)]
                {
                    use cap_std::fs::{Permissions, PermissionsExt as _};
                    #[cfg(target_os = "macos")]
                    clear_extended_acl_if_present(&*file)?;
                    file.set_permissions(Permissions::from_mode(0o600))?;
                }
                file.write_all(contents)?;
                file.sync_all()
            },
        )
        .map_err(|error| format!("failed to write {label}: {error}"))?;
        self.sync_after_mutation(label, "replacement")
    }

    pub(crate) fn write_owner_only_file_durable(
        &self,
        name: &str,
        contents: &[u8],
        label: &str,
    ) -> Result<(), String> {
        self.write_owner_only_file(name, contents, label)
    }

    /// [`Self::write_owner_only_file`] without syncing the directory, for a
    /// caller that syncs it once after several changes.
    pub(crate) fn write_owner_only_file_unsynced(
        &self,
        name: &str,
        contents: &[u8],
        label: &str,
    ) -> Result<(), String> {
        self.refuse_if_exposed()?;
        validate_name(OsStr::new(name))?;
        validate_contents_size(contents, label)?;
        #[cfg(test)]
        record_file_sync();
        lpm_common::write_file_atomic_in_dir_with(
            &self.directory,
            OsStr::new(name),
            |file| -> std::io::Result<()> {
                #[cfg(unix)]
                {
                    use cap_std::fs::{Permissions, PermissionsExt as _};
                    #[cfg(target_os = "macos")]
                    clear_extended_acl_if_present(&*file)?;
                    file.set_permissions(Permissions::from_mode(0o600))?;
                }
                file.write_all(contents)?;
                file.sync_all()
            },
        )
        .map_err(|error| format!("failed to write {label}: {error}"))
    }

    /// Persist the directory's entries, after changes that didn't.
    pub(crate) fn sync(&self, label: &str) -> Result<(), String> {
        self.sync_directory(label)
    }

    /// Rename `from` here over `to` in `destination`, without syncing either
    /// directory.
    pub(crate) fn rename_to(
        &self,
        from: &str,
        destination: &Self,
        to: &str,
        label: &str,
    ) -> Result<(), String> {
        destination.refuse_if_exposed()?;
        validate_name(OsStr::new(from))?;
        validate_name(OsStr::new(to))?;
        self.directory
            .rename(from, &destination.directory, to)
            .map_err(|error| format!("failed to move {label} into place: {error}"))
    }

    /// Remove `name` without syncing the directory. Returns whether it existed.
    pub(crate) fn remove_file_unsynced(&self, name: &str, label: &str) -> Result<bool, String> {
        validate_name(OsStr::new(name))?;
        match self.directory.remove_file(name) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!("failed to remove {label}: {error}")),
        }
    }

    /// The child directory `name`, when one exists; never creates it.
    pub(crate) fn open_existing_directory(&self, name: &str) -> Result<Option<Self>, String> {
        validate_name(OsStr::new(name))?;
        match self.directory.symlink_metadata(name) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(_) | Err(_) => {}
        }
        self.open_or_create_directory(name).map(Some)
    }

    /// Whether an entry named `name` exists, without listing the directory.
    pub(crate) fn entry_exists(&self, name: &str) -> Result<bool, String> {
        validate_name(OsStr::new(name))?;
        match self.directory.symlink_metadata(name) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!(
                "failed to inspect {}: {error}",
                self.display.join(name).display()
            )),
        }
    }

    /// Whether the regular file `name` exists, found without opening it;
    /// anything else there, such as a directory or a link, is refused, as a
    /// read of it is.
    pub(crate) fn regular_file_exists(&self, name: &str, label: &str) -> Result<bool, String> {
        validate_name(OsStr::new(name))?;
        match self.directory.symlink_metadata(name) {
            Ok(metadata) if metadata.is_file() => Ok(true),
            Ok(_) => Err(format!(
                "{label} {} isn't a regular file",
                self.display.join(name).display()
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!(
                "failed to inspect {}: {error}",
                self.display.join(name).display()
            )),
        }
    }

    /// Every entry's name, which must be UTF-8.
    pub(crate) fn entry_names(&self) -> Result<Vec<String>, String> {
        #[cfg(test)]
        ENTRY_LISTINGS.with(|listings| listings.set(listings.get() + 1));
        let entries = self.directory.entries().map_err(|error| {
            format!(
                "failed to inspect protected directory {}: {error}",
                self.display.display()
            )
        })?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "failed to inspect an entry in {}: {error}",
                    self.display.display()
                )
            })?;
            let name = entry.file_name().into_string().map_err(|_| {
                format!(
                    "protected directory {} has an entry whose name isn't UTF-8",
                    self.display.display()
                )
            })?;
            #[cfg(test)]
            ENTRIES_VISITED.with(|visited| visited.set(visited.get() + 1));
            names.push(name);
        }
        Ok(names)
    }

    /// Whether the directory has no entries, read from its first entry only.
    pub(crate) fn is_empty(&self) -> Result<bool, String> {
        let mut entries = self.directory.entries().map_err(|error| {
            format!(
                "failed to inspect protected directory {}: {error}",
                self.display.display()
            )
        })?;
        match entries.next() {
            None => Ok(true),
            Some(Ok(_)) => {
                #[cfg(test)]
                ENTRIES_VISITED.with(|visited| visited.set(visited.get() + 1));
                Ok(false)
            }
            Some(Err(error)) => Err(format!(
                "failed to inspect an entry in {}: {error}",
                self.display.display()
            )),
        }
    }

    /// Remove the empty child directory `name`, without syncing this one.
    pub(crate) fn remove_empty_directory(&self, name: &str, label: &str) -> Result<bool, String> {
        validate_name(OsStr::new(name))?;
        match self.directory.remove_dir(name) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!("failed to remove {label}: {error}")),
        }
    }

    fn sync_after_mutation(&self, label: &str, operation: &str) -> Result<(), String> {
        self.sync_directory(label).map_err(|error| {
            format!(
                "{operation} of {label} completed, but its durability is indeterminate: {error}"
            )
        })
    }

    #[cfg_attr(
        all(not(unix), not(test)),
        expect(
            clippy::unnecessary_wraps,
            reason = "Unix syncs the directory, which can fail"
        )
    )]
    fn sync_directory(&self, label: &str) -> Result<(), String> {
        #[cfg(test)]
        DIRECTORY_SYNCS.with(|syncs| syncs.borrow_mut().push(self.display.clone()));
        #[cfg(test)]
        if FAIL_DIRECTORY_SYNC_OF
            .with(|failing| failing.get() == Some(label) && failing.replace(None).is_some())
        {
            return Err(format!(
                "failed to persist {label}: injected directory sync failure"
            ));
        }
        #[cfg(test)]
        if FORCE_DIRECTORY_SYNC_FAILURE.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(format!(
                "failed to persist {label}: injected directory sync failure"
            ));
        }
        #[cfg(unix)]
        {
            let mut options = OpenOptions::new();
            options.read(true).follow(FollowSymlinks::No);
            let directory = self
                .directory
                .open_with(".", &options)
                .map_err(|error| format!("failed to open protected vault directory: {error}"))?;
            directory
                .sync_all()
                .map_err(|error| format!("failed to persist {label}: {error}"))?;
        }
        #[cfg(not(unix))]
        let _ = label;
        Ok(())
    }

    pub(crate) fn create_owner_only_file(
        &self,
        name: &str,
        contents: &[u8],
        label: &str,
    ) -> Result<bool, String> {
        self.refuse_if_exposed()?;
        validate_name(OsStr::new(name))?;
        validate_contents_size(contents, label)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No)
            .nonblock(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
            use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

            options.access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
        }
        let mut file = match self.directory.open_with(name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(error) => return Err(format!("failed to create {label}: {error}")),
        };
        #[cfg(target_os = "macos")]
        clear_extended_acl_if_present(&file)
            .map_err(|error| format!("failed to secure {label}: {error}"))?;
        let _ = self.validate_regular_file(&file, OsStr::new(name), true)?;
        if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
            let _ = self.directory.remove_file(name);
            return Err(format!("failed to initialize {label}: {error}"));
        }
        self.sync_after_mutation(label, "creation")?;
        Ok(true)
    }

    pub(crate) fn remove_file(&self, name: &str, label: &str) -> Result<bool, String> {
        validate_name(OsStr::new(name))?;
        match self.directory.remove_file(name) {
            Ok(()) => {
                self.sync_after_mutation(label, "deletion")?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!("failed to remove {label}: {error}")),
        }
    }

    pub(crate) fn remove_file_durable(&self, name: &str, label: &str) -> Result<bool, String> {
        self.remove_file(name, label)
    }

    pub(crate) fn display_path(&self, name: &str) -> PathBuf {
        self.display.join(name)
    }

    /// Whether an entry is named exactly `name`, byte for byte. A
    /// case-insensitive file system opens `name` for an entry that differs
    /// from it only in case; this tells them apart. The directory is listed
    /// only when something opens under `name`.
    pub(crate) fn contains_entry_named_exactly(&self, name: &str) -> Result<bool, String> {
        validate_name(OsStr::new(name))?;
        match self.directory.symlink_metadata(name) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Ok(_) | Err(_) => {}
        }
        #[cfg(test)]
        ENTRY_LISTINGS.with(|listings| listings.set(listings.get() + 1));
        let entries = self.directory.entries().map_err(|error| {
            format!(
                "failed to inspect protected directory {}: {error}",
                self.display.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "failed to inspect an entry in {}: {error}",
                    self.display.display()
                )
            })?;
            if entry.file_name() == OsStr::new(name) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn contains_file_with_extension(&self, extension: &str) -> Result<bool, String> {
        let entries = self.directory.entries().map_err(|error| {
            format!(
                "failed to inspect protected directory {}: {error}",
                self.display.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "failed to inspect an entry in {}: {error}",
                    self.display.display()
                )
            })?;
            if Path::new(&entry.file_name()).extension() == Some(OsStr::new(extension)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn validate_regular_file(
        &self,
        file: &cap_std::fs::File,
        name: &OsStr,
        owner_only: bool,
    ) -> Result<cap_std::fs::Metadata, String> {
        let metadata = file.metadata().map_err(|error| {
            format!(
                "failed to inspect protected file {}: {error}",
                self.display.join(name).display()
            )
        })?;
        if !metadata.is_file() || metadata_is_link_or_reparse(&metadata) {
            return Err(format!(
                "protected path is not a regular file: {}",
                self.display.join(name).display()
            ));
        }
        #[cfg(unix)]
        if owner_only {
            use cap_std::fs::{MetadataExt as _, PermissionsExt as _};

            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(format!(
                    "protected file is not owner-only: {}",
                    self.display.join(name).display()
                ));
            }
            #[cfg(target_os = "macos")]
            if macos_acl::has_extended_acl(file).map_err(|error| {
                format!(
                    "failed to inspect access control for protected file {}: {error}",
                    self.display.join(name).display()
                )
            })? {
                return Err(format!(
                    "protected file is not owner-only: {}",
                    self.display.join(name).display()
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = owner_only;
        #[cfg(windows)]
        if owner_only {
            windows_security::protect_file(file).map_err(|error| {
                format!(
                    "failed to secure protected file {}: {error}",
                    self.display.join(name).display()
                )
            })?;
        }
        Ok(metadata)
    }
}

pub(crate) fn with_vault_transaction<T>(
    operation: impl FnOnce(&VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    let _ = crate::use_file_vault_backend_checked()?;
    with_directory_transaction(
        VaultStorageDirectory::open_lpm()?,
        None::<fn() -> Result<(), String>>,
        operation,
    )
}

/// [`with_vault_transaction`] for the LPM home at `root`, for acceptance
/// tests that seed a home another process uses.
#[cfg(feature = "acceptance-test-hooks")]
pub(crate) fn with_vault_transaction_at<T>(
    root: &Path,
    operation: impl FnOnce(&VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    with_directory_transaction(
        VaultStorageDirectory::open_root(root)?,
        None::<fn() -> Result<(), String>>,
        operation,
    )
}

#[cfg(test)]
fn with_vault_transaction_before_lock<T>(
    before_lock: impl FnOnce() -> Result<(), String>,
    operation: impl FnOnce(&VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    with_directory_transaction(
        VaultStorageDirectory::open_lpm()?,
        Some(before_lock),
        operation,
    )
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct ActiveTransactionLock {
    directory: VaultStorageDirectory,
    lock: Option<lpm_common::SingleFileExclusiveLockHandle>,
    poisoned: bool,
    pin_depth: usize,
    release_generation: u64,
}

thread_local! {
    static ACTIVE_TRANSACTION_LOCK: std::cell::RefCell<Option<ActiveTransactionLock>> =
        const { std::cell::RefCell::new(None) };
}

struct ActiveTransactionLockGuard {
    previous: Option<ActiveTransactionLock>,
}

impl Drop for ActiveTransactionLockGuard {
    fn drop(&mut self) {
        ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
            *slot = self.previous.take();
        });
    }
}

/// Returns whether this thread currently holds `.vault-keychain.lock`.
#[inline]
pub(crate) fn is_vault_lock_held() -> bool {
    ACTIVE_TRANSACTION_LOCK
        .with_borrow(|slot| slot.as_ref().is_some_and(|active| active.lock.is_some()))
}

/// Returns how many times the active `.vault-keychain.lock` has been
/// temporarily released and reacquired.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[inline]
pub(crate) fn vault_lock_release_generation() -> u64 {
    ACTIVE_TRANSACTION_LOCK
        .with_borrow(|slot| slot.as_ref().map_or(0, |active| active.release_generation))
}

/// Verifies that if this thread entered a vault transaction lock, the lock is
/// still held and validated (not poisoned after a failed reacquire).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn ensure_vault_lock_healthy() -> Result<(), String> {
    ACTIVE_TRANSACTION_LOCK.with_borrow(|slot| match slot.as_ref() {
        None => Ok(()),
        Some(active) if active.poisoned || active.lock.is_none() => Err(
            "vault transaction lock was invalidated after a failed reacquire; refusing to mutate storage without a validated lock".to_owned(),
        ),
        Some(_) => Ok(()),
    })
}

/// RAII guard preventing [`with_vault_lock_released`] from dropping
/// `.vault-keychain.lock` while a transaction journal is open or during a
/// post-release base re-read.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct VaultLockPinGuard {
    active: bool,
}

impl Drop for VaultLockPinGuard {
    fn drop(&mut self) {
        if self.active {
            ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
                if let Some(active) = slot.as_mut() {
                    active.pin_depth = active.pin_depth.saturating_sub(1);
                }
            });
        }
    }
}

/// Pins `.vault-keychain.lock` so blocking helper calls inside its dynamic
/// extent never drop the lock (for example while a journal is active).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn enter_vault_lock_pin() -> VaultLockPinGuard {
    let active = ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
        if let Some(active) = slot.as_mut() {
            active.pin_depth += 1;
            true
        } else {
            false
        }
    });
    VaultLockPinGuard { active }
}

/// Runs `work` with `.vault-keychain.lock` pinned (never released).
#[cfg(all(test, unix))]
pub(crate) fn with_vault_lock_pinned<T>(work: impl FnOnce() -> T) -> T {
    let _pin = enter_vault_lock_pin();
    work()
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn reacquire_validated_vault_lock(
    directory: &VaultStorageDirectory,
) -> Result<lpm_common::SingleFileExclusiveLockHandle, String> {
    let lock_file = directory.open_lock(TRANSACTION_LOCK_NAME, "vault transaction lock")?;
    let verification_file = lock_file
        .try_clone()
        .map_err(|error| format!("failed to duplicate vault transaction lock: {error}"))?;
    let lock =
        lpm_common::acquire_single_file_exclusive_lock_from_file(lock_file).map_err(|error| {
            format!("failed to reacquire vault transaction lock after prompt: {error}")
        })?;
    directory.validate_directory_path()?;
    directory.validate_lock_path(
        &verification_file,
        OsStr::new(TRANSACTION_LOCK_NAME),
        "vault transaction lock",
    )?;
    Ok(lock)
}

/// Temporarily releases the home-wide `.vault-keychain.lock` around a blocking
/// approval prompt or broker round trip so other projects and LPM Vault are
/// never stalled while waiting for the user.
///
/// Never releases the lock when pinned (e.g. while a transaction journal is
/// open). Reacquires and revalidates the lock and directory path before
/// returning, poisoning the lock slot fail-closed if reacquisition or path
/// validation fails.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn with_vault_lock_released<T>(prompt: impl FnOnce() -> T) -> Result<T, String> {
    let action = ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
        let Some(active) = slot.as_mut() else {
            return Ok(None);
        };
        if active.poisoned {
            return Err(
                "vault transaction lock was invalidated after a previous lock validation failure"
                    .to_owned(),
            );
        }
        if active.pin_depth > 0 {
            // Keep the lock held while a journal is active or a post-release
            // base re-read is in progress.
            return Ok(None);
        }
        let Some(_released) = active.lock.take() else {
            return Err("vault transaction lock is not held".to_owned());
        };
        active.release_generation = active.release_generation.wrapping_add(1);
        Ok(Some(active.directory.clone()))
    })?;

    let Some(directory) = action else {
        return Ok(prompt());
    };

    struct PanicReacquireGuard {
        directory: VaultStorageDirectory,
        completed: bool,
    }
    impl Drop for PanicReacquireGuard {
        fn drop(&mut self) {
            if !self.completed {
                match reacquire_validated_vault_lock(&self.directory) {
                    Ok(lock) => {
                        ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
                            if let Some(active) = slot.as_mut() {
                                active.lock = Some(lock);
                            }
                        });
                        crate::companion::forget_all();
                        crate::fallback::forget_scoped_data_key();
                    }
                    Err(_) => {
                        ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
                            if let Some(active) = slot.as_mut() {
                                active.lock = None;
                                active.poisoned = true;
                            }
                        });
                    }
                }
            }
        }
    }

    let mut guard = PanicReacquireGuard {
        directory: directory.clone(),
        completed: false,
    };

    let output = prompt();
    guard.completed = true;

    match reacquire_validated_vault_lock(&directory) {
        Ok(lock) => {
            ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
                if let Some(active) = slot.as_mut() {
                    active.lock = Some(lock);
                }
            });
            crate::companion::forget_all();
            crate::fallback::forget_scoped_data_key();
            Ok(output)
        }
        Err(error) => {
            ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
                if let Some(active) = slot.as_mut() {
                    active.lock = None;
                    active.poisoned = true;
                }
            });
            Err(error)
        }
    }
}

fn with_directory_transaction<T>(
    directory: VaultStorageDirectory,
    before_lock: Option<impl FnOnce() -> Result<(), String>>,
    operation: impl FnOnce(&VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    // `open_lock` already validates the lock path once before locking.
    let lock_file = directory.open_lock(TRANSACTION_LOCK_NAME, "vault transaction lock")?;
    let verification_file = lock_file
        .try_clone()
        .map_err(|error| format!("failed to duplicate vault transaction lock: {error}"))?;
    directory.validate_directory_path()?;
    if let Some(before_lock) = before_lock {
        before_lock()?;
        directory.validate_directory_path()?;
        directory.validate_lock_path(
            &verification_file,
            OsStr::new(TRANSACTION_LOCK_NAME),
            "vault transaction lock",
        )?;
    }
    let lock = lpm_common::acquire_single_file_exclusive_lock_from_file(lock_file)
        .map_err(|error| format!("failed to acquire vault transaction lock: {error}"))?;
    directory.validate_directory_path()?;
    directory.validate_lock_path(
        &verification_file,
        OsStr::new(TRANSACTION_LOCK_NAME),
        "vault transaction lock",
    )?;
    struct OutermostBrokerCleanupGuard {
        outermost: bool,
        finished_normally: bool,
    }
    impl Drop for OutermostBrokerCleanupGuard {
        fn drop(&mut self) {
            if self.outermost && !self.finished_normally {
                crate::broker::discard_deferred_notices();
                crate::broker::clear_protected_vaults_in_scope();
            }
        }
    }

    let mut broker_cleanup = OutermostBrokerCleanupGuard {
        outermost: false,
        finished_normally: false,
    };
    let (result, is_outermost) = {
        let previous = ACTIVE_TRANSACTION_LOCK.with_borrow_mut(|slot| {
            slot.replace(ActiveTransactionLock {
                directory: directory.clone(),
                lock: Some(lock),
                poisoned: false,
                pin_depth: 0,
                release_generation: 0,
            })
        });
        let _lock_guard = ActiveTransactionLockGuard { previous };
        let scope = LockScope::enter();
        let outermost = scope.companion.is_outermost();
        broker_cleanup.outermost = outermost;
        let result = operation(&directory);
        if outermost {
            // History records what the operation stored, whether or not it
            // failed after a values write; its own failures never change the
            // operation's result.
            crate::history::finish_scope(&directory);
        }
        (result, outermost)
    };
    broker_cleanup.finished_normally = true;
    if is_outermost {
        crate::broker::flush_deferred_notices();
        crate::broker::clear_protected_vaults_in_scope();
    }
    result
}

/// What one held vault lock remembers, forgotten when it's released: each
/// project's feature marker state, the file store's data key, so an
/// operation loads that key once, and the changes history records.
struct LockScope {
    companion: crate::companion::LockScope,
}

impl LockScope {
    fn enter() -> Self {
        let companion = crate::companion::LockScope::enter();
        if companion.is_outermost() {
            crate::history::scope::enter();
        }
        Self { companion }
    }
}

impl Drop for LockScope {
    fn drop(&mut self) {
        if self.companion.is_outermost() {
            crate::history::scope::leave();
            crate::fallback::forget_scoped_data_key();
        }
    }
}

pub(crate) fn try_acquire_named_lock(
    name: &str,
    label: &str,
) -> Result<Option<lpm_common::SingleFileExclusiveLockHandle>, String> {
    let directory = VaultStorageDirectory::open_lpm()?;
    let lock_file = directory.open_lock(name, label)?;
    lpm_common::try_acquire_single_file_exclusive_lock_from_file(lock_file)
        .map_err(|error| format!("failed to acquire {label}: {error}"))
}

#[cfg(all(test, unix))]
pub(crate) fn try_acquire_named_lock_at(
    root: &Path,
    name: &str,
    label: &str,
) -> Result<Option<lpm_common::SingleFileExclusiveLockHandle>, String> {
    let directory = VaultStorageDirectory::open_root(root)?;
    let lock_file = directory.open_lock(name, label)?;
    lpm_common::try_acquire_single_file_exclusive_lock_from_file(lock_file)
        .map_err(|error| format!("failed to acquire {label}: {error}"))
}

fn validate_name(name: &OsStr) -> Result<(), String> {
    let path = Path::new(name);
    let mut components = path.components();
    if matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none()
    {
        return Ok(());
    }
    Err(format!(
        "vault storage name must be one file or directory component: {}",
        path.display()
    ))
}

fn validate_contents_size(contents: &[u8], label: &str) -> Result<(), String> {
    let limit = lpm_common::STATE_FILE_SIZE_CAP_BYTES as usize;
    if contents.len() > limit {
        return Err(format!("{label} exceeds the {limit}-byte limit"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
mod windows_security {
    use std::os::windows::io::AsRawHandle as _;
    use std::ptr::null_mut;

    use windows_sys::Wdk::Storage::FileSystem::NtSetSecurityObject;
    use windows_sys::Win32::Foundation::{LocalFree, RtlNtStatusToDosError};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    struct LocalSecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for LocalSecurityDescriptor {
        fn drop(&mut self) {
            unsafe {
                let _ = LocalFree(self.0.cast());
            }
        }
    }

    pub(super) fn protect_file(file: &cap_std::fs::File) -> std::io::Result<()> {
        apply_sddl(
            file.as_raw_handle().cast(),
            &lpm_common::owner_only::owner_only_file_dacl()?,
        )
    }

    pub(super) fn protect_directory(directory: &cap_std::fs::Dir) -> std::io::Result<()> {
        use cap_fs_ext::{
            FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsMaybeDirExt as _,
            OsMetadataExt as _,
        };
        use cap_std::fs::{OpenOptions, OpenOptionsExt as _};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ,
            FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
        };

        let mut options = OpenOptions::new();
        options
            .access_mode(READ_CONTROL | WRITE_DAC)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .follow(FollowSymlinks::No)
            .maybe_dir(true);
        let file = directory.open_with(".", &options)?;
        let metadata = file.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::other(
                "vault storage directory handle is not a regular directory",
            ));
        }
        apply_sddl(
            file.as_raw_handle().cast(),
            &lpm_common::owner_only::owner_only_directory_dacl()?,
        )
    }

    fn apply_sddl(
        handle: windows_sys::Win32::Foundation::HANDLE,
        sddl: &str,
    ) -> std::io::Result<()> {
        let encoded = sddl
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut descriptor = null_mut();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                encoded.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if converted == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let descriptor = LocalSecurityDescriptor(descriptor);
        let status = unsafe {
            NtSetSecurityObject(
                handle,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.0,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            let error = unsafe { RtlNtStatusToDosError(status) };
            Err(std::io::Error::from_raw_os_error(error as i32))
        }
    }
}

#[cfg(windows)]
fn metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// A file larger than the most its reader takes.
#[derive(Debug)]
pub(crate) struct OverLimit(String);

impl OverLimit {
    pub(crate) fn describe(&self, label: &str) -> String {
        format!("failed to read {label}: {}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    fn with_temp_home<T>(test: impl FnOnce(&Path) -> T) -> T {
        let _guard = crate::test_env_lock::acquire_env_lock();
        let home = tempfile::tempdir().expect("create temporary home");
        let snapshot = crate::test_env_lock::HomeEnvSnapshot::set(home.path());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test(home.path())));
        snapshot.restore();
        match result {
            Ok(value) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    struct ForcedDirectorySyncFailure;

    impl ForcedDirectorySyncFailure {
        fn new() -> Self {
            FORCE_DIRECTORY_SYNC_FAILURE.store(true, std::sync::atomic::Ordering::SeqCst);
            Self
        }
    }

    impl Drop for ForcedDirectorySyncFailure {
        fn drop(&mut self) {
            FORCE_DIRECTORY_SYNC_FAILURE.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn create_reports_indeterminate_success_when_parent_sync_fails() {
        with_temp_home(|_| {
            let result = with_vault_transaction(|directory| {
                let _failure = ForcedDirectorySyncFailure::new();
                directory.create_owner_only_file(
                    ".durable-create-test",
                    b"created",
                    "durable create test file",
                )
            });

            let error = result.expect_err("a directory sync failure must be observable");
            assert!(error.contains("durability is indeterminate"), "{error}");
        });
    }

    #[test]
    fn replacement_reports_indeterminate_success_when_parent_sync_fails() {
        with_temp_home(|_| {
            let result = with_vault_transaction(|directory| {
                directory.write_owner_only_file(
                    ".durable-replace-test",
                    b"old",
                    "durable replace test file",
                )?;
                let _failure = ForcedDirectorySyncFailure::new();
                directory.write_owner_only_file(
                    ".durable-replace-test",
                    b"new",
                    "durable replace test file",
                )
            });

            let error = result.expect_err("a directory sync failure must be observable");
            assert!(error.contains("durability is indeterminate"), "{error}");
        });
    }

    #[test]
    fn deletion_reports_indeterminate_success_when_parent_sync_fails() {
        with_temp_home(|_| {
            let result = with_vault_transaction(|directory| {
                directory.write_owner_only_file(
                    ".durable-delete-test",
                    b"old",
                    "durable delete test file",
                )?;
                let _failure = ForcedDirectorySyncFailure::new();
                directory.remove_file(".durable-delete-test", "durable delete test file")
            });

            let error = result.expect_err("a directory sync failure must be observable");
            assert!(error.contains("durability is indeterminate"), "{error}");
        });
    }

    #[test]
    fn create_owner_only_file_has_one_winner_across_concurrent_transactions() {
        with_temp_home(|_| {
            let workers = 8;
            let barrier = Arc::new(Barrier::new(workers));
            let mut handles = Vec::with_capacity(workers);
            for index in 0..workers {
                let barrier = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    with_vault_transaction(|directory| {
                        directory.create_owner_only_file(
                            ".create-once-test",
                            format!("candidate-{index}").as_bytes(),
                            "create-once test file",
                        )
                    })
                }));
            }
            let winners = handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .expect("create worker should not panic")
                        .expect("create worker should succeed")
                })
                .filter(|created| *created)
                .count();

            assert_eq!(winners, 1);
        });
    }

    #[test]
    fn protected_streaming_digest_matches_sha256_without_materializing_the_file() {
        use sha2::Digest as _;

        with_temp_home(|_| {
            let payload = b"streamed protected payload";
            let digest = with_vault_transaction(|directory| {
                directory.write_owner_only_file(".digest-test", payload, "digest test file")?;
                directory
                    .sha256_owner_only_file(".digest-test", "digest test file")?
                    .ok_or_else(|| "missing digest test file".to_owned())
            })
            .expect("hash protected file");

            assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest(payload)));
        });
    }

    #[test]
    fn protected_streaming_digest_rejects_a_file_above_the_state_limit() {
        with_temp_home(|home| {
            let lpm_directory = home.join(".lpm");
            std::fs::create_dir(&lpm_directory).expect("create .lpm directory");
            let path = lpm_directory.join(".oversized-digest-test");
            let file = std::fs::File::create(&path).expect("create oversized digest file");
            file.set_len(lpm_common::STATE_FILE_SIZE_CAP_BYTES + 1)
                .expect("extend oversized digest file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .expect("secure oversized digest file");
            }

            let error = with_vault_transaction(|directory| {
                directory
                    .sha256_owner_only_file(".oversized-digest-test", "oversized digest test file")
            })
            .expect_err("oversized digest input must fail closed");

            assert!(error.contains("exceeds the 16777216-byte limit"), "{error}");
        });
    }

    #[test]
    fn env_secrets_are_not_written_where_git_would_commit_them() {
        with_temp_home(|home| {
            // The LPM home is a repository's root, which no ignore file in it
            // can keep out of git.
            std::fs::create_dir_all(home.join(".lpm/.git")).unwrap();

            let error = with_vault_transaction(|directory| {
                directory.write_owner_only_file("vault.enc", b"ciphertext", "vault")
            })
            .unwrap_err();

            assert!(
                error.contains("env secrets") && error.contains("LPM_HOME"),
                "{error}"
            );
            assert!(!home.join(".lpm/vault.enc").exists());
            with_vault_transaction(|directory| {
                directory.read_owner_only_file("vault.enc", "vault")
            })
            .unwrap();
        });
    }

    #[test]
    fn env_secrets_are_not_written_where_anyone_using_the_computer_could_read_them() {
        with_temp_home(|home| {
            let pretending = lpm_common::volume::test_support::pretend_every_volume_is_exfat();
            let written = with_vault_transaction(|directory| {
                directory.write_owner_only_file("vault.enc", b"ciphertext", "vault")
            });
            drop(pretending);

            let error = written.unwrap_err();
            assert!(
                error.contains("it is on an exFAT drive, which keeps no file permissions, so LPM won't save local env secrets there"),
                "{error}"
            );
            assert!(!home.join(".lpm/vault.enc").exists());
        });
    }

    #[cfg(unix)]
    #[test]
    fn transaction_rejects_a_linked_lpm_directory() {
        with_temp_home(|home| {
            let target = tempfile::tempdir().expect("create link target");
            std::os::unix::fs::symlink(target.path(), home.join(".lpm"))
                .expect("create linked .lpm directory");

            let error = with_vault_transaction(|_| Ok(())).expect_err("link must be rejected");

            assert!(error.contains("refusing vault directory"));
        });
    }

    #[cfg(unix)]
    #[test]
    fn transaction_rejects_lpm_directory_replacement_before_lock() {
        use std::os::unix::fs::PermissionsExt as _;

        with_temp_home(|home| {
            let directory = home.join(".lpm");
            let displaced = home.join("displaced.lpm");
            std::fs::create_dir(&directory).expect("create .lpm directory");
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                .expect("secure .lpm directory");

            let result = with_vault_transaction_before_lock(
                || {
                    std::fs::rename(&directory, &displaced)
                        .map_err(|error| format!("replace .lpm directory: {error}"))?;
                    std::fs::create_dir(&directory)
                        .map_err(|error| format!("create replacement .lpm directory: {error}"))?;
                    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                        .map_err(|error| format!("secure replacement .lpm directory: {error}"))?;
                    Ok(())
                },
                |_| Ok(()),
            );

            assert!(result.is_err(), "directory replacement must fail closed");
        });
    }

    #[cfg(unix)]
    #[test]
    fn transaction_rejects_lock_path_replacement_before_lock() {
        use std::os::unix::fs::PermissionsExt as _;

        with_temp_home(|home| {
            let directory = home.join(".lpm");
            std::fs::create_dir(&directory).expect("create .lpm directory");
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                .expect("secure .lpm directory");
            let lock = directory.join(TRANSACTION_LOCK_NAME);
            let displaced = directory.join("displaced.lock");

            let result = with_vault_transaction_before_lock(
                || {
                    std::fs::rename(&lock, &displaced)
                        .map_err(|error| format!("displace transaction lock: {error}"))?;
                    std::fs::write(&lock, b"replacement")
                        .map_err(|error| format!("create replacement transaction lock: {error}"))?;
                    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600))
                        .map_err(|error| format!("secure replacement transaction lock: {error}"))?;
                    Ok(())
                },
                |_| Ok(()),
            );

            assert!(result.is_err(), "lock path replacement must fail closed");
        });
    }

    #[cfg(windows)]
    #[test]
    fn transaction_lock_cannot_be_replaced_while_its_handle_is_open() {
        with_temp_home(|home| {
            let directory = home.join(".lpm");
            std::fs::create_dir(&directory).expect("create .lpm directory");
            let lock = directory.join(TRANSACTION_LOCK_NAME);
            let displaced = directory.join("displaced.lock");

            let result = with_vault_transaction_before_lock(
                || {
                    std::fs::rename(&lock, &displaced)
                        .map_err(|error| format!("displace transaction lock: {error}"))?;
                    std::fs::write(&lock, b"replacement")
                        .map_err(|error| format!("create replacement transaction lock: {error}"))?;
                    Ok(())
                },
                |_| Ok(()),
            );

            assert!(result.is_err(), "lock replacement must fail closed");
        });
    }

    #[cfg(windows)]
    #[test]
    fn transaction_lock_cannot_be_deleted_while_its_handle_is_open() {
        with_temp_home(|home| {
            let lock = home.join(".lpm").join(TRANSACTION_LOCK_NAME);

            let result = with_vault_transaction_before_lock(
                || std::fs::remove_file(&lock).map_err(|error| format!("delete lock: {error}")),
                |_| Ok(()),
            );

            assert!(result.is_err(), "lock deletion must fail closed");
            assert!(lock.exists(), "the open lock path must remain present");
        });
    }

    #[cfg(unix)]
    #[test]
    fn transaction_rejects_a_hard_linked_lock_file() {
        use std::os::unix::fs::PermissionsExt as _;

        with_temp_home(|home| {
            let directory = home.join(".lpm");
            std::fs::create_dir(&directory).expect("create .lpm directory");
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                .expect("secure .lpm directory");
            let target = home.join("target.lock");
            std::fs::write(&target, b"target").expect("create hard-link target");
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                .expect("secure hard-link target");
            std::fs::hard_link(&target, directory.join(TRANSACTION_LOCK_NAME))
                .expect("create hard-linked transaction lock");

            let result = with_vault_transaction(|_| Ok(()));

            assert!(result.is_err(), "hard-linked lock must fail closed");
        });
    }

    #[cfg(unix)]
    #[test]
    fn protected_reads_reject_linked_files() {
        with_temp_home(|home| {
            std::fs::create_dir(home.join(".lpm")).expect("create .lpm directory");
            let target = home.join("outside-secret");
            std::fs::write(&target, b"outside").expect("write link target");
            std::os::unix::fs::symlink(&target, home.join(".lpm/.linked-key"))
                .expect("create linked protected file");

            let error = with_vault_transaction(|directory| {
                directory.read_owner_only_file(".linked-key", "linked test key")
            })
            .expect_err("linked file must be rejected");

            assert!(error.contains("failed to open linked test key"));
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn protected_reads_reject_files_with_extended_access_control() {
        with_temp_home(|home| {
            let directory = home.join(".lpm");
            std::fs::create_dir(&directory).expect("create .lpm directory");
            let path = directory.join(".acl-key");
            std::fs::write(&path, b"exposed").expect("write protected file");
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("make file owner-only by POSIX mode");
            let status = std::process::Command::new("/bin/chmod")
                .args(["+a", "group:everyone allow read"])
                .arg(&path)
                .status()
                .expect("add extended ACL");
            assert!(status.success());

            let error = with_vault_transaction(|directory| {
                directory.read_owner_only_file(".acl-key", "ACL test key")
            })
            .expect_err("extended ACL must make an owner-only file unsafe");

            assert!(error.contains("not owner-only"), "{error}");
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn protected_directory_and_new_files_remove_inherited_access_control() {
        with_temp_home(|home| {
            let directory = home.join(".lpm");
            std::fs::create_dir(&directory).expect("create .lpm directory");
            let status = std::process::Command::new("/bin/chmod")
                .args([
                    "+a",
                    "group:everyone allow read,write,execute,file_inherit,directory_inherit",
                ])
                .arg(&directory)
                .status()
                .expect("add inherited extended ACL");
            assert!(status.success());

            with_vault_transaction(|directory| {
                assert!(directory.create_owner_only_file(
                    ".created-key",
                    b"protected",
                    "created ACL test key",
                )?);
                Ok(())
            })
            .expect("create protected file after clearing inherited ACL");

            let opened_directory = std::fs::File::open(&directory).expect("open .lpm directory");
            let created = std::fs::File::open(directory.join(".created-key"))
                .expect("open created protected file");
            assert!(
                !macos_acl::has_extended_acl(&opened_directory)
                    .expect("inspect protected directory ACL")
            );
            assert!(!macos_acl::has_extended_acl(&created).expect("inspect protected file ACL"));
        });
    }
}
