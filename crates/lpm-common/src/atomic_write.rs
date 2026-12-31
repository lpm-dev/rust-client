use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const TEMP_CREATE_ATTEMPTS: usize = 32;
const TEMP_RANDOM_BYTES: usize = 12;

/// Crash-durability level for an atomic file replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Durability {
    /// Atomic rename visibility only; no fsync or barrier flushes.
    #[default]
    Atomic,
    /// Ordered data/metadata barrier before rename without forcing a full media
    /// flush (`F_BARRIERFSYNC` on macOS, `sync_data` on other platforms).
    Ordered,
    /// Full crash-durable flush of both file data and parent directory.
    Full,
}

/// Permission and synchronization policy for an atomic file replacement.
#[derive(Debug, Clone, Copy, Default)]
pub struct AtomicWriteOptions {
    unix_mode: Option<u32>,
    sync_file: bool,
    barrier_file: bool,
    sync_parent: bool,
    owner_only: bool,
}

impl AtomicWriteOptions {
    /// Preserve an existing regular file's mode, or use the process umask
    /// when creating a new destination.
    pub const fn new() -> Self {
        Self {
            unix_mode: None,
            sync_file: false,
            barrier_file: false,
            sync_parent: false,
            owner_only: false,
        }
    }

    /// Set the crash-durability level for this atomic write.
    pub const fn durability(mut self, durability: Durability) -> Self {
        match durability {
            Durability::Atomic => {
                self.sync_file = false;
                self.barrier_file = false;
                self.sync_parent = false;
            }
            Durability::Ordered => {
                self.sync_file = false;
                self.barrier_file = true;
                self.sync_parent = false;
            }
            Durability::Full => {
                self.sync_file = true;
                self.barrier_file = false;
                self.sync_parent = true;
            }
        }
        self
    }

    /// Set the exact final Unix mode. This is ignored on non-Unix platforms.
    pub const fn unix_mode(mut self, mode: u32) -> Self {
        self.unix_mode = Some(mode);
        self
    }

    /// Give the file to its owner alone before any content reaches it: mode
    /// 0600 on Unix, without the extended ACL entries macOS gives a new file
    /// from its directory's inheritable ones, and on Windows a protected DACL
    /// that grants only the owner and SYSTEM.
    pub const fn owner_only(mut self) -> Self {
        self.unix_mode = Some(0o600);
        self.owner_only = true;
        self
    }

    /// Synchronize the file contents before replacing the destination.
    pub const fn sync_file(mut self) -> Self {
        self.sync_file = true;
        self.barrier_file = false;
        self
    }

    /// Synchronize the parent directory after replacement where supported.
    ///
    /// An error can be returned after the destination has already been
    /// replaced if the directory synchronization fails.
    pub const fn sync_parent(mut self) -> Self {
        self.sync_parent = true;
        self
    }
}

#[cfg(target_os = "macos")]
fn barrier_fsync_raw_fd(
    fd: std::os::fd::RawFd,
    fallback: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // SAFETY: `fd` is a valid open file descriptor for the duration of this call.
    if unsafe { libc::fcntl(fd, libc::F_BARRIERFSYNC) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL | libc::ENOTTY)
    ) {
        return fallback();
    }
    Err(error)
}

fn sync_std_file(file: &File, options: AtomicWriteOptions) -> io::Result<()> {
    if options.sync_file {
        file.sync_all()
    } else if options.barrier_file {
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd as _;
            barrier_fsync_raw_fd(file.as_raw_fd(), || file.sync_all())
        }
        #[cfg(not(target_os = "macos"))]
        {
            file.sync_data()
        }
    } else {
        Ok(())
    }
}

fn sync_cap_file(file: &cap_std::fs::File, options: AtomicWriteOptions) -> io::Result<()> {
    if options.sync_file {
        file.sync_all()
    } else if options.barrier_file {
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd as _;
            barrier_fsync_raw_fd(file.as_raw_fd(), || file.sync_all())
        }
        #[cfg(not(target_os = "macos"))]
        {
            file.sync_data()
        }
    } else {
        Ok(())
    }
}

/// Issue an ordering barrier on a directory entry without forcing a full media
/// flush (`F_BARRIERFSYNC` on macOS, `sync_data` on other Unix platforms).
pub fn sync_cap_dir_ordered(directory: &cap_std::fs::Dir) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd as _;
        let dir = directory.open(".")?;
        barrier_fsync_raw_fd(dir.as_raw_fd(), || dir.sync_all())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = directory.open(".")?;
        match dir.sync_data() {
            Ok(()) => Ok(()),
            Err(error)
                if error.raw_os_error().is_some_and(|code| {
                    [libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP].contains(&code)
                }) =>
            {
                dir.sync_all()
            }
            Err(error) => Err(error),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
        Ok(())
    }
}

/// Rewrite `path` through a same-directory temporary file and atomic replace.
///
/// Readers of `path` observe either the previous complete file or the new
/// complete file; they never observe the truncate-then-write window created by
/// `std::fs::write` on an existing path. Existing destination symlinks are
/// replaced as path entries and are never dereferenced.
///
/// This guarantees atomic visibility, not crash-durable persistence.
pub fn write_file_atomic(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    write_file_atomic_with_options(path, contents, AtomicWriteOptions::new())
}

/// Rewrite `path` with explicit permission and synchronization options.
pub fn write_file_atomic_with_options(
    path: &Path,
    contents: impl AsRef<[u8]>,
    options: AtomicWriteOptions,
) -> io::Result<()> {
    write_file_atomic_with(path, options, |file| file.write_all(contents.as_ref()))
}

/// Rewrite `path` through one exclusively-created temporary file handle.
///
/// The callback can stream or copy content without reopening the temporary
/// path. Cleanup removes only a file this invocation successfully created.
pub fn write_file_atomic_with<T, E>(
    path: &Path,
    options: AtomicWriteOptions,
    write: impl FnOnce(&mut File) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<io::Error>,
{
    let parent = destination_parent(path).map_err(E::from)?;
    let exact_mode = destination_mode(path, options).map_err(E::from)?;
    let mut temporary = create_temporary(parent, exact_mode, options.owner_only, || {
        random_temp_path(parent)
    })
    .map_err(E::from)?;
    #[cfg(any(target_os = "macos", windows))]
    if options.owner_only {
        restrict_to_owner(temporary.file().map_err(E::from)?).map_err(E::from)?;
    }

    let output = write(temporary.file_mut().map_err(E::from)?)?;
    if let Some(mode) = exact_mode {
        set_file_mode(temporary.file().map_err(E::from)?, mode).map_err(E::from)?;
    }
    sync_std_file(temporary.file().map_err(E::from)?, options).map_err(E::from)?;
    temporary
        .commit(path, options.sync_file || options.sync_parent)
        .map_err(E::from)?;

    if options.sync_parent {
        sync_parent(parent).map_err(E::from)?;
    }
    Ok(output)
}

/// Rewrite one file relative to a retained directory capability.
///
/// The destination must be a single file name. The temporary file and final
/// replacement remain relative to `directory`, so renaming an ambient parent
/// path cannot redirect the write outside the opened directory.
pub fn write_file_atomic_in_dir_with<T, E>(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
    write: impl FnOnce(&mut cap_std::fs::File) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<io::Error>,
{
    write_file_atomic_in_dir_with_options(directory, destination, AtomicWriteOptions::new(), write)
}

/// Replace a file through a retained directory with explicit permissions and durability.
pub fn write_file_atomic_in_dir_with_options<T, E>(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
    options: AtomicWriteOptions,
    write: impl FnOnce(&mut cap_std::fs::File) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<io::Error>,
{
    validate_relative_file_name(destination).map_err(E::from)?;
    let exact_mode = match options.unix_mode {
        Some(mode) => Some(mode),
        None => capability_destination_mode(directory, destination).map_err(E::from)?,
    };
    let (temporary_name, mut temporary) =
        create_capability_temporary(directory, exact_mode, options.owner_only).map_err(E::from)?;

    let result = (|| {
        #[cfg(any(target_os = "macos", windows))]
        if options.owner_only {
            restrict_to_owner(&temporary).map_err(E::from)?;
        }
        let output = write(&mut temporary)?;
        if let Some(mode) = exact_mode {
            set_capability_file_mode(&temporary, mode).map_err(E::from)?;
        }
        sync_cap_file(&temporary, options).map_err(E::from)?;
        replace_capability_file(directory, &temporary_name, destination, temporary)
            .map_err(E::from)?;
        #[cfg(unix)]
        if options.sync_parent {
            // Linux directory capabilities can use O_PATH, which cannot be synced.
            directory
                .open(".")
                .map_err(E::from)?
                .sync_all()
                .map_err(E::from)?;
        }
        Ok(output)
    })();
    if result.is_err() {
        let _ = directory.remove_file(&temporary_name);
    }
    result
}

/// Write a temporary file inside `directory` via `write`, which returns the
/// final single-component destination file name (for example, a content-addressed
/// digest computed in a single streaming pass), then atomically replace that
/// destination with the requested permissions and durability barriers.
pub fn write_file_atomic_in_dir_with_derived_name<T, E>(
    directory: &cap_std::fs::Dir,
    options: AtomicWriteOptions,
    write: impl FnOnce(&mut cap_std::fs::File) -> Result<(OsString, T), E>,
) -> Result<T, E>
where
    E: From<io::Error>,
{
    let (temporary_name, mut temporary) =
        create_capability_temporary(directory, options.unix_mode, options.owner_only)
            .map_err(E::from)?;

    let result = (|| {
        #[cfg(any(target_os = "macos", windows))]
        if options.owner_only {
            restrict_to_owner(&temporary).map_err(E::from)?;
        }
        let (destination, output) = write(&mut temporary)?;
        validate_relative_file_name(&destination).map_err(E::from)?;
        let exact_mode = match options.unix_mode {
            Some(mode) => Some(mode),
            None => capability_destination_mode(directory, &destination).map_err(E::from)?,
        };
        if let Some(mode) = exact_mode {
            set_capability_file_mode(&temporary, mode).map_err(E::from)?;
        }
        sync_cap_file(&temporary, options).map_err(E::from)?;
        replace_capability_file(directory, &temporary_name, &destination, temporary)
            .map_err(E::from)?;
        #[cfg(unix)]
        if options.sync_parent {
            directory
                .open(".")
                .map_err(E::from)?
                .sync_all()
                .map_err(E::from)?;
        }
        Ok(output)
    })();
    if result.is_err() {
        let _ = directory.remove_file(&temporary_name);
    }
    result
}

/// Creates `destination` in `directory` with complete contents, never
/// replacing an existing entry: the contents go to a temporary file that is
/// hard-linked, or else renamed without replacing, into place, so readers
/// see no partial file. Returns `None`, writing nothing, when `destination`
/// exists. Where the filesystem does neither, the file is created
/// exclusively and written in place, and removed again if that fails.
pub fn create_file_atomic_in_dir_with_options<T, E>(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
    options: AtomicWriteOptions,
    write: impl FnOnce(&mut cap_std::fs::File) -> Result<T, E>,
) -> Result<Option<T>, E>
where
    E: From<io::Error>,
{
    create_file_atomic_in_dir_with_options_ex(directory, destination, options, write)
        .map(|opt| opt.map(|(output, _)| output))
}

/// Like [`create_file_atomic_in_dir_with_options`], also returning whether the
/// published destination preserved the temporary file's inode (`true` when
/// published via `rename_without_replacing` or `hard_link`, `false` when
/// published via the exclusive-copy fallback).
pub fn create_file_atomic_in_dir_with_options_ex<T, E>(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
    options: AtomicWriteOptions,
    write: impl FnOnce(&mut cap_std::fs::File) -> Result<T, E>,
) -> Result<Option<(T, bool)>, E>
where
    E: From<io::Error>,
{
    validate_relative_file_name(destination).map_err(E::from)?;
    let (temporary_name, mut temporary) =
        create_capability_temporary(directory, options.unix_mode, options.owner_only)
            .map_err(E::from)?;
    let mut temporary_removed = false;
    let result = (|| {
        #[cfg(any(target_os = "macos", windows))]
        if options.owner_only {
            restrict_to_owner(&temporary).map_err(E::from)?;
        }
        let output = write(&mut temporary)?;
        if let Some(mode) = options.unix_mode {
            set_capability_file_mode(&temporary, mode).map_err(E::from)?;
        }
        sync_cap_file(&temporary, options).map_err(E::from)?;
        // On macOS APFS, `renameatx_np(..., RENAME_EXCL)` publishes the temp
        // file atomically in a single metadata transaction (no follow-up
        // `unlinkat`), ~2.4x faster than `linkat` + `unlinkat`. Fall back to
        // `hard_link` and exclusive copy on filesystems without `RENAME_EXCL`.
        #[cfg(target_os = "macos")]
        let published = match simulated::rename_without_replacing(
            directory,
            &temporary_name,
            destination,
            &temporary,
        ) {
            Ok(true) => {
                temporary_removed = true;
                true
            }
            Ok(false) => match simulated::hard_link(directory, &temporary_name, destination) {
                Ok(()) => true,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
                Err(_) => false,
            },
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
            Err(error) => return Err(E::from(error)),
        };
        #[cfg(not(target_os = "macos"))]
        let published = match simulated::hard_link(directory, &temporary_name, destination) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
            Err(_) => {
                match simulated::rename_without_replacing(
                    directory,
                    &temporary_name,
                    destination,
                    &temporary,
                ) {
                    Ok(true) => {
                        temporary_removed = true;
                        true
                    }
                    Ok(false) => false,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
                    Err(error) => return Err(E::from(error)),
                }
            }
        };
        let inode_preserved = published;
        if !published
            && !copy_into_new_file(directory, &temporary_name, destination, options)
                .map_err(E::from)?
        {
            return Ok(None);
        }
        #[cfg(unix)]
        if options.sync_parent {
            directory
                .open(".")
                .map_err(E::from)?
                .sync_all()
                .map_err(E::from)?;
        }
        Ok(Some((output, inode_preserved)))
    })();
    drop(temporary);
    if !temporary_removed {
        let _ = directory.remove_file(&temporary_name);
    }
    result
}

/// Copies the temporary into `destination`, created exclusively, for a
/// filesystem that neither links nor renames without replacing. A failure
/// removes the partial file unless something else has replaced it since.
/// `false` when `destination` exists.
fn copy_into_new_file(
    directory: &cap_std::fs::Dir,
    temporary_name: &OsStr,
    destination: &OsStr,
    options: AtomicWriteOptions,
) -> io::Result<bool> {
    let mut exclusive = cap_std::fs::OpenOptions::new();
    exclusive.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        exclusive.mode(options.unix_mode.unwrap_or(0o666));
    }
    #[cfg(windows)]
    if options.owner_only {
        use cap_std::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Foundation::GENERIC_WRITE;
        use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

        exclusive.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
    }
    let mut created = match directory.open_with(destination, &exclusive) {
        Ok(created) => created,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(error),
    };
    let copied = (|| {
        #[cfg(any(target_os = "macos", windows))]
        if options.owner_only {
            restrict_to_owner(&created)?;
        }
        let mut source = directory.open(temporary_name)?;
        simulated::copy(&mut source, &mut created)?;
        sync_cap_file(&created, options)?;
        Ok(())
    })();
    if let Err(error) = copied {
        if is_current_entry(directory, destination, &created).unwrap_or(false) {
            let _ = directory.remove_file(destination);
        }
        return Err(error);
    }
    Ok(true)
}

/// Filesystems as tests want them seen.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    /// Has every rename relative to a directory handle on this thread
    /// refused, as a Parallels shared folder refuses one, until what this
    /// returns is dropped.
    #[must_use]
    pub fn refuse_relative_renames() -> Refusing {
        super::simulated::NO_RELATIVE_RENAME.set(true);
        super::simulated::RELATIVE_RENAMES_REFUSED.set(0);
        Refusing(())
    }

    /// See [`refuse_relative_renames`].
    pub struct Refusing(());

    impl Refusing {
        /// How many renames were refused since.
        #[must_use]
        pub fn refused(&self) -> usize {
            super::simulated::RELATIVE_RENAMES_REFUSED.get()
        }
    }

    impl Drop for Refusing {
        fn drop(&mut self) {
            super::simulated::NO_RELATIVE_RENAME.set(false);
        }
    }
}

/// What the atomic writes can do on a filesystem: everything, except where a
/// test takes an ability away.
mod simulated {
    use std::ffi::OsStr;
    use std::io;

    #[cfg(test)]
    thread_local! {
        pub(super) static NO_HARD_LINKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static NO_RENAME_WITHOUT_REPLACING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static FAILING_COPY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static RENAME_INTO_ANOTHER_DIRECTORY: std::cell::Cell<Option<std::path::PathBuf>> = const { std::cell::Cell::new(None) };
        pub(super) static PLACE_UNREADABLE_AFTER_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The path a rename by full path names `directory` by: the handle's,
    /// or in a test, another directory's, as when the directory moved
    /// after its path was read.
    #[cfg(windows)]
    pub(super) fn directory_path_for_rename(directory: &cap_std::fs::Dir) -> io::Result<Vec<u16>> {
        #[cfg(test)]
        if let Some(elsewhere) = RENAME_INTO_ANOTHER_DIRECTORY.take() {
            use std::os::windows::ffi::OsStrExt as _;
            return Ok(elsewhere.as_os_str().encode_wide().collect());
        }
        super::directory_final_path(directory)
    }

    #[cfg(any(test, feature = "test-support"))]
    thread_local! {
        pub(super) static NO_RELATIVE_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(super) static RELATIVE_RENAMES_REFUSED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Whether the filesystem refuses a rename to `target`, as a Parallels
    /// shared folder refuses one relative to a directory handle.
    #[cfg(all(windows, any(test, feature = "test-support")))]
    pub(super) fn refuses_rename(target: super::RenameTarget) -> bool {
        let refused = target == super::RenameTarget::Relative
            && NO_RELATIVE_RENAME.with(std::cell::Cell::get);
        if refused {
            RELATIVE_RENAMES_REFUSED.set(RELATIVE_RENAMES_REFUSED.get() + 1);
        }
        refused
    }

    #[cfg(all(windows, not(any(test, feature = "test-support"))))]
    pub(super) const fn refuses_rename(_target: super::RenameTarget) -> bool {
        false
    }

    pub(super) fn hard_link(
        directory: &cap_std::fs::Dir,
        from: &OsStr,
        to: &OsStr,
    ) -> io::Result<()> {
        #[cfg(test)]
        if NO_HARD_LINKS.with(std::cell::Cell::get) {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        directory.hard_link(from, directory, to)
    }

    pub(super) fn rename_without_replacing(
        directory: &cap_std::fs::Dir,
        from: &OsStr,
        to: &OsStr,
        file: &cap_std::fs::File,
    ) -> io::Result<bool> {
        #[cfg(test)]
        if NO_RENAME_WITHOUT_REPLACING.with(std::cell::Cell::get) {
            return Ok(false);
        }
        super::rename_capability_file_without_replacing(directory, from, to, file)
    }

    pub(super) fn copy(
        source: &mut cap_std::fs::File,
        destination: &mut cap_std::fs::File,
    ) -> io::Result<u64> {
        let copied = io::copy(source, destination)?;
        #[cfg(test)]
        if FAILING_COPY.with(std::cell::Cell::get) {
            return Err(io::Error::other("injected failure after the copy"));
        }
        Ok(copied)
    }
}

/// Whether `name` in `directory` is still `file`.
fn is_current_entry(
    directory: &cap_std::fs::Dir,
    name: &OsStr,
    file: &cap_std::fs::File,
) -> io::Result<bool> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};

    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let current = directory.open_with(name, &options)?.into_std();
    Ok(file_identity(&current)? == file_identity(&file.try_clone()?.into_std())?)
}

fn validate_relative_file_name(name: &OsStr) -> io::Result<()> {
    let path = Path::new(name);
    let mut components = path.components();
    if matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none()
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "atomic destination must be one relative file name: {}",
            path.display()
        ),
    ))
}

#[cfg(unix)]
fn capability_destination_mode(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
) -> io::Result<Option<u32>> {
    use cap_std::fs::PermissionsExt as _;

    match directory.symlink_metadata(destination) {
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata.permissions().mode() & 0o7777)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which reads the destination mode"
)]
fn capability_destination_mode(
    _directory: &cap_std::fs::Dir,
    _destination: &OsStr,
) -> io::Result<Option<u32>> {
    Ok(None)
}

fn create_capability_temporary(
    directory: &cap_std::fs::Dir,
    exact_mode: Option<u32>,
    owner_only: bool,
) -> io::Result<(OsString, cap_std::fs::File)> {
    use base64::Engine as _;

    let mut last_collision = None;
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let mut random = [0u8; TEMP_RANDOM_BYTES];
        getrandom::fill(&mut random).map_err(|error| {
            io::Error::other(format!("failed to generate temporary file name: {error}"))
        })?;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random);
        let name = OsString::from(format!(".lpm-{encoded}"));
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt as _;

            options.mode(exact_mode.unwrap_or(0o666));
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
            use windows_sys::Win32::Storage::FileSystem::{DELETE, READ_CONTROL, WRITE_DAC};

            let _ = exact_mode;
            let security = if owner_only {
                READ_CONTROL | WRITE_DAC
            } else {
                0
            };
            options.access_mode(GENERIC_READ | GENERIC_WRITE | DELETE | security);
        }
        #[cfg(not(windows))]
        let _ = owner_only;
        #[cfg(not(any(unix, windows)))]
        let _ = exact_mode;

        match directory.open_with(&name, &options) {
            Ok(file) => return Ok((name, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_collision = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_collision.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate an exclusive capability-relative temporary file",
        )
    }))
}

#[cfg(unix)]
fn set_capability_file_mode(file: &cap_std::fs::File, mode: u32) -> io::Result<()> {
    use cap_std::fs::PermissionsExt as _;

    file.set_permissions(cap_std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the file mode"
)]
fn set_capability_file_mode(_file: &cap_std::fs::File, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Renames the temporary to `destination` unless an entry is there, which
/// is an `AlreadyExists` error. `false` where the filesystem can't rename
/// that way.
#[cfg(target_os = "linux")]
fn rename_capability_file_without_replacing(
    directory: &cap_std::fs::Dir,
    temporary_name: &OsStr,
    destination: &OsStr,
    _temporary: &cap_std::fs::File,
) -> io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let from = std::ffi::CString::new(temporary_name.as_bytes())?;
    let to = std::ffi::CString::new(destination.as_bytes())?;
    let directory = directory.as_raw_fd();
    // SAFETY: both names are NUL-terminated and outlive the call, and the
    // directory descriptor stays open for it.
    let renamed = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            directory,
            from.as_ptr(),
            directory,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if renamed == 0 {
        return Ok(true);
    }
    no_replace_rename_unsupported(io::Error::last_os_error())
}

#[cfg(target_os = "macos")]
fn rename_capability_file_without_replacing(
    directory: &cap_std::fs::Dir,
    temporary_name: &OsStr,
    destination: &OsStr,
    _temporary: &cap_std::fs::File,
) -> io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    let from = std::ffi::CString::new(temporary_name.as_bytes())?;
    let to = std::ffi::CString::new(destination.as_bytes())?;
    let directory = directory.as_raw_fd();
    // SAFETY: both names are NUL-terminated and outlive the call, and the
    // directory descriptor stays open for it.
    let renamed = unsafe {
        libc::renameatx_np(
            directory,
            from.as_ptr(),
            directory,
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if renamed == 0 {
        return Ok(true);
    }
    no_replace_rename_unsupported(io::Error::last_os_error())
}

/// `false` for the errors a filesystem without no-replace renames gives.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn no_replace_rename_unsupported(error: io::Error) -> io::Result<bool> {
    let unsupported = [
        libc::EINVAL,
        libc::ENOSYS,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        libc::EXDEV,
        libc::EPERM,
    ];
    if error
        .raw_os_error()
        .is_some_and(|code| unsupported.contains(&code))
    {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(windows)]
fn rename_capability_file_without_replacing(
    directory: &cap_std::fs::Dir,
    _temporary_name: &OsStr,
    destination: &OsStr,
    temporary: &cap_std::fs::File,
) -> io::Result<bool> {
    rename_capability_handle(directory, destination, temporary, false).map(|()| true)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn rename_capability_file_without_replacing(
    _directory: &cap_std::fs::Dir,
    _temporary_name: &OsStr,
    _destination: &OsStr,
    _temporary: &cap_std::fs::File,
) -> io::Result<bool> {
    Ok(false)
}

#[cfg(not(windows))]
fn replace_capability_file(
    directory: &cap_std::fs::Dir,
    temporary_name: &OsStr,
    destination: &OsStr,
    temporary: cap_std::fs::File,
) -> io::Result<()> {
    let _temporary = temporary;
    directory.rename(temporary_name, directory, destination)
}

#[cfg(windows)]
fn replace_capability_file(
    directory: &cap_std::fs::Dir,
    _temporary_name: &OsStr,
    destination: &OsStr,
    temporary: cap_std::fs::File,
) -> io::Result<()> {
    rename_capability_handle(directory, destination, &temporary, true)
}

/// Renames the open `file`, which needs `DELETE` access, to `destination`
/// in `directory`, failing with `AlreadyExists` when an entry is there:
/// the no-replace rename `MoveFileEx` has no flag for.
#[cfg(windows)]
pub fn rename_open_file_noreplace(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
    file: &cap_std::fs::File,
) -> io::Result<()> {
    rename_capability_handle(directory, destination, file, false)
}

/// Renames the open `file`, which needs `DELETE` access, to `destination`
/// in `directory`, replacing an entry there, as an atomic write's last step
/// does: with POSIX semantics where the volume has them, and by full path on
/// a share that takes no rename relative to a directory handle.
#[cfg(windows)]
pub fn rename_open_file_replacing(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
    file: &cap_std::fs::File,
) -> io::Result<()> {
    rename_capability_handle(directory, destination, file, true)
}

/// Renames the open `temporary` to `destination` in `directory`, replacing
/// an entry there only when `replace` is set; an entry that stays is an
/// `AlreadyExists` error.
#[cfg(windows)]
fn rename_capability_handle(
    directory: &cap_std::fs::Dir,
    destination: &OsStr,
    temporary: &cap_std::fs::File,
    replace: bool,
) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, RtlNtStatusToDosError,
        STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    };

    // POSIX semantics replace a destination that is still open elsewhere, as
    // a Unix rename does, and handles open on it keep reading the old file.
    // The classic rename refuses such a destination with ACCESS_DENIED.
    // Volumes and Windows releases without them reject the request, and the
    // classic rename follows. Some network file systems, such as Parallels
    // shared folders, take no rename relative to a directory handle at all,
    // and get the destination's full path: the directory the handle holds,
    // unless something renames it in between.
    let attempts: &[(RenameTarget, RenameClass)] = if replace {
        &[
            (RenameTarget::Relative, RenameClass::Posix),
            (RenameTarget::Relative, RenameClass::Classic),
            (RenameTarget::FullPath, RenameClass::Posix),
            (RenameTarget::FullPath, RenameClass::Classic),
        ]
    } else {
        &[
            (RenameTarget::Relative, RenameClass::Classic),
            (RenameTarget::FullPath, RenameClass::Classic),
        ]
    };
    let name = destination.encode_wide().collect::<Vec<_>>();
    let mut relative = RenameRecord::new(directory.as_raw_handle(), &name)?;
    let mut attempt = 0;
    for delay_ms in [0, 5, 15, 50, 150, 450, 1_350, 4_050] {
        if delay_ms != 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
        let (status, renamed_into) = loop {
            let (target, class) = attempts[attempt];
            // The path is read again for each attempt, from the handle, so
            // that it follows the directory if it moves.
            let mut by_full_path;
            let mut renamed_into = None;
            let record = match target {
                RenameTarget::Relative => &mut relative,
                RenameTarget::FullPath => {
                    let directory_path = simulated::directory_path_for_rename(directory)?;
                    by_full_path = RenameRecord::new(
                        std::ptr::null_mut(),
                        &nt_path_in(&directory_path, &name)?,
                    )?;
                    renamed_into = Some(directory_path);
                    &mut by_full_path
                }
            };
            let status = record.apply(temporary, class, replace, target);
            if attempt + 1 < attempts.len()
                && matches!(
                    status,
                    STATUS_INVALID_PARAMETER | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED
                )
            {
                attempt += 1;
                continue;
            }
            break (status, renamed_into);
        };
        if status >= 0 {
            // A directory that moved between reading its path and the
            // rename may have left the file elsewhere, even in a directory
            // made at the old path since, on a file system that reports the
            // move to the handle. A file found elsewhere is deleted through
            // its handle where Windows lets it; one whose place can't be told
            // is left, and the write fails. Parallels shared folders, which
            // take renames by full path only, report no move to the handle,
            // so the file goes where the path leads, as any write by path.
            if let Some(renamed_into) = renamed_into {
                match landed_in(directory, temporary, &renamed_into) {
                    Ok(true) => {}
                    Ok(false) => {
                        if let Err(error) = delete_on_close(temporary) {
                            tracing::debug!("could not delete a file renamed elsewhere: {error}");
                        }
                        return Err(io::Error::other(
                            "the directory moved while a file was renamed into it",
                        ));
                    }
                    Err(error) => {
                        return Err(io::Error::new(
                            error.kind(),
                            format!(
                                "could not tell whether a file renamed by full path is in its directory: {error}"
                            ),
                        ));
                    }
                }
            }
            return Ok(());
        }
        let code = unsafe {
            // SAFETY: `status` is the NTSTATUS returned by `NtSetInformationFile`.
            RtlNtStatusToDosError(status)
        };
        let error = io::Error::from_raw_os_error(code as i32);
        if !matches!(code, ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
            || delay_ms == 4_050
            // A directory never gives way; see `is_directory_entry`.
            || (code == ERROR_ACCESS_DENIED
                && directory
                    .symlink_metadata(Path::new(destination))
                    .is_ok_and(|metadata| metadata.is_dir()))
        {
            return Err(error);
        }
    }
    Err(io::Error::other("atomic replacement retry loop exhausted"))
}

/// Where a rename record names its destination: by name in the directory
/// handle it holds, or by the destination's full path.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenameTarget {
    Relative,
    FullPath,
}

/// The rename asked for: with POSIX semantics, which only replace, or the
/// classic one.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenameClass {
    Posix,
    Classic,
}

/// A `FILE_RENAME_INFORMATION` record, which holds its destination name.
#[cfg(windows)]
struct RenameRecord {
    storage: Vec<usize>,
    bytes: u32,
}

#[cfg(windows)]
impl RenameRecord {
    /// The record of a rename to `name`, relative to the directory `root`,
    /// or with a null `root`, a full NT path.
    fn new(root: windows_sys::Win32::Foundation::HANDLE, name: &[u16]) -> io::Result<Self> {
        use std::mem::{offset_of, size_of};
        use windows_sys::Wdk::Storage::FileSystem::FILE_RENAME_INFORMATION;

        let name_bytes = name
            .len()
            .checked_mul(size_of::<u16>())
            .ok_or_else(|| io::Error::other("atomic destination file name is too long"))?;
        // Windows rejects a record shorter than the structure, whose one-unit
        // `FileName` and padding outlast a one-character name.
        let bytes = offset_of!(FILE_RENAME_INFORMATION, FileName)
            .checked_add(name_bytes)
            .ok_or_else(|| io::Error::other("atomic rename data is too large"))?
            .max(size_of::<FILE_RENAME_INFORMATION>());
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        let bytes = u32::try_from(bytes)
            .map_err(|_| io::Error::other("atomic rename data is too large"))?;
        let name_bytes = u32::try_from(name_bytes)
            .map_err(|_| io::Error::other("atomic destination file name is too long"))?;
        let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        unsafe {
            // SAFETY: `storage` is aligned and sized for the variable-length record, and the
            // UTF-16 name is copied in full.
            (*info).RootDirectory = root;
            (*info).FileNameLength = name_bytes;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                name.len(),
            );
        }
        Ok(Self { storage, bytes })
    }

    /// Renames `file` as `class` asks, replacing the destination when
    /// `replace` is set, and returns the NTSTATUS.
    fn apply(
        &mut self,
        file: &impl std::os::windows::io::AsRawHandle,
        class: RenameClass,
        replace: bool,
        target: RenameTarget,
    ) -> windows_sys::Win32::Foundation::NTSTATUS {
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
            FileRenameInformation, FileRenameInformationEx, NtSetInformationFile,
        };
        use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

        if simulated::refuses_rename(target) {
            return windows_sys::Win32::Foundation::STATUS_INVALID_PARAMETER;
        }
        let info = self.storage.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
        let information_class = unsafe {
            // SAFETY: `Flags` and `ReplaceIfExists` share the union at the start of the record
            // `new` initialized; the classic record reads only `ReplaceIfExists`.
            (*info).Anonymous.Flags = 0;
            match class {
                RenameClass::Posix => {
                    let mut flags = FILE_RENAME_POSIX_SEMANTICS;
                    if replace {
                        flags |= FILE_RENAME_REPLACE_IF_EXISTS;
                    }
                    (*info).Anonymous.Flags = flags;
                    FileRenameInformationEx
                }
                RenameClass::Classic => {
                    (*info).Anonymous.ReplaceIfExists = u8::from(replace);
                    FileRenameInformation
                }
            }
        };
        let mut io_status = IO_STATUS_BLOCK::default();
        unsafe {
            // SAFETY: `info` describes the initialized record of `self.bytes` bytes, and the
            // file and any root directory handle stay open for this synchronous call.
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut io_status,
                info.cast(),
                self.bytes,
                information_class,
            )
        }
    }
}

/// Has the open `file`, which needs `DELETE` access, deleted once its last
/// handle closes.
#[cfg(windows)]
fn delete_on_close(file: &cap_std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let information = FILE_DISPOSITION_INFO {
        DeleteFile: u8::from(true),
    };
    let size =
        u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).map_err(io::Error::other)?;
    // SAFETY: the handle stays open for the call, and `information` is a
    // complete record of `size` bytes.
    let set = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&information).cast(),
            size,
        )
    };
    if set == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether the open `file`, just renamed by full path into `renamed_into`,
/// is directly in the directory `directory` holds: the directory is still
/// at that path, or the file's own final path puts it there.
#[cfg(windows)]
fn landed_in(
    directory: &cap_std::fs::Dir,
    file: &cap_std::fs::File,
    renamed_into: &[u16],
) -> io::Result<bool> {
    use std::os::windows::ffi::OsStrExt as _;
    #[cfg(test)]
    if simulated::PLACE_UNREADABLE_AFTER_RENAME.take() {
        return Err(io::Error::other(
            "injected: the directory's path can't be read",
        ));
    }
    let directory_path = directory_final_path(directory)?;
    if directory_path == renamed_into {
        return Ok(true);
    }
    let file_path = crate::owner_only::final_path(file)?;
    let file_path = file_path.as_os_str().encode_wide().collect::<Vec<_>>();
    // A volume's root, as in `\\?\C:\`, ends in its separator.
    let separator = u16::from(b'\\');
    let directory_path = directory_path
        .strip_suffix(&[separator])
        .unwrap_or(&directory_path);
    Ok(file_path
        .iter()
        .rposition(|unit| *unit == separator)
        .is_some_and(|at| file_path[..at] == *directory_path))
}

/// The path the handle `directory` has now, as Windows gives it, with its
/// extended prefix.
#[cfg(windows)]
fn directory_final_path(directory: &cap_std::fs::Dir) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt as _;
    let final_path = crate::owner_only::final_path(directory)?;
    Ok(final_path.as_os_str().encode_wide().collect())
}

/// The NT path of `name` in the directory at `directory_path`, a final path,
/// as a rename with no root directory takes it: `\??\C:\dir\name`, or
/// `\??\UNC\server\share\dir\name`.
#[cfg(windows)]
fn nt_path_in(directory_path: &[u16], name: &[u16]) -> io::Result<Vec<u16>> {
    const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    const NT: [u16; 4] = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
    let rest = directory_path
        .strip_prefix(&VERBATIM)
        .ok_or_else(|| io::Error::other("a directory's final path has no extended prefix"))?;
    let mut path = Vec::with_capacity(NT.len() + rest.len() + 1 + name.len());
    path.extend_from_slice(&NT);
    path.extend_from_slice(rest);
    if path.last() != Some(&(b'\\' as u16)) {
        path.push(b'\\' as u16);
    }
    path.extend_from_slice(name);
    Ok(path)
}

/// Atomically replace a Unix symlink path without a predictable staging name.
#[cfg(unix)]
pub fn replace_symlink_atomic(path: &Path, target: &Path) -> io::Result<()> {
    let parent = destination_parent(path)?;
    let mut last_collision = None;
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let temporary = random_temp_path(parent)?;
        match std::os::unix::fs::symlink(target, &temporary) {
            Ok(()) => {
                let mut created = CreatedPath::new(temporary);
                replace_file(created.path(), path, false)?;
                created.disarm();
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_collision = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_collision.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate an exclusive temporary symlink",
        )
    }))
}

fn destination_parent(path: &Path) -> io::Result<&Path> {
    path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no file name: {}", path.display()),
        )
    })?;
    Ok(match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    })
}

#[cfg(unix)]
fn destination_mode(path: &Path, options: AtomicWriteOptions) -> io::Result<Option<u32>> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(mode) = options.unix_mode {
        return Ok(Some(mode & 0o7777));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            Ok(Some(metadata.permissions().mode() & 0o7777))
        }
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which reads the destination mode"
)]
fn destination_mode(_path: &Path, _options: AtomicWriteOptions) -> io::Result<Option<u32>> {
    Ok(None)
}

fn random_temp_path(parent: &Path) -> io::Result<PathBuf> {
    use base64::Engine;

    let mut random = [0u8; TEMP_RANDOM_BYTES];
    getrandom::fill(&mut random).map_err(|error| {
        io::Error::other(format!("failed to generate temporary file name: {error}"))
    })?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random);
    Ok(parent.join(format!(".lpm-{encoded}")))
}

/// Whether `name` matches the transient temporary-file shape produced by
/// [`write_file_atomic`] (`.lpm-` + the URL-safe base64 of
/// [`TEMP_RANDOM_BYTES`] random bytes). Directory scans that must not
/// observe in-flight rewrites — the v2 store tree hash in particular —
/// use this to skip the temporary while a sibling replaces a sidecar.
pub fn is_atomic_temp_name(name: &str) -> bool {
    const ENCODED_LEN: usize = TEMP_RANDOM_BYTES.div_ceil(3) * 4 - (3 - TEMP_RANDOM_BYTES % 3) % 3;
    name.strip_prefix(".lpm-").is_some_and(|suffix| {
        suffix.len() == ENCODED_LEN
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    })
}

fn create_temporary(
    parent: &Path,
    exact_mode: Option<u32>,
    owner_only: bool,
    mut next_path: impl FnMut() -> io::Result<PathBuf>,
) -> io::Result<CreatedTemporary> {
    let mut last_collision = None;
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let path = next_path()?;
        if path.parent() != Some(parent) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "temporary file path must be in the destination directory",
            ));
        }

        match open_temporary(&path, exact_mode, owner_only) {
            Ok(file) => return Ok(CreatedTemporary::new(path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_collision = Some(error);
            }
            Err(error) => return Err(error),
        }
    }

    Err(last_collision.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate an exclusive temporary file",
        )
    }))
}

fn open_temporary(path: &Path, exact_mode: Option<u32>, owner_only: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(not(unix))]
    let _ = exact_mode;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(exact_mode.unwrap_or(0o666));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
        use windows_sys::Win32::Storage::FileSystem::{DELETE, READ_CONTROL, WRITE_DAC};

        let security = if owner_only {
            READ_CONTROL | WRITE_DAC
        } else {
            0
        };
        options.access_mode(GENERIC_READ | GENERIC_WRITE | DELETE | security);
    }
    #[cfg(not(windows))]
    let _ = owner_only;
    options.open(path)
}

/// Opens the regular file at `path` for reading and writing without
/// following a link there, creating it when `create` is set, and gives it to
/// its owner alone as [`AtomicWriteOptions::owner_only`] gives a file it
/// writes. A file an earlier release left open to others is narrowed too.
pub fn open_owner_only_file(path: &Path, create: bool) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC,
        };

        options
            .access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "refusing a path that is a link or not a regular file: {}",
            path.display()
        )));
    }
    set_file_mode(&file, 0o600)?;
    #[cfg(any(target_os = "macos", windows))]
    restrict_to_owner(&file)?;
    Ok(file)
}

/// Applies [`AtomicWriteOptions::owner_only`] beyond the mode to a file just
/// created.
#[cfg(target_os = "macos")]
fn restrict_to_owner(file: impl std::os::fd::AsFd) -> io::Result<()> {
    crate::macos_acl::drop_extended_acl(file)
}

#[cfg(windows)]
fn restrict_to_owner(file: &impl std::os::windows::io::AsRawHandle) -> io::Result<()> {
    crate::owner_only::protect_file(file)
}

#[cfg(unix)]
fn set_file_mode(file: &File, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the file mode"
)]
fn set_file_mode(_file: &File, _mode: u32) -> io::Result<()> {
    Ok(())
}

struct CreatedTemporary {
    path: PathBuf,
    file: Option<File>,
    cleanup: bool,
}

impl CreatedTemporary {
    fn new(path: PathBuf, file: File) -> Self {
        Self {
            path,
            file: Some(file),
            cleanup: true,
        }
    }

    fn file(&self) -> io::Result<&File> {
        self.file
            .as_ref()
            .ok_or_else(|| io::Error::other("temporary file is already committed"))
    }

    fn file_mut(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is already committed"))
    }

    fn commit(&mut self, destination: &Path, write_through: bool) -> io::Result<()> {
        #[cfg(windows)]
        if !write_through
            && let Some(file) = self.file.as_ref()
            && try_rename_open_std_file_replacing(file, destination)?
        {
            drop(self.file.take());
            self.cleanup = false;
            return Ok(());
        }
        drop(self.file.take());
        replace_file(&self.path, destination, write_through)?;
        self.cleanup = false;
        Ok(())
    }
}

/// Attempt to atomically rename an open temporary `File` (opened with `DELETE`
/// access) to `destination` before closing it, avoiding the close-then-scan
/// sharing-violation window from Windows Defender before `MoveFileExW`.
/// Returns `Ok(true)` if renamed, `Ok(false)` to fall back to `MoveFileExW`.
#[cfg(windows)]
fn try_rename_open_std_file_replacing(file: &File, destination: &Path) -> io::Result<bool> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, RtlNtStatusToDosError,
        STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    };

    let extended = crate::absolute_extended_path(destination)?;
    let wide: Vec<u16> = extended.as_os_str().encode_wide().collect();
    let nt_path = verbatim_to_nt_path(&wide)?;
    let mut record = RenameRecord::new(std::ptr::null_mut(), &nt_path)?;
    let mut class = RenameClass::Posix;
    for delay_ms in [0, 5, 15, 50, 150, 450, 1_350, 4_050] {
        if delay_ms != 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
        let status = loop {
            let status = record.apply(file, class, true, RenameTarget::FullPath);
            if class == RenameClass::Posix
                && matches!(
                    status,
                    STATUS_INVALID_PARAMETER | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED
                )
            {
                class = RenameClass::Classic;
                continue;
            }
            break status;
        };
        if status >= 0 {
            return Ok(true);
        }
        if matches!(
            status,
            STATUS_INVALID_PARAMETER | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED
        ) {
            return Ok(false);
        }
        let code = unsafe {
            // SAFETY: `status` is the NTSTATUS returned by `NtSetInformationFile`.
            RtlNtStatusToDosError(status)
        };
        let error = io::Error::from_raw_os_error(code as i32);
        if !matches!(code, ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
            || delay_ms == 4_050
            || (code == ERROR_ACCESS_DENIED && is_unreplaceable_destination(destination))
        {
            return Err(error);
        }
    }
    Ok(false)
}

#[cfg(windows)]
fn verbatim_to_nt_path(extended: &[u16]) -> io::Result<Vec<u16>> {
    const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    const NT: [u16; 4] = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];
    let rest = extended
        .strip_prefix(&VERBATIM)
        .ok_or_else(|| io::Error::other("atomic destination path has no extended prefix"))?;
    let mut out = Vec::with_capacity(NT.len() + rest.len());
    out.extend_from_slice(&NT);
    out.extend_from_slice(rest);
    Ok(out)
}

impl Drop for CreatedTemporary {
    fn drop(&mut self) {
        drop(self.file.take());
        if self.cleanup {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
struct CreatedPath {
    path: PathBuf,
    cleanup: bool,
}

#[cfg(unix)]
impl CreatedPath {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cleanup: true,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.cleanup = false;
    }
}

#[cfg(unix)]
impl Drop for CreatedPath {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn sync_parent(parent: &Path) -> io::Result<()> {
    File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which syncs the parent directory"
)]
fn sync_parent(_parent: &Path) -> io::Result<()> {
    Ok(())
}

/// Renames `from` to `to` unless an entry is at `to`, which is an
/// `AlreadyExists` error. `Ok(false)` where the filesystem or platform
/// can't rename that way, and nothing moved.
#[cfg(target_os = "linux")]
pub fn rename_without_replacing(from: &Path, to: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt as _;

    let from = std::ffi::CString::new(from.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let renamed = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if renamed == 0 {
        return Ok(true);
    }
    no_replace_rename_unsupported(io::Error::last_os_error())
}

/// Renames `from` to `to` unless an entry is at `to`, which is an
/// `AlreadyExists` error. `Ok(false)` where the filesystem or platform
/// can't rename that way, and nothing moved.
#[cfg(target_os = "macos")]
pub fn rename_without_replacing(from: &Path, to: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt as _;

    let from = std::ffi::CString::new(from.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let renamed = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if renamed == 0 {
        return Ok(true);
    }
    no_replace_rename_unsupported(io::Error::last_os_error())
}

/// Renames `from` to `to` unless an entry is at `to`, which is an
/// `AlreadyExists` error. `Ok(false)` where the filesystem or platform
/// can't rename that way, and nothing moved.
#[cfg(windows)]
pub fn rename_without_replacing(from: &Path, to: &Path) -> io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let path = crate::absolute_extended_path(path)?;
        Ok(path.as_os_str().encode_wide().chain(Some(0)).collect())
    }

    let from = wide(from)?;
    let to = wide(to)?;
    // SAFETY: both pointers reference NUL-terminated UTF-16 buffers that
    // live for the duration of the call. Without MOVEFILE_REPLACE_EXISTING
    // the move fails when the destination exists.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } != 0 {
        return Ok(true);
    }
    Err(io::Error::last_os_error())
}

/// Renames `from` to `to` unless an entry is at `to`, which is an
/// `AlreadyExists` error. `Ok(false)` where the filesystem or platform
/// can't rename that way, and nothing moved.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn rename_without_replacing(_from: &Path, _to: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path, _write_through: bool) -> io::Result<()> {
    fs::rename(from, to)
}

#[cfg(windows)]
fn replace_file(from: &Path, to: &Path, write_through: bool) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let path = crate::absolute_extended_path(path)?;
        Ok(path.as_os_str().encode_wide().chain(Some(0)).collect())
    }

    let destination = to;
    let from = wide(from)?;
    let to = wide(to)?;
    let flags = if write_through {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_REPLACE_EXISTING
    };
    for delay_ms in [0, 5, 15, 50, 150, 450, 1_350, 4_050] {
        if delay_ms != 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
        // SAFETY: both pointers reference nul-terminated UTF-16 buffers that
        // live for the duration of the call.
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) };
        if ok != 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        let raw = error.raw_os_error().map(|code| code as u32);
        if !matches!(
            raw,
            Some(ERROR_SHARING_VIOLATION) | Some(ERROR_ACCESS_DENIED)
        ) || delay_ms == 4_050
            || (raw == Some(ERROR_ACCESS_DENIED) && is_unreplaceable_destination(destination))
        {
            return Err(error);
        }
    }
    Err(io::Error::other("atomic replacement retry loop exhausted"))
}

/// Whether `path` is a directory, a directory symlink, or a read-only file,
/// none of which an atomic file rename can replace: Windows reports those as
/// `ACCESS_DENIED` just like a transient scanner lock, so retrying would only
/// stall before returning the same error.
#[cfg(windows)]
fn is_unreplaceable_destination(path: &Path) -> bool {
    use std::os::windows::fs::{FileTypeExt as _, MetadataExt as _};
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;

    fs::symlink_metadata(path).is_ok_and(|metadata| {
        let file_type = metadata.file_type();
        file_type.is_dir()
            || file_type.is_symlink_dir()
            || (metadata.file_attributes() & FILE_ATTRIBUTE_READONLY != 0)
    })
}

/// A file's device and number, which no other file shares while it
/// exists.
#[cfg(unix)]
pub fn file_identity(file: &std::fs::File) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
pub fn file_identity(file: &std::fs::File) -> io::Result<(u64, u64)> {
    let information = windows_file_information(file)?;
    Ok((
        u64::from(information.dwVolumeSerialNumber),
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow),
    ))
}

#[cfg(windows)]
pub(crate) fn windows_file_information(
    file: &std::fs::File,
) -> io::Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is valid for the call and `information` is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(information)
}

#[cfg(not(any(unix, windows)))]
pub fn file_identity(_file: &std::fs::File) -> io::Result<(u64, u64)> {
    Ok((0, 0))
}

/// A directory handle's device/volume and file number.
#[cfg(unix)]
pub fn dir_identity(dir: &cap_std::fs::Dir) -> io::Result<(u64, u64)> {
    use cap_std::fs::MetadataExt as _;
    let metadata = dir.dir_metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
pub fn dir_identity(dir: &cap_std::fs::Dir) -> io::Result<(u64, u64)> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `dir.as_raw_handle()` is a live open directory handle and `information` is writable.
    if unsafe { GetFileInformationByHandle(dir.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        u64::from(information.dwVolumeSerialNumber),
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow),
    ))
}

#[cfg(not(any(unix, windows)))]
pub fn dir_identity(_dir: &cap_std::fs::Dir) -> io::Result<(u64, u64)> {
    Ok((0, 0))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::write_file_atomic_with_options;
    use super::{
        AtomicWriteOptions, create_file_atomic_in_dir_with_options, create_temporary,
        rename_without_replacing, simulated, write_file_atomic, write_file_atomic_in_dir_with,
    };
    use std::fs;
    use std::io::{self, Write as _};

    #[test]
    fn renaming_without_replacing_moves_to_a_free_name_and_refuses_a_taken_one() {
        let temp = tempfile::tempdir().unwrap();
        let from = temp.path().join("from");
        let free = temp.path().join("free");
        let taken = temp.path().join("taken");
        fs::write(&from, b"moved").unwrap();
        fs::write(&taken, b"kept").unwrap();

        let error = rename_without_replacing(&from, &taken).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&taken).unwrap(), b"kept");
        assert!(from.is_file());

        assert!(rename_without_replacing(&from, &free).unwrap());
        assert_eq!(fs::read(&free).unwrap(), b"moved");
        assert!(!from.exists());
    }

    fn create(dir: &std::path::Path, contents: &[u8]) -> io::Result<Option<()>> {
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir, cap_std::ambient_authority()).unwrap();
        create_file_atomic_in_dir_with_options(
            &directory,
            ".env".as_ref(),
            AtomicWriteOptions::new().owner_only(),
            |file| file.write_all(contents),
        )
    }

    fn leftover_temporaries(dir: &std::path::Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".lpm-"))
            .collect()
    }

    #[test]
    fn without_hard_links_a_new_file_is_renamed_into_place_whole() {
        simulated::NO_HARD_LINKS.set(true);
        let dir = tempfile::tempdir().unwrap();

        let first = create(dir.path(), b"TOKEN=first\n");
        let second = create(dir.path(), b"TOKEN=second\n");
        simulated::NO_HARD_LINKS.set(false);

        assert_eq!(first.unwrap(), Some(()));
        assert_eq!(second.unwrap(), None);
        assert_eq!(fs::read(dir.path().join(".env")).unwrap(), b"TOKEN=first\n");
        assert!(leftover_temporaries(dir.path()).is_empty());
    }

    #[test]
    fn a_copy_that_fails_leaves_no_partial_file_for_the_retry_to_keep() {
        simulated::NO_HARD_LINKS.set(true);
        simulated::NO_RENAME_WITHOUT_REPLACING.set(true);
        simulated::FAILING_COPY.set(true);
        let dir = tempfile::tempdir().unwrap();

        let failed = create(dir.path(), b"TOKEN=complete\n");
        let destination_after_failure = dir.path().join(".env").exists();
        simulated::FAILING_COPY.set(false);
        let retried = create(dir.path(), b"TOKEN=complete\n");
        simulated::NO_HARD_LINKS.set(false);
        simulated::NO_RENAME_WITHOUT_REPLACING.set(false);

        assert!(failed.is_err());
        assert!(!destination_after_failure);
        assert_eq!(retried.unwrap(), Some(()));
        assert_eq!(
            fs::read(dir.path().join(".env")).unwrap(),
            b"TOKEN=complete\n"
        );
        assert!(leftover_temporaries(dir.path()).is_empty());
    }

    #[test]
    fn a_failed_copy_leaves_a_file_that_replaced_it_alone() {
        simulated::NO_HARD_LINKS.set(true);
        simulated::NO_RENAME_WITHOUT_REPLACING.set(true);
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env"), b"USER=kept\n").unwrap();

        let kept = create(dir.path(), b"TOKEN=new\n");
        simulated::NO_HARD_LINKS.set(false);
        simulated::NO_RENAME_WITHOUT_REPLACING.set(false);

        assert_eq!(kept.unwrap(), None);
        assert_eq!(fs::read(dir.path().join(".env")).unwrap(), b"USER=kept\n");
    }

    #[test]
    fn capability_relative_atomic_write_replaces_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("graph.html"), b"before").unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        write_file_atomic_in_dir_with(&directory, "graph.html".as_ref(), |file| {
            file.write_all(b"after")
        })
        .unwrap();

        assert_eq!(fs::read(dir.path().join("graph.html")).unwrap(), b"after");
    }

    #[cfg(unix)]
    #[test]
    fn capability_relative_atomic_write_syncs_a_nested_directory() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("nested")).unwrap();
        let root =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let directory = root.open_dir("nested").unwrap();
        super::write_file_atomic_in_dir_with_options(
            &directory,
            "state.json".as_ref(),
            AtomicWriteOptions::new().sync_file().sync_parent(),
            |file| file.write_all(b"state"),
        )
        .unwrap();
        assert_eq!(directory.read("state.json").unwrap(), b"state");
    }

    #[test]
    fn capability_relative_atomic_write_cleans_its_temporary_after_callback_failure() {
        let dir = tempfile::tempdir().unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        let result: io::Result<()> =
            write_file_atomic_in_dir_with(&directory, "graph.html".as_ref(), |file| {
                file.write_all(b"partial")?;
                Err(io::Error::other("render failed"))
            });

        assert!(result.is_err());
        assert!(!dir.path().join("graph.html").exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn capability_relative_atomic_write_replaces_a_destination_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().join("sentinel");
        let destination = dir.path().join("graph.html");
        fs::write(&sentinel, b"outside").unwrap();
        symlink(&sentinel, &destination).unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        write_file_atomic_in_dir_with(&directory, "graph.html".as_ref(), |file| {
            file.write_all(b"replacement")
        })
        .unwrap();

        assert_eq!(fs::read(&sentinel).unwrap(), b"outside");
        assert_eq!(fs::read(&destination).unwrap(), b"replacement");
        assert!(!fs::symlink_metadata(destination).unwrap().is_symlink());
    }

    #[test]
    fn write_file_atomic_replaces_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        fs::write(&path, br#"{"name":"before"}"#).unwrap();

        write_file_atomic(&path, br#"{"name":"after"}"#).unwrap();

        assert_eq!(fs::read(&path).unwrap(), br#"{"name":"after"}"#);
        let tmp_files = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".lpm-"))
            .count();
        assert_eq!(tmp_files, 0);
    }

    #[test]
    fn write_file_atomic_cleans_temp_file_when_replace_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package.json");
        fs::create_dir(&path).unwrap();

        assert!(write_file_atomic(&path, b"not a directory").is_err());
        let tmp_files = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".lpm-"))
            .count();
        assert_eq!(tmp_files, 0);
    }

    #[cfg(unix)]
    #[test]
    fn exclusive_creation_skips_symlink_and_hardlink_collisions_without_mutating_them() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let sentinel = external.path().join("sentinel");
        let symlink_collision = dir.path().join(".symlink-collision");
        let hardlink_collision = dir.path().join(".hardlink-collision");
        let available = dir.path().join(".available");
        fs::write(&sentinel, b"sentinel").unwrap();
        symlink(&sentinel, &symlink_collision).unwrap();
        fs::hard_link(&sentinel, &hardlink_collision).unwrap();
        let candidates = [
            symlink_collision.clone(),
            hardlink_collision.clone(),
            available.clone(),
        ];
        let mut index = 0;

        let temporary = create_temporary(dir.path(), None, false, || {
            let candidate = candidates[index].clone();
            index += 1;
            Ok(candidate)
        })
        .unwrap();
        drop(temporary);

        assert_eq!(fs::read(&sentinel).unwrap(), b"sentinel");
        assert!(symlink_collision.exists());
        assert!(hardlink_collision.exists());
        assert!(!available.exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_replaces_destination_symlink_without_dereferencing_it() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let sentinel = external.path().join("sentinel");
        let destination = dir.path().join("package.json");
        fs::write(&sentinel, b"external").unwrap();
        symlink(&sentinel, &destination).unwrap();

        write_file_atomic(&destination, b"replacement").unwrap();

        assert_eq!(fs::read(&sentinel).unwrap(), b"external");
        assert_eq!(fs::read(&destination).unwrap(), b"replacement");
        assert!(
            !fs::symlink_metadata(&destination)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_replaces_destination_hardlink_without_mutating_other_link() {
        let dir = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let sentinel = external.path().join("sentinel");
        let destination = dir.path().join("package.json");
        fs::write(&sentinel, b"external").unwrap();
        fs::hard_link(&sentinel, &destination).unwrap();

        write_file_atomic(&destination, b"replacement").unwrap();

        assert_eq!(fs::read(&sentinel).unwrap(), b"external");
        assert_eq!(fs::read(&destination).unwrap(), b"replacement");
    }

    #[cfg(unix)]
    #[test]
    fn replace_symlink_atomic_replaces_path_entry() {
        use super::replace_symlink_atomic;

        let dir = tempfile::tempdir().unwrap();
        let old_target = dir.path().join("old");
        let new_target = dir.path().join("new");
        let link = dir.path().join("command");
        fs::write(&old_target, b"old").unwrap();
        fs::write(&new_target, b"new").unwrap();
        std::os::unix::fs::symlink(&old_target, &link).unwrap();

        replace_symlink_atomic(&link, &new_target).unwrap();

        assert_eq!(fs::read_link(&link).unwrap(), new_target);
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_write_creates_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("restricted-cache");

        write_file_atomic_with_options(
            &destination,
            b"secret",
            AtomicWriteOptions::new().unix_mode(0o600),
        )
        .unwrap();

        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn default_write_preserves_existing_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("script");
        fs::write(&destination, b"before").unwrap();
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o751)).unwrap();

        write_file_atomic(&destination, b"after").unwrap();

        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o751
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_directory_in_the_way_fails_the_write_without_the_retries() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("proxy.json");
        fs::create_dir(&destination).unwrap();
        let started = std::time::Instant::now();

        let error = write_file_atomic(&destination, b"state").unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the write retried a directory for {:?}",
            started.elapsed()
        );
        assert!(destination.is_dir());
    }

    #[cfg(windows)]
    #[test]
    fn a_directory_in_the_way_fails_a_write_through_a_directory_handle_without_the_retries() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("cert.pem")).unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let started = std::time::Instant::now();

        let error = write_file_atomic_in_dir_with(&directory, "cert.pem".as_ref(), |file| {
            file.write_all(b"certificate")
        })
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the write retried a directory for {:?}",
            started.elapsed()
        );
        assert!(dir.path().join("cert.pem").is_dir());
    }

    #[cfg(windows)]
    fn write_twice_and_read(dir: &std::path::Path) -> Vec<Vec<u8>> {
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir, cap_std::ambient_authority()).unwrap();
        [b"first".as_slice(), b"again".as_slice()]
            .iter()
            .map(|contents| {
                write_file_atomic_in_dir_with(&directory, ".gitignore".as_ref(), |file| {
                    file.write_all(contents)
                })
                .unwrap();
                fs::read(dir.join(".gitignore")).unwrap()
            })
            .collect()
    }

    #[cfg(windows)]
    #[test]
    fn a_share_that_refuses_renames_relative_to_a_directory_still_gets_the_file() {
        simulated::NO_RELATIVE_RENAME.set(true);
        let dir = tempfile::tempdir().unwrap();

        let written = std::panic::catch_unwind(|| write_twice_and_read(dir.path()));
        simulated::NO_RELATIVE_RENAME.set(false);

        assert_eq!(written.unwrap(), [b"first".to_vec(), b"again".to_vec()]);
        assert!(leftover_temporaries(dir.path()).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_share_without_hard_links_or_relative_renames_creates_a_file_only_once() {
        simulated::NO_HARD_LINKS.set(true);
        simulated::NO_RELATIVE_RENAME.set(true);
        let dir = tempfile::tempdir().unwrap();

        let first = create(dir.path(), b"TOKEN=first\n");
        let second = create(dir.path(), b"TOKEN=second\n");
        simulated::NO_HARD_LINKS.set(false);
        simulated::NO_RELATIVE_RENAME.set(false);

        assert_eq!(first.unwrap(), Some(()));
        assert_eq!(second.unwrap(), None);
        assert_eq!(fs::read(dir.path().join(".env")).unwrap(), b"TOKEN=first\n");
        assert!(leftover_temporaries(dir.path()).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_rename_by_full_path_that_lands_in_another_directory_fails_the_write() {
        let dir = tempfile::tempdir().unwrap();
        let held = dir.path().join("held");
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir(&held).unwrap();
        fs::create_dir(&elsewhere).unwrap();
        let open = |path: &std::path::Path| {
            cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority()).unwrap()
        };
        let elsewhere_path = crate::owner_only::final_path(&open(&elsewhere)).unwrap();
        let directory = open(&held);
        // As on a share whose directory moved, and another took its path,
        // between reading the path and the rename.
        simulated::NO_RELATIVE_RENAME.set(true);
        simulated::RENAME_INTO_ANOTHER_DIRECTORY.set(Some(elsewhere_path));

        let written = write_file_atomic_in_dir_with(&directory, ".gitignore".as_ref(), |file| {
            file.write_all(b"state")
        });
        simulated::NO_RELATIVE_RENAME.set(false);
        simulated::RENAME_INTO_ANOTHER_DIRECTORY.set(None);

        let error = written.unwrap_err();
        assert!(error.to_string().contains("the directory moved"), "{error}");
        assert!(!held.join(".gitignore").exists());
        assert_eq!(
            fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "the stray file stayed"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_rename_by_full_path_whose_place_can_t_be_read_fails_without_deleting_the_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".gitignore"), b"old").unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        simulated::NO_RELATIVE_RENAME.set(true);
        simulated::PLACE_UNREADABLE_AFTER_RENAME.set(true);

        let written = write_file_atomic_in_dir_with(&directory, ".gitignore".as_ref(), |file| {
            file.write_all(b"new")
        });
        simulated::NO_RELATIVE_RENAME.set(false);
        simulated::PLACE_UNREADABLE_AFTER_RENAME.set(false);

        let error = written.unwrap_err();
        assert!(error.to_string().contains("could not tell"), "{error}");
        // The file replaced the old one before the check, and stays.
        assert_eq!(fs::read(dir.path().join(".gitignore")).unwrap(), b"new");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_in_a_network_folder_is_written_and_replaced_inside_it() {
        let dir = tempfile::tempdir().unwrap();
        let Some(network) = crate::test_network_path::through_network(dir.path()) else {
            return;
        };

        assert_eq!(
            write_twice_and_read(&network),
            [b"first".to_vec(), b"again".to_vec()]
        );
        assert_eq!(fs::read(dir.path().join(".gitignore")).unwrap(), b"again");
        assert!(leftover_temporaries(dir.path()).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_one_character_file_name_is_written_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        for contents in [b"first", b"again"] {
            write_file_atomic_in_dir_with(&directory, "a".as_ref(), |file| {
                file.write_all(contents)
            })
            .unwrap();
            assert_eq!(fs::read(dir.path().join("a")).unwrap(), contents);
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_replacement_lands_while_another_handle_holds_the_old_file_open() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join(".gitignore");
        fs::write(&destination, b"old").unwrap();
        let held = fs::File::open(&destination).unwrap();
        let directory =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        write_file_atomic_in_dir_with(&directory, ".gitignore".as_ref(), |file| {
            file.write_all(b"new")
        })
        .unwrap();

        assert_eq!(fs::read(&destination).unwrap(), b"new");
        let mut still_open = Vec::new();
        io::Read::read_to_end(&mut &held, &mut still_open).unwrap();
        assert_eq!(still_open, b"old");
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_creation_skips_existing_file_collision() {
        let dir = tempfile::tempdir().unwrap();
        let collision = dir.path().join(".collision");
        let available = dir.path().join(".available");
        fs::write(&collision, b"attacker-owned").unwrap();
        let candidates = [collision.clone(), available.clone()];
        let mut index = 0;

        let temporary = create_temporary(dir.path(), None, false, || {
            let candidate = candidates[index].clone();
            index += 1;
            Ok(candidate)
        })
        .unwrap();
        drop(temporary);

        assert_eq!(fs::read(&collision).unwrap(), b"attacker-owned");
        assert!(!available.exists());
    }

    #[cfg(windows)]
    #[test]
    fn write_file_atomic_replaces_destination_symlink_when_privileged() {
        use std::os::windows::fs::symlink_file;

        let dir = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let sentinel = external.path().join("sentinel");
        let destination = dir.path().join("package.json");
        fs::write(&sentinel, b"external").unwrap();
        if symlink_file(&sentinel, &destination).is_err() {
            return;
        }

        write_file_atomic(&destination, b"replacement").unwrap();

        assert_eq!(fs::read(&sentinel).unwrap(), b"external");
        assert_eq!(fs::read(&destination).unwrap(), b"replacement");
    }

    #[cfg(windows)]
    #[test]
    fn write_file_atomic_creates_and_replaces_beyond_max_path() {
        let root = tempfile::tempdir().unwrap();
        let root_text = root.path().to_str().unwrap();
        let ordinary_root = root_text.strip_prefix(r"\\?\").unwrap_or(root_text);
        let mut parent = std::path::PathBuf::from(ordinary_root);
        while parent.as_os_str().len() < 300 {
            parent.push("nested-directory-with-spaces ü");
        }
        fs::create_dir_all(&parent).unwrap();
        let path = parent.join(".lpm-object-integrity");
        assert!(!path.to_str().unwrap().starts_with(r"\\?\"));

        write_file_atomic(&path, b"first").unwrap();
        write_file_atomic(&path, b"replacement").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn write_file_atomic_supports_near_max_path_destination() {
        use std::os::windows::ffi::OsStrExt;

        fn utf16_len(path: &std::path::Path) -> usize {
            path.as_os_str().encode_wide().count()
        }

        let dir = tempfile::tempdir().unwrap();
        let padding_len = 230usize
            .checked_sub(utf16_len(dir.path()) + 1)
            .expect("temporary root must leave room for padding");
        let parent = dir.path().join("x".repeat(padding_len));
        fs::create_dir(&parent).unwrap();
        let path = parent.join(".lpm-object-integrity");
        let legacy_tmp = parent.join(format!(
            "..lpm-object-integrity.tmp.{}.0",
            std::process::id()
        ));

        assert!(utf16_len(&path) < 260);
        assert!(utf16_len(&legacy_tmp) >= 260);

        write_file_atomic(&path, b"sha256-test\n").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"sha256-test\n");
    }

    #[test]
    fn write_file_atomic_with_derived_name_publishes_and_cleans_up_on_error() {
        use std::ffi::OsString;

        let dir = tempfile::tempdir().unwrap();
        let cap_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        let written = super::write_file_atomic_in_dir_with_derived_name(
            &cap_dir,
            AtomicWriteOptions::new().owner_only().sync_file(),
            |file| -> io::Result<(OsString, usize)> {
                file.write_all(b"derived-blob")?;
                Ok((OsString::from("deadbeef"), 12))
            },
        )
        .unwrap();
        assert_eq!(written, 12);
        assert_eq!(
            fs::read(dir.path().join("deadbeef")).unwrap(),
            b"derived-blob"
        );

        let invalid = super::write_file_atomic_in_dir_with_derived_name(
            &cap_dir,
            AtomicWriteOptions::new().owner_only(),
            |file| -> io::Result<(OsString, ())> {
                file.write_all(b"bad-name")?;
                Ok((OsString::from("../escape"), ()))
            },
        );
        assert!(invalid.is_err());

        let failed = super::write_file_atomic_in_dir_with_derived_name(
            &cap_dir,
            AtomicWriteOptions::new().owner_only(),
            |file| -> io::Result<(OsString, ())> {
                file.write_all(b"partial")?;
                Err(io::Error::other("simulated write failure"))
            },
        );
        assert!(failed.is_err());

        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["deadbeef"]);
    }

    #[test]
    fn create_file_atomic_ex_reports_inode_preserved_and_respects_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let cap_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();

        let created = super::create_file_atomic_in_dir_with_options_ex(
            &cap_dir,
            std::ffi::OsStr::new("record.json"),
            AtomicWriteOptions::new(),
            |file| file.write_all(b"{\"ok\":true}"),
        )
        .unwrap();
        let ((), inode_preserved) = created.expect("fresh create must succeed");
        assert!(
            inode_preserved,
            "native rename/hardlink publish preserves inode"
        );
        assert_eq!(
            fs::read(dir.path().join("record.json")).unwrap(),
            b"{\"ok\":true}"
        );

        let raced = super::create_file_atomic_in_dir_with_options_ex(
            &cap_dir,
            std::ffi::OsStr::new("record.json"),
            AtomicWriteOptions::new(),
            |file| file.write_all(b"{\"winner\":\"loser\"}"),
        )
        .unwrap();
        assert!(raced.is_none(), "existing destination must return Ok(None)");
        assert_eq!(
            fs::read(dir.path().join("record.json")).unwrap(),
            b"{\"ok\":true}"
        );

        // When both hard links and no-replace renames are unavailable, the
        // copy fallback creates a fresh inode and must report `inode_preserved == false`.
        simulated::NO_HARD_LINKS.set(true);
        simulated::NO_RENAME_WITHOUT_REPLACING.set(true);
        let fallback = super::create_file_atomic_in_dir_with_options_ex(
            &cap_dir,
            std::ffi::OsStr::new("record-copy.json"),
            AtomicWriteOptions::new(),
            |file| file.write_all(b"{\"copy\":true}"),
        );
        simulated::NO_HARD_LINKS.set(false);
        simulated::NO_RENAME_WITHOUT_REPLACING.set(false);
        let ((), fallback_inode_preserved) = fallback
            .unwrap()
            .expect("copy fallback create must succeed");
        assert!(
            !fallback_inode_preserved,
            "copy fallback creates a new inode and must report inode_preserved == false"
        );
        assert_eq!(
            fs::read(dir.path().join("record-copy.json")).unwrap(),
            b"{\"copy\":true}"
        );

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert!(
                !super::no_replace_rename_unsupported(io::Error::from_raw_os_error(libc::EXDEV))
                    .unwrap(),
                "EXDEV must fall back instead of hard failing"
            );
            assert!(
                !super::no_replace_rename_unsupported(io::Error::from_raw_os_error(libc::EPERM))
                    .unwrap(),
                "EPERM must fall back instead of hard failing"
            );
        }
    }

    #[test]
    fn durability_levels_write_atomically_across_path_and_capability_apis() {
        let dir = tempfile::tempdir().unwrap();
        let cap_dir =
            cap_std::fs::Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        for (idx, durability) in [
            super::Durability::Atomic,
            super::Durability::Ordered,
            super::Durability::Full,
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.path().join(format!("path-{idx}.txt"));
            let payload = format!("payload-{durability:?}");
            super::write_file_atomic_with_options(
                &path,
                payload.as_bytes(),
                AtomicWriteOptions::new().durability(durability),
            )
            .unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), payload);

            let cap_name = std::ffi::OsString::from(format!("cap-{idx}.txt"));
            super::write_file_atomic_in_dir_with_options(
                &cap_dir,
                &cap_name,
                AtomicWriteOptions::new().durability(durability),
                |file| file.write_all(payload.as_bytes()),
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(dir.path().join(format!("cap-{idx}.txt"))).unwrap(),
                payload
            );
        }
    }
}
