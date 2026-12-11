//! Reading a local folder through directory descriptors. Each directory and
//! file is opened relative to its parent's descriptor without following a
//! link, and checked to be the entry the listing saw, so an entry swapped
//! for a link while a copy reads the folder fails to open instead of being
//! read through to somewhere outside it.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// An open directory of the folder being read.
pub(super) struct Dir {
    fd: OwnedFd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Dir,
    File,
    Symlink,
    Other,
}

/// One entry of a [`Dir`] as its listing saw it.
pub(super) struct Entry {
    pub(super) name: OsString,
    pub(super) kind: Kind,
    identity: (u64, u64),
}

impl Dir {
    /// Opens the folder itself.
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let path = c_string(path.as_os_str())?;
        // SAFETY: `path` is NUL-terminated.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        owned(fd).map(|fd| Self { fd })
    }

    /// The directory's entries, each with the kind of the entry itself (a
    /// link is a [`Kind::Symlink`], never what it points to).
    pub(super) fn entries(&self) -> io::Result<Vec<Entry>> {
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                // SAFETY: `self.0` came from `fdopendir` and is closed once here.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }

        // SAFETY: `self.fd` is an open descriptor; the duplicate is owned below.
        let duplicate = owned(unsafe { libc::dup(self.fd.as_raw_fd()) })?;
        let raw = std::os::fd::IntoRawFd::into_raw_fd(duplicate);
        // SAFETY: `raw` is an open directory descriptor; `fdopendir` owns it on success.
        let stream = unsafe { libc::fdopendir(raw) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so `raw` is still ours to close.
            unsafe {
                libc::close(raw);
            }
            return Err(error);
        }
        let stream = Stream(stream);
        // A duplicate shares the original's position; start from the top.
        // SAFETY: `stream.0` is a live directory stream.
        unsafe { libc::rewinddir(stream.0) };

        let mut names = Vec::new();
        loop {
            clear_errno();
            // SAFETY: `stream.0` is a live directory stream used only on this thread.
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                if error.raw_os_error().unwrap_or(0) != 0 {
                    return Err(error);
                }
                break;
            }
            // SAFETY: `readdir` returned a live entry whose `d_name` is NUL-terminated.
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name = name.to_bytes();
            if name != b"." && name != b".." {
                names.push(OsString::from_vec(name.to_vec()));
            }
        }
        drop(stream);

        names
            .into_iter()
            .map(|name| {
                let status = self.status_of(&name)?;
                Ok(Entry {
                    kind: kind_of(status.st_mode),
                    identity: identity_of(&status),
                    name,
                })
            })
            .collect()
    }

    /// Opens the directory `entry` names, provided it is still that
    /// directory and not a link.
    pub(super) fn open_dir(&self, entry: &Entry) -> io::Result<Self> {
        let fd = self.open_at(
            &entry.name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )?;
        // SAFETY: `libc::stat` is plain data; an all-zero value is valid.
        let mut status: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is open and `status` is writable.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut status) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if identity_of(&status) != entry.identity {
            return Err(replaced());
        }
        Ok(Self { fd })
    }

    /// Opens the regular file `entry` names, provided it is still that file
    /// and not a link.
    pub(super) fn open_file(&self, entry: &Entry) -> io::Result<(File, Metadata)> {
        let (file, metadata) = self.open_regular_file(&entry.name)?;
        expect_identity(&metadata, entry.identity)?;
        Ok((file, metadata))
    }

    /// Where the link `name` points, as written.
    pub(super) fn read_link(&self, name: &OsStr) -> io::Result<PathBuf> {
        let name = c_string(name)?;
        let mut buffer = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: `self.fd` is an open directory, `name` is NUL-terminated and
        // `buffer` has room for `buffer.len()` bytes.
        let length = unsafe {
            libc::readlinkat(
                self.fd.as_raw_fd(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        let length = usize::try_from(length).map_err(|_| io::Error::last_os_error())?;
        buffer.truncate(length);
        Ok(PathBuf::from(OsString::from_vec(buffer)))
    }

    /// Opens the regular file at `relative`, below this directory, opening
    /// every directory on the way without following a link.
    pub(super) fn open_file_beneath(&self, relative: &Path) -> io::Result<(File, Metadata)> {
        let mut names = Vec::new();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a plain relative path",
                ));
            };
            names.push(name);
        }
        let Some((file, parents)) = names.split_last() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
        };
        let mut owned_parent: Option<Self> = None;
        for name in parents {
            let parent = owned_parent.as_ref().unwrap_or(self);
            let fd = parent.open_at(
                name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )?;
            owned_parent = Some(Self { fd });
        }
        owned_parent
            .as_ref()
            .unwrap_or(self)
            .open_regular_file(file)
    }

    fn open_regular_file(&self, name: &OsStr) -> io::Result<(File, Metadata)> {
        let file =
            File::from(self.open_at(name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC)?);
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        Ok((file, metadata))
    }

    fn open_at(&self, name: &OsStr, flags: libc::c_int) -> io::Result<OwnedFd> {
        let name = c_string(name)?;
        // SAFETY: `self.fd` is an open directory and `name` is NUL-terminated.
        owned(unsafe { libc::openat(self.fd.as_raw_fd(), name.as_ptr(), flags) })
    }

    fn status_of(&self, name: &OsStr) -> io::Result<libc::stat> {
        let name = c_string(name)?;
        // SAFETY: `libc::stat` is plain data; an all-zero value is valid.
        let mut status: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `self.fd` is an open directory, `name` is NUL-terminated and
        // `status` is writable.
        let result = unsafe {
            libc::fstatat(
                self.fd.as_raw_fd(),
                name.as_ptr(),
                &mut status,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(status)
    }
}

fn kind_of(mode: libc::mode_t) -> Kind {
    match mode & libc::S_IFMT {
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFREG => Kind::File,
        libc::S_IFLNK => Kind::Symlink,
        _ => Kind::Other,
    }
}

#[expect(
    clippy::unnecessary_cast,
    reason = "st_dev and st_ino are narrower than u64 on some platforms"
)]
fn identity_of(status: &libc::stat) -> (u64, u64) {
    (status.st_dev as u64, status.st_ino as u64)
}

fn expect_identity(metadata: &Metadata, identity: (u64, u64)) -> io::Result<()> {
    if (metadata.dev(), metadata.ino()) == identity {
        Ok(())
    } else {
        Err(replaced())
    }
}

fn replaced() -> io::Error {
    io::Error::other("replaced while being read")
}

fn owned(fd: libc::c_int) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn c_string(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
}

#[cfg(target_os = "linux")]
fn clear_errno() {
    // SAFETY: `__errno_location` returns this thread's errno.
    unsafe {
        *libc::__errno_location() = 0;
    }
}

#[cfg(target_os = "macos")]
fn clear_errno() {
    // SAFETY: `__error` returns this thread's errno.
    unsafe {
        *libc::__error() = 0;
    }
}

/// Copies the open regular file `source` to a new file at `destination`
/// with its permissions.
pub(super) fn copy_open_file(
    source: &mut File,
    metadata: &Metadata,
    destination: &Path,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        super::super::fs_util::linux_copy::copy_open_file(source, metadata, destination)
    }
    #[cfg(target_os = "macos")]
    {
        let target = c_string(destination.as_os_str())?;
        // A clone shares the file's blocks on APFS and copies its metadata.
        // SAFETY: `source` is open and `target` is NUL-terminated.
        if unsafe { libc::fclonefileat(source.as_raw_fd(), libc::AT_FDCWD, target.as_ptr(), 0) }
            == 0
        {
            return Ok(());
        }
        copy_through(source, metadata, destination)
    }
}

#[cfg(target_os = "macos")]
fn copy_through(source: &mut File, metadata: &Metadata, destination: &Path) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mode = metadata.permissions().mode() & 0o7777;
    let mut copy = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(destination)?;
    let copied = io::copy(source, &mut copy)
        .and_then(|_| copy.set_permissions(std::fs::Permissions::from_mode(mode)));
    if copied.is_err() {
        drop(copy);
        let _ = std::fs::remove_file(destination);
    }
    copied
}
