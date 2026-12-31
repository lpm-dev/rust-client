use std::fs::{File, Metadata};
#[cfg(debug_assertions)]
use std::io::Write as _;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use thiserror::Error;

const INITIAL_BUFFER_CAPACITY_BYTES: u64 = 8 * 1024;
const MAX_PREALLOC_CAPACITY_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size accepted for local JSON, TOML, YAML, and dotenv configuration.
pub const CONFIG_FILE_SIZE_CAP_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum size accepted for each `.npmrc` configuration layer.
pub const NPMRC_FILE_SIZE_CAP_BYTES: u64 = 1024 * 1024;

/// Maximum size accepted for a CA bundle, client certificate, or private key.
pub const TLS_MATERIAL_FILE_SIZE_CAP_BYTES: u64 = 1024 * 1024;

/// Maximum aggregate TLS material retained by one registry client bundle.
pub const TLS_MATERIAL_AGGREGATE_CAP_BYTES: u64 = 16 * 1024 * 1024;

/// The first `limit` bytes of the file at `path`, or all of it if it is
/// shorter. A file of any size costs at most `limit` bytes.
pub fn read_file_prefix(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let capacity = usize::try_from(limit.min(INITIAL_BUFFER_CAPACITY_BYTES))
        .map_err(|_| io::Error::other("file prefix capacity is unsupported"))?;
    let mut bytes = Vec::with_capacity(capacity);
    std::fs::File::open(path)?
        .take(limit)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The first `limit` bytes `reader` gives, or all of them if it ends sooner.
/// A stream of any length costs at most `limit` bytes.
pub fn read_stream_prefix<R: Read>(reader: R, limit: u64) -> io::Result<Vec<u8>> {
    let capacity = usize::try_from(limit.min(INITIAL_BUFFER_CAPACITY_BYTES))
        .map_err(|_| io::Error::other("stream prefix capacity is unsupported"))?;
    let mut bytes = Vec::with_capacity(capacity);
    reader.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Read at most `limit + 1` bytes from an arbitrary stream.
///
/// This is intended for pipes and other readers that do not have meaningful
/// descriptor metadata. An oversized stream returns [`io::ErrorKind::InvalidData`].
pub fn read_stream_capped<R: Read>(reader: R, limit: u64) -> io::Result<Vec<u8>> {
    let read_limit = limit.checked_add(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "stream size limit is too large",
        )
    })?;
    let initial_capacity = usize::try_from(read_limit.min(INITIAL_BUFFER_CAPACITY_BYTES))
        .map_err(|_| io::Error::other("bounded stream capacity is unsupported"))?;
    let mut bytes = Vec::with_capacity(initial_capacity);
    reader.take(read_limit).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("stream exceeds {limit}-byte limit"),
        ));
    }
    Ok(bytes)
}

/// A distinguishable failure from a bounded local-file read.
#[derive(Debug, Error)]
pub enum BoundedReadError {
    /// The path did not exist when the single open operation was attempted.
    #[error("file {path} was not found")]
    NotFound { path: PathBuf },

    /// The opened file supplied more bytes than the configured limit.
    #[error("file {path} exceeds {limit}-byte limit")]
    TooLarge { path: PathBuf, limit: u64 },

    /// A text file contained bytes that are not valid UTF-8.
    #[error("file {path} is not valid UTF-8: {source}")]
    InvalidUtf8 {
        path: PathBuf,
        #[source]
        source: std::str::Utf8Error,
    },

    /// Opening, inspecting, or reading the file failed for another reason.
    #[error("failed to read file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl BoundedReadError {
    /// Return the path whose read failed.
    #[inline]
    pub fn path(&self) -> &Path {
        match self {
            Self::NotFound { path }
            | Self::TooLarge { path, .. }
            | Self::InvalidUtf8 { path, .. }
            | Self::Io { path, .. } => path,
        }
    }

    /// The I/O error kind of this failure, for a caller that reports it as
    /// an I/O error with context of its own.
    #[inline]
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::NotFound { .. } => io::ErrorKind::NotFound,
            Self::TooLarge { .. } => io::ErrorKind::FileTooLarge,
            Self::InvalidUtf8 { .. } => io::ErrorKind::InvalidData,
            Self::Io { source, .. } => source.kind(),
        }
    }
}

impl From<BoundedReadError> for crate::error::LpmError {
    fn from(error: BoundedReadError) -> Self {
        Self::Io(io::Error::other(error))
    }
}

/// Read at most `limit + 1` bytes from a local file opened exactly once.
///
/// Descriptor metadata provides an early oversized-file rejection, while the
/// bounded read remains authoritative if the file grows after that check.
/// Symlinks retain normal `File::open` behavior and the limit applies to the
/// opened target.
pub fn read_file_capped(path: &Path, limit: u64) -> Result<Vec<u8>, BoundedReadError> {
    read_file_capped_with_metadata(path, limit).map(|(bytes, _)| bytes)
}

/// Open a local path without blocking on Unix special files (such as FIFOs),
/// verify the opened descriptor refers to a regular file, and clear `O_NONBLOCK`
/// before returning the handle so normal buffered/streaming reads proceed safely.
/// Symlinks are followed, matching `File::open`, while refusing non-regular targets.
pub fn open_regular_file_nonblocking(path: &Path) -> io::Result<(std::fs::File, Metadata)> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;

        let fd = file.as_raw_fd();
        // SAFETY: `fd` is a valid open file descriptor owned by `file`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK != 0 {
            // SAFETY: `fd` is a valid open file descriptor and clearing `O_NONBLOCK` is safe.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok((file, metadata))
}

/// Read a bounded regular file without blocking on Unix special files.
/// Symlinks are allowed, but the opened target must be a regular file.
pub fn read_regular_file_capped_with_metadata(
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, Metadata), BoundedReadError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            BoundedReadError::NotFound {
                path: path.to_path_buf(),
            }
        } else {
            BoundedReadError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    let metadata = file.metadata().map_err(|source| BoundedReadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(BoundedReadError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, "not a regular file"),
        });
    }
    if metadata.len() > limit {
        return Err(BoundedReadError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    let bytes = read_opened_file_capped(&mut file, path, limit, metadata.len())?;
    Ok((bytes, metadata))
}

/// Read bounded UTF-8 text from a regular file without blocking on Unix special files.
pub fn read_text_regular_file_capped_with_metadata(
    path: &Path,
    limit: u64,
) -> Result<(String, Metadata), BoundedReadError> {
    let (bytes, metadata) = read_regular_file_capped_with_metadata(path, limit)?;
    String::from_utf8(bytes)
        .map_err(|source| BoundedReadError::InvalidUtf8 {
            path: path.to_path_buf(),
            source: source.utf8_error(),
        })
        .map(|content| (content, metadata))
}

fn read_file_capped_with_metadata(
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, Metadata), BoundedReadError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(BoundedReadError::NotFound {
                path: path.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(BoundedReadError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    read_file_capped_from_open_file(file, path, limit)
}

/// Read at most `limit + 1` bytes from an already-open file.
///
/// Use this when path-opening policy is security-sensitive. The returned
/// metadata and bytes always come from the supplied descriptor.
pub fn read_file_capped_from_open_file(
    mut file: File,
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, Metadata), BoundedReadError> {
    let metadata = file.metadata().map_err(|source| BoundedReadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.len() > limit {
        return Err(BoundedReadError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }

    let bytes = read_opened_file_capped(&mut file, path, limit, metadata.len())?;
    Ok((bytes, metadata))
}

/// Read bounded UTF-8 text from an already-open file.
pub fn read_text_file_capped_from_open_file(
    file: File,
    path: &Path,
    limit: u64,
) -> Result<(String, Metadata), BoundedReadError> {
    let (bytes, metadata) = read_file_capped_from_open_file(file, path, limit)?;
    String::from_utf8(bytes)
        .map_err(|source| BoundedReadError::InvalidUtf8 {
            path: path.to_path_buf(),
            source: source.utf8_error(),
        })
        .map(|content| (content, metadata))
}

/// Read bounded UTF-8 text when the caller already queried this descriptor's size.
pub fn read_text_file_capped_from_open_file_with_known_size(
    mut file: File,
    path: &Path,
    limit: u64,
    known_size: u64,
) -> Result<String, BoundedReadError> {
    if known_size > limit {
        return Err(BoundedReadError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    let bytes = read_opened_file_capped(&mut file, path, limit, known_size)?;
    String::from_utf8(bytes).map_err(|source| BoundedReadError::InvalidUtf8 {
        path: path.to_path_buf(),
        source: source.utf8_error(),
    })
}

/// Read a bounded local file and validate it as UTF-8 text.
pub fn read_text_file_capped(path: &Path, limit: u64) -> Result<String, BoundedReadError> {
    read_text_file_capped_with_metadata(path, limit).map(|(content, _)| content)
}

/// Open a file for reading without following a linked leaf or blocking on a
/// special file: the handle is the entry at `path` itself, so checks made on
/// it hold for what the handle reads or changes, even if the path is
/// replaced concurrently.
pub fn open_nofollow(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

/// The effective user id of this process.
#[cfg(unix)]
pub fn current_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, can't fail, and touches no memory
    // of the caller's.
    unsafe { libc::geteuid() }
}

/// A cross-platform persistent file identity (volume + 128-bit file number)
/// that remains unique on Unix, NTFS, and ReFS volumes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct FileIdentity {
    pub volume: u64,
    pub file_id: u128,
}

impl FileIdentity {
    /// Read the persistent file identity from an already-open file descriptor or handle.
    pub fn from_open_file(file: &std::fs::File) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let metadata = file.metadata()?;
            Ok(Self::from_unix_metadata(&metadata))
        }
        #[cfg(windows)]
        {
            windows_file_identity_from_open_file(file)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = file;
            Ok(Self {
                volume: 0,
                file_id: 0,
            })
        }
    }

    #[cfg(unix)]
    #[inline]
    pub fn from_unix_metadata(metadata: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;

        Self {
            volume: metadata.dev(),
            file_id: u128::from(metadata.ino()),
        }
    }

    #[cfg(windows)]
    pub fn from_borrowed_handle(
        handle: std::os::windows::io::BorrowedHandle<'_>,
    ) -> io::Result<Self> {
        use std::os::windows::io::AsRawHandle as _;

        windows_file_identity_from_raw_handle(handle.as_raw_handle())
    }

    #[cfg(windows)]
    pub(crate) fn from_raw_handle(
        handle: windows_sys::Win32::Foundation::HANDLE,
    ) -> io::Result<Self> {
        windows_file_identity_from_raw_handle(handle)
    }

    #[cfg(windows)]
    pub fn from_path_nofollow(path: &Path) -> io::Result<Self> {
        let file = windows_open_path_attributes_nofollow(path)?;
        Self::from_open_file(&file)
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowsFileStamp {
    pub len: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub identity: FileIdentity,
}

#[cfg(windows)]
fn windows_file_identity_from_open_file(file: &std::fs::File) -> io::Result<FileIdentity> {
    use std::os::windows::io::AsRawHandle as _;

    windows_file_identity_from_raw_handle(file.as_raw_handle())
}

#[cfg(windows)]
fn windows_file_identity_from_raw_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<FileIdentity> {
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };

    let mut info = FILE_ID_INFO::default();
    // SAFETY: `handle` is live and `info` is valid writable storage for `FILE_ID_INFO`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut info).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Ok(FileIdentity {
            volume: info.VolumeSerialNumber,
            file_id: u128::from_le_bytes(info.FileId.Identifier),
        });
    }
    let error = io::Error::last_os_error();
    let code = error.raw_os_error().map(|raw| raw as u32);
    if !matches!(
        code,
        Some(ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
    ) {
        return Err(error);
    }
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of its
    // plain integer fields, and the call only writes into it.
    let mut legacy: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is live for the duration of this call.
    if unsafe { GetFileInformationByHandle(handle, &mut legacy) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(legacy.nFileIndexHigh) << 32) | u64::from(legacy.nFileIndexLow);
    Ok(FileIdentity {
        volume: u64::from(legacy.dwVolumeSerialNumber),
        file_id: u128::from(index),
    })
}

#[cfg(windows)]
fn windows_100ns_to_unix_ns(ticks_since_1601: i64) -> Option<u64> {
    const WINDOWS_TO_UNIX_EPOCH_100NS: i64 = 116_444_736_000_000_000;
    let unix_100ns = ticks_since_1601.checked_sub(WINDOWS_TO_UNIX_EPOCH_100NS)?;
    u64::try_from(unix_100ns).ok()?.checked_mul(100)
}

#[cfg(windows)]
fn windows_regular_file_stamp_from_raw_handle(
    raw_handle: windows_sys::Win32::Foundation::HANDLE,
    len: u64,
) -> Option<WindowsFileStamp> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FileBasicInfo,
        GetFileInformationByHandleEx,
    };

    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: `raw_handle` is live and `basic` is valid writable storage for `FILE_BASIC_INFO`.
    if unsafe {
        GetFileInformationByHandleEx(
            raw_handle,
            FileBasicInfo,
            (&raw mut basic).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return None;
    }
    if basic.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return None;
    }
    let mtime_ns = windows_100ns_to_unix_ns(basic.LastWriteTime)?;
    // FAT32, exFAT, and some SMB servers report ChangeTime == 0; preserve full
    // 100ns precision on NTFS/ReFS while falling back to 0 when unsupported.
    let ctime_ns = if basic.ChangeTime == 0 {
        0
    } else {
        windows_100ns_to_unix_ns(basic.ChangeTime)?
    };
    let identity = windows_file_identity_from_raw_handle(raw_handle).ok()?;
    Some(WindowsFileStamp {
        len,
        mtime_ns,
        ctime_ns,
        identity,
    })
}

#[cfg(windows)]
pub fn windows_regular_file_stamp_from_open_file(file: &std::fs::File) -> Option<WindowsFileStamp> {
    use std::os::windows::io::AsRawHandle as _;

    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    windows_regular_file_stamp_from_raw_handle(file.as_raw_handle(), metadata.len())
}

#[cfg(windows)]
pub fn windows_regular_file_stamp_from_cap_file(
    file: &cap_std::fs::File,
) -> Option<WindowsFileStamp> {
    use std::os::windows::io::AsRawHandle as _;

    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    windows_regular_file_stamp_from_raw_handle(file.as_raw_handle(), metadata.len())
}

#[cfg(windows)]
pub fn windows_regular_file_stamp_from_path(path: &Path) -> Option<WindowsFileStamp> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    windows_regular_file_stamp_from_open_file(&file)
}

#[cfg(windows)]
pub fn windows_regular_file_stamp_from_cap_dir(
    directory: &cap_std::fs::Dir,
    name: &std::ffi::OsStr,
) -> Option<WindowsFileStamp> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
    use cap_std::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let mut options = cap_std::fs::OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .follow(FollowSymlinks::No);
    let file = directory.open_with(name, &options).ok()?.into_std();
    windows_regular_file_stamp_from_open_file(&file)
}

#[cfg(windows)]
pub fn windows_open_cap_file_attributes_nofollow(
    directory: &cap_std::fs::Dir,
    name: &Path,
) -> io::Result<std::fs::File> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
    use cap_std::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let mut options = cap_std::fs::OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .follow(FollowSymlinks::No);
    Ok(directory.open_with(name, &options)?.into_std())
}

#[cfg(windows)]
pub fn windows_open_path_attributes_nofollow(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Probe whether `path` (opened without following reparse points) grants
/// `FILE_WRITE_DATA` to the current process, returning `false` when the
/// immutable No-Write-Data DACL (`0x001f01a9`) denies in-place writes.
#[cfg(windows)]
pub fn windows_file_is_writable_nofollow(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_DATA,
    };

    match std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_DATA)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => false,
        Err(_) => true,
    }
}

/// Rename `from` to `to`, retrying transient Windows sharing/AV lock errors
/// (`ERROR_ACCESS_DENIED` when `to` does not already exist, or
/// `ERROR_SHARING_VIOLATION`) with bounded backoff.
pub fn rename_entry_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const BACKOFF_MS: [u64; 5] = [2, 4, 8, 16, 32];

        for delay_ms in BACKOFF_MS {
            match std::fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                        || (err.raw_os_error() == Some(ERROR_ACCESS_DENIED)
                            && to.symlink_metadata().is_err()) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(err) => return Err(err),
            }
        }
        std::fs::rename(from, to)
    }
}

#[cfg(windows)]
pub fn windows_dir_stamp_from_path(path: &Path) -> Option<WindowsFileStamp> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileBasicInfo,
        GetFileInformationByHandleEx,
    };

    let dir = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: `dir` holds a live handle and `basic` is valid writable storage for `FILE_BASIC_INFO`.
    if unsafe {
        GetFileInformationByHandleEx(
            dir.as_raw_handle(),
            FileBasicInfo,
            (&raw mut basic).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return None;
    }
    if (basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        || (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return None;
    }
    let mtime_ns = windows_100ns_to_unix_ns(basic.LastWriteTime)?;
    // FAT32, exFAT, and some SMB servers report ChangeTime == 0; preserve full
    // 100ns precision on NTFS/ReFS while falling back to 0 when unsupported.
    let ctime_ns = if basic.ChangeTime == 0 {
        0
    } else {
        windows_100ns_to_unix_ns(basic.ChangeTime)?
    };
    let identity = windows_file_identity_from_open_file(&dir).ok()?;
    Some(WindowsFileStamp {
        len: 0,
        mtime_ns,
        ctime_ns,
        identity,
    })
}

/// Capture a metadata stamp for a Windows symlink or junction reparse point
/// itself (without following it). Because in-place `FSCTL_SET_REPARSE_POINT`
/// updates `ChangeTime` on the reparse point without touching its parent
/// directory, stamping the reparse point detects in-place junction retargets.
#[cfg(windows)]
pub fn windows_reparse_point_stamp_from_path(path: &Path) -> Option<WindowsFileStamp> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileBasicInfo, GetFileInformationByHandleEx,
    };

    let handle = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: `handle` holds a live handle and `basic` is valid writable storage for `FILE_BASIC_INFO`.
    if unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FileBasicInfo,
            (&raw mut basic).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return None;
    }
    if (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        return None;
    }
    let mtime_ns = windows_100ns_to_unix_ns(basic.LastWriteTime)?;
    // FAT32, exFAT, and some SMB servers report ChangeTime == 0; preserve full
    // 100ns precision on NTFS/ReFS while falling back to 0 when unsupported.
    let ctime_ns = if basic.ChangeTime == 0 {
        0
    } else {
        windows_100ns_to_unix_ns(basic.ChangeTime)?
    };
    let identity = windows_file_identity_from_open_file(&handle).ok()?;
    Some(WindowsFileStamp {
        len: 0,
        mtime_ns,
        ctime_ns,
        identity,
    })
}

/// How many names the open file has, as hard links, on Unix and on Windows,
/// where the standard library doesn't say.
pub fn link_count(file: &std::fs::File) -> io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        Ok(file.metadata()?.nlink())
    }
    #[cfg(windows)]
    {
        Ok(u64::from(handle_information(file)?.nNumberOfLinks))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(1)
    }
}

/// Return whether two open file handles refer to the same underlying file
/// (same device and inode on Unix, same volume serial and file index on Windows).
pub fn is_same_open_file(a: &std::fs::File, b: &std::fs::File) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let ma = a.metadata()?;
        let mb = b.metadata()?;
        Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
    }
    #[cfg(windows)]
    {
        let ia = handle_information(a)?;
        let ib = handle_information(b)?;
        Ok(ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber
            && ia.nFileIndexHigh == ib.nFileIndexHigh
            && ia.nFileIndexLow == ib.nFileIndexLow)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        Ok(false)
    }
}

#[cfg(windows)]
fn handle_information(
    file: &std::fs::File,
) -> io::Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of its
    // plain integer fields, and the call only writes into it.
    let mut information: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is the open file's, valid while `file` lives.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(information)
}

/// Read a bounded regular file unless the entry at `path` is a link: a
/// symbolic link, or on Windows a junction or another name-surrogate reparse
/// point. Unlike [`read_text_file_capped_nofollow`], other reparse points,
/// such as a synced folder's cloud placeholders, are read through, from the
/// same file the check opened. The metadata is the read file's.
pub fn read_file_capped_unlinked(
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, Metadata), BoundedReadError> {
    let io_error = |source| BoundedReadError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = open_nofollow(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            BoundedReadError::NotFound {
                path: path.to_path_buf(),
            }
        } else {
            io_error(source)
        }
    })?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() {
        return Err(io_error(io::Error::new(
            io::ErrorKind::InvalidData,
            "a link or not a regular file",
        )));
    }
    #[cfg(windows)]
    let file = if metadata_is_link_or_reparse(&metadata) {
        open_reparse_point_target(&file, path).map_err(io_error)?
    } else {
        file
    };
    read_file_capped_from_open_file(file, path, limit)
}

/// Opens a reparse point that isn't a link through its filter, as a cloud
/// placeholder must be read, and checks the file opened is the one `checked`
/// holds, so an entry swapped in between isn't read.
#[cfg(windows)]
fn open_reparse_point_target(checked: &std::fs::File, path: &Path) -> io::Result<std::fs::File> {
    let target = std::fs::File::open(path)?;
    let identity =
        |information: windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION| {
            (
                information.dwVolumeSerialNumber,
                information.nFileIndexHigh,
                information.nFileIndexLow,
            )
        };
    if identity(handle_information(checked)?) != identity(handle_information(&target)?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file changed while it was opened",
        ));
    }
    Ok(target)
}

/// Read bounded bytes without following a linked leaf or blocking on a special file.
pub fn read_file_capped_nofollow(path: &Path, limit: u64) -> Result<Vec<u8>, BoundedReadError> {
    let file = open_nofollow(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            BoundedReadError::NotFound {
                path: path.to_path_buf(),
            }
        } else {
            BoundedReadError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    let metadata = file.metadata().map_err(|source| BoundedReadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() || metadata_is_link_or_reparse(&metadata) {
        return Err(BoundedReadError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, "not a safe regular file"),
        });
    }
    read_file_capped_from_open_file(file, path, limit).map(|(bytes, _)| bytes)
}

/// Read bounded UTF-8 text without following a linked leaf or blocking on a special file.
pub fn read_text_file_capped_nofollow(path: &Path, limit: u64) -> Result<String, BoundedReadError> {
    read_text_file_capped_nofollow_with_metadata(path, limit).map(|(content, _)| content)
}

/// Read bounded UTF-8 text without following a linked leaf, returning the
/// metadata already queried from the opened file descriptor.
pub fn read_text_file_capped_nofollow_with_metadata(
    path: &Path,
    limit: u64,
) -> Result<(String, Metadata), BoundedReadError> {
    let file = open_nofollow(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            BoundedReadError::NotFound {
                path: path.to_path_buf(),
            }
        } else {
            BoundedReadError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    let metadata = file.metadata().map_err(|source| BoundedReadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() || metadata_is_link_or_reparse(&metadata) {
        return Err(BoundedReadError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, "not a safe regular file"),
        });
    }
    let content =
        read_text_file_capped_from_open_file_with_known_size(file, path, limit, metadata.len())?;
    Ok((content, metadata))
}

/// Read bounded UTF-8 text without following a linked leaf on Windows,
/// returning a [`WindowsFileStamp`] (`LastWriteTime`, `ChangeTime`,
/// `VolumeSerialNumber`, `FILE_ID_128`) captured from the same open handle.
#[cfg(windows)]
pub fn read_text_file_capped_nofollow_with_windows_stamp(
    path: &Path,
    limit: u64,
) -> Result<(String, WindowsFileStamp), BoundedReadError> {
    let file = open_nofollow(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            BoundedReadError::NotFound {
                path: path.to_path_buf(),
            }
        } else {
            BoundedReadError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    let stamp =
        windows_regular_file_stamp_from_open_file(&file).ok_or_else(|| BoundedReadError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidData, "not a stampable regular file"),
        })?;
    let content =
        read_text_file_capped_from_open_file_with_known_size(file, path, limit, stamp.len)?;
    Ok((content, stamp))
}

/// Read a bounded UTF-8 text file and return metadata from the opened file.
///
/// The metadata and content come from the same file descriptor. Callers can
/// therefore make security decisions about the file that supplied the bytes,
/// even if the path is a symlink or is replaced concurrently.
pub fn read_text_file_capped_with_metadata(
    path: &Path,
    limit: u64,
) -> Result<(String, Metadata), BoundedReadError> {
    let (bytes, metadata) = read_file_capped_with_metadata(path, limit)?;
    String::from_utf8(bytes)
        .map_err(|source| BoundedReadError::InvalidUtf8 {
            path: path.to_path_buf(),
            source: source.utf8_error(),
        })
        .map(|content| (content, metadata))
}

/// Return whether a Unix mode denies all group and other permissions.
#[cfg(unix)]
#[inline]
pub fn permissions_are_owner_only(permissions: &std::fs::Permissions) -> bool {
    use std::os::unix::fs::PermissionsExt;

    permissions.mode() & 0o077 == 0
}

/// Read at most `limit + 1` bytes from an already-open reader, returning
/// [`BoundedReadError::TooLarge`] if the stream exceeds `limit`.
pub fn read_opened_file_capped<R: Read>(
    reader: &mut R,
    path: &Path,
    limit: u64,
    estimated_len: u64,
) -> Result<Vec<u8>, BoundedReadError> {
    #[cfg(debug_assertions)]
    record_manifest_read_for_test(path);
    let read_limit = limit.checked_add(1).ok_or_else(|| BoundedReadError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "file size limit is too large"),
    })?;
    let prealloc = usize::try_from(estimated_len.min(limit).min(MAX_PREALLOC_CAPACITY_BYTES))
        .map_err(|_| BoundedReadError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "bounded read buffer capacity is unsupported on this platform",
            ),
        })?;
    let mut bytes = if prealloc > 0 {
        let mut buf = vec![0u8; prealloc];
        let mut filled = 0usize;
        while filled < prealloc {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => {
                    buf.truncate(filled);
                    if filled < prealloc / 2 {
                        buf.shrink_to_fit();
                    }
                    return Ok(buf);
                }
                Ok(n) => filled += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(BoundedReadError::Io {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            }
        }
        buf
    } else {
        Vec::new()
    };

    // Probe EOF into a stack buffer before falling back to `read_to_end` so
    // an exact-sized regular file read avoids the extra capacity doubling that
    // `std::io::Read::read_to_end` performs before confirming EOF.
    let mut probe = [0u8; 512];
    loop {
        let remaining = read_limit - bytes.len() as u64;
        let probe_cap = usize::try_from(remaining.min(probe.len() as u64)).unwrap_or(probe.len());
        match reader.read(&mut probe[..probe_cap]) {
            Ok(0) => return Ok(bytes),
            Ok(n) => {
                if bytes.len() as u64 + n as u64 > limit {
                    return Err(BoundedReadError::TooLarge {
                        path: path.to_path_buf(),
                        limit,
                    });
                }
                bytes.extend_from_slice(&probe[..n]);
                if bytes.len() as u64 == limit {
                    continue;
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(BoundedReadError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }

    let remaining = read_limit - bytes.len() as u64;
    reader
        .take(remaining)
        .read_to_end(&mut bytes)
        .map_err(|source| BoundedReadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > limit {
        return Err(BoundedReadError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok(bytes)
}

#[cfg(debug_assertions)]
fn record_manifest_read_for_test(path: &Path) {
    if path.file_name() != Some(std::ffi::OsStr::new("lpm.json")) {
        return;
    }
    let Some(log_path) = std::env::var_os("LPM_TEST_MANIFEST_READ_LOG") else {
        return;
    };
    let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    else {
        return;
    };
    let _ = writeln!(log, "{}", path.display());
}

#[cfg(not(windows))]
fn metadata_is_link_or_reparse(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn metadata_is_link_or_reparse(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_prefix_stops_at_its_limit_and_takes_a_shorter_stream_whole() {
        let bytes = [7u8; 100];
        assert_eq!(read_stream_prefix(&bytes[..], 10).unwrap(), [7u8; 10]);
        assert_eq!(read_stream_prefix(&bytes[..5], 10).unwrap(), [7u8; 5]);
    }
    use std::io::Cursor;

    #[test]
    fn a_file_prefix_is_the_first_bytes_of_a_file_of_any_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("script.js");
        std::fs::write(&path, b"0123456789").unwrap();
        assert_eq!(read_file_prefix(&path, 4).unwrap(), b"0123");
        assert_eq!(read_file_prefix(&path, 10).unwrap(), b"0123456789");
        assert_eq!(read_file_prefix(&path, 64).unwrap(), b"0123456789");
        assert_eq!(read_file_prefix(&path, 0).unwrap(), b"");
        assert!(read_file_prefix(&dir.path().join("missing.js"), 4).is_err());
    }

    #[test]
    fn empty_and_ordinary_files_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.toml");
        let ordinary = dir.path().join("ordinary.toml");
        std::fs::write(&empty, b"").unwrap();
        std::fs::write(&ordinary, b"key = \"value\"\n").unwrap();

        assert_eq!(read_text_file_capped(&empty, 32).unwrap(), "");
        assert_eq!(
            read_text_file_capped(&ordinary, 32).unwrap(),
            "key = \"value\"\n"
        );
    }

    #[test]
    fn file_exactly_at_limit_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exact");
        std::fs::write(&path, b"12345").unwrap();

        assert_eq!(read_file_capped(&path, 5).unwrap(), b"12345");
    }

    #[test]
    fn small_file_read_does_not_retain_the_generic_read_buffer_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small");
        std::fs::write(&path, b"small").unwrap();

        let bytes = read_file_capped(&path, 1024 * 1024).unwrap();

        assert!(
            bytes.capacity() <= 64,
            "small descriptor-backed read retained {} bytes",
            bytes.capacity()
        );
    }

    #[test]
    fn multi_kilobyte_file_read_uses_exact_capacity_without_doubling() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("medium.lock");
        let payload = vec![b'a'; 64 * 1024 + 17];
        std::fs::write(&path, &payload).unwrap();

        let bytes = read_file_capped(&path, 1024 * 1024).unwrap();

        assert_eq!(bytes, payload);
        assert_eq!(bytes.capacity(), payload.len());
    }

    #[test]
    fn regular_file_read_with_shrunk_estimate_still_returns_exact_bytes() {
        let path = Path::new("shrunk");
        let mut reader = Cursor::new(b"abc".as_slice());

        let bytes = read_opened_file_capped(&mut reader, path, 1024, 512).unwrap();

        assert_eq!(bytes, b"abc");
        assert!(
            bytes.capacity() <= 32,
            "shrunk read kept capacity {}",
            bytes.capacity()
        );
    }

    #[test]
    fn zero_limit_allows_empty_and_rejects_one_byte() {
        let path = Path::new("zero-limit");
        let mut empty = Cursor::new(b"".as_slice());
        assert_eq!(
            read_opened_file_capped(&mut empty, path, 0, 0).unwrap(),
            b""
        );

        let mut non_empty = Cursor::new(b"x".as_slice());
        assert!(matches!(
            read_opened_file_capped(&mut non_empty, path, 0, 0),
            Err(BoundedReadError::TooLarge { limit: 0, .. })
        ));
    }

    #[test]
    fn chunked_short_reads_and_growing_readers_across_probe_boundary_succeed_or_reject() {
        struct ChunkedReader<'a> {
            data: &'a [u8],
            pos: usize,
            chunk: usize,
        }
        impl Read for ChunkedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = self.chunk.min(buf.len()).min(self.data.len() - self.pos);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let path = Path::new("chunked");
        let data = vec![b'z'; 1024];
        // Exact estimate with 1-byte reads.
        let mut r1 = ChunkedReader {
            data: &data,
            pos: 0,
            chunk: 1,
        };
        assert_eq!(
            read_opened_file_capped(&mut r1, path, 2048, 1024).unwrap(),
            data
        );

        // Reader grew past estimated_len and across the 512-byte EOF probe, ending exactly at limit.
        let mut r2 = ChunkedReader {
            data: &data,
            pos: 0,
            chunk: 7,
        };
        assert_eq!(
            read_opened_file_capped(&mut r2, path, 1024, 100).unwrap(),
            data
        );

        // Reader grew past estimated_len and 1 byte past limit.
        let mut r3 = ChunkedReader {
            data: &data,
            pos: 0,
            chunk: 7,
        };
        assert!(matches!(
            read_opened_file_capped(&mut r3, path, 1023, 100),
            Err(BoundedReadError::TooLarge { limit: 1023, .. })
        ));
    }

    #[test]
    fn bounded_read_errors_report_the_io_kind_of_their_failure() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let oversized = dir.path().join("oversized");
        let not_utf8 = dir.path().join("not-utf8");
        std::fs::write(&oversized, b"123456").unwrap();
        std::fs::write(&not_utf8, [0xff, 0xfe]).unwrap();

        let kind = |result: Result<String, BoundedReadError>| result.unwrap_err().kind();
        assert_eq!(
            kind(read_text_file_capped(&missing, 5)),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            kind(read_text_file_capped(&oversized, 5)),
            io::ErrorKind::FileTooLarge
        );
        assert_eq!(
            kind(read_text_file_capped(&not_utf8, 5)),
            io::ErrorKind::InvalidData
        );
        let denied = BoundedReadError::Io {
            path: dir.path().join("denied"),
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        };
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn file_one_byte_over_limit_returns_too_large() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oversized");
        std::fs::write(&path, b"123456").unwrap();

        assert!(matches!(
            read_file_capped(&path, 5),
            Err(BoundedReadError::TooLarge { limit: 5, .. })
        ));
    }

    #[test]
    fn sparse_oversized_file_is_rejected_from_descriptor_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sparse");
        let file = File::create(&path).unwrap();
        file.set_len(1024 * 1024 * 1024).unwrap();

        assert!(matches!(
            read_file_capped(&path, 1024),
            Err(BoundedReadError::TooLarge { limit: 1024, .. })
        ));
    }

    #[test]
    fn reader_growth_after_preliminary_size_is_still_bounded() {
        let path = Path::new("growing-config");
        let mut reader = Cursor::new(b"123456789".as_slice());

        assert!(matches!(
            read_opened_file_capped(&mut reader, path, 5, 0),
            Err(BoundedReadError::TooLarge { limit: 5, .. })
        ));
        assert_eq!(reader.position(), 6);
    }

    #[test]
    fn stream_exactly_at_limit_is_read() {
        let reader = Cursor::new(b"12345".as_slice());

        assert_eq!(read_stream_capped(reader, 5).unwrap(), b"12345");
    }

    #[test]
    fn stream_one_byte_over_limit_is_rejected_after_limit_plus_one_bytes() {
        let mut reader = Cursor::new(b"123456789".as_slice());

        let error = read_stream_capped(&mut reader, 5).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(reader.position(), 6);
    }

    #[test]
    fn missing_file_remains_distinguishable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");

        assert!(matches!(
            read_file_capped(&path, 32),
            Err(BoundedReadError::NotFound { .. })
        ));
    }

    #[test]
    fn invalid_utf8_remains_distinguishable_for_text_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid.toml");
        std::fs::write(&path, b"TOP_SECRET\xff").unwrap();

        let error = read_text_file_capped(&path, 32).unwrap_err();
        assert!(matches!(error, BoundedReadError::InvalidUtf8 { .. }));
        assert!(!error.to_string().contains("TOP_SECRET"));
        assert!(!format!("{error:?}").contains("TOP_SECRET"));
    }

    #[cfg(unix)]
    #[test]
    fn other_read_only_mode_is_not_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        assert!(!permissions_are_owner_only(
            &std::fs::Permissions::from_mode(0o004)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn owner_and_other_read_mode_is_not_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        assert!(!permissions_are_owner_only(
            &std::fs::Permissions::from_mode(0o404)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn owner_read_write_mode_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        assert!(permissions_are_owner_only(
            &std::fs::Permissions::from_mode(0o600)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn owner_full_access_mode_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        assert!(permissions_are_owner_only(
            &std::fs::Permissions::from_mode(0o700)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_targets_retain_under_limit_and_oversized_behavior() {
        use std::io::Write;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let small_target = dir.path().join("small-target");
        let large_target = dir.path().join("large-target");
        let small_link = dir.path().join("small-link");
        let large_link = dir.path().join("large-link");
        std::fs::write(&small_target, b"12345").unwrap();
        let mut large = File::create(&large_target).unwrap();
        large.write_all(b"123456").unwrap();
        symlink(&small_target, &small_link).unwrap();
        symlink(&large_target, &large_link).unwrap();

        assert_eq!(read_file_capped(&small_link, 5).unwrap(), b"12345");
        assert!(matches!(
            read_file_capped(&large_link, 5),
            Err(BoundedReadError::TooLarge { limit: 5, .. })
        ));
    }

    #[test]
    fn unlinked_read_returns_a_regular_file_s_bytes_and_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".gitignore");
        std::fs::write(&path, b"skills/\n\xff").unwrap();

        let (bytes, metadata) = read_file_capped_unlinked(&path, 32).unwrap();

        assert_eq!(bytes, b"skills/\n\xff");
        assert_eq!(metadata.len(), 9);
        assert!(matches!(
            read_file_capped_unlinked(&dir.path().join("missing"), 32),
            Err(BoundedReadError::NotFound { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unlinked_read_refuses_a_link_and_a_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"outside").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let fifo = dir.path().join("fifo");
        let fifo_name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: the name is a valid NUL-terminated path for the call.
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);

        for path in [&link, &fifo] {
            assert!(
                matches!(
                    read_file_capped_unlinked(path, 32),
                    Err(BoundedReadError::Io { .. })
                ),
                "{}",
                path.display()
            );
        }
    }

    #[test]
    fn link_count_counts_a_file_s_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, b"").unwrap();
        assert_eq!(link_count(&File::open(&path).unwrap()).unwrap(), 1);

        std::fs::hard_link(&path, dir.path().join("other-name")).unwrap();

        assert_eq!(link_count(&File::open(&path).unwrap()).unwrap(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_file_nonblocking_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("archive.tgz");
        let fifo_name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `fifo_name` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);

        let err = open_regular_file_nonblocking(&fifo).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }
}
