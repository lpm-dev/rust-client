//! A private directory under LPM's cache: opened without following links,
//! owned by this user and writable by no one else, so what LPM reads back
//! from it is what LPM wrote.

use std::path::Path;

/// A private cache directory opened without following links.
pub(crate) struct OpenedPrivateCacheDir {
    pub(crate) dir: cap_std::fs::Dir,
    /// The cache root above `dir`, opened the same way.
    pub(crate) root: cap_std::fs::Dir,
    /// The directory, or the cache root above it, was writable by others
    /// before this open sealed it, so what it held can't be trusted.
    pub(crate) was_previously_untrusted: bool,
}

/// Whether a cache file is this user's and private to them.
#[cfg(unix)]
pub(crate) fn is_trusted_file_unix(file_uid: u32, euid: u32, mode: u32) -> bool {
    file_uid == euid && (mode & 0o077) == 0
}

/// Opens `cache_root/subdir` without following links, `None` when either
/// isn't a directory this user owns or, without `create`, when either is
/// writable by others. With `create`, makes both owner-only (0700), and
/// empties a subdirectory others could write to before trusting it.
pub(crate) fn open_nofollow(
    cache_root: &Path,
    subdir: &str,
    create: bool,
) -> Option<OpenedPrivateCacheDir> {
    // Reject a symlinked or non-directory cache root before mutating permissions
    // so pathname-based `chmod` can never follow a link to an unrelated target.
    match std::fs::symlink_metadata(cache_root) {
        Ok(root_meta) => {
            if !root_meta.is_dir() || lpm_common::is_symlink_or_junction(&root_meta) {
                return None;
            }
        }
        Err(error) if create && error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(cache_root).ok()?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(cache_root).ok()?;
            }
        }
        Err(_) => return None,
    }

    #[cfg(unix)]
    let (root_dir, root_was_writable) = {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

        let euid = unsafe { libc::geteuid() };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(cache_root)
            .ok()?;
        let opened_meta = file.metadata().ok()?;
        if !opened_meta.is_dir() || opened_meta.uid() != euid {
            return None;
        }
        let mode = opened_meta.permissions().mode() & 0o777;
        let was_writable = (mode & 0o022) != 0;
        if create {
            if mode != 0o700 {
                // SAFETY: `file` is a valid open directory descriptor pinned without following symlinks.
                if unsafe { libc::fchmod(file.as_raw_fd(), 0o700) } != 0 {
                    return None;
                }
            }
        } else if was_writable {
            return None;
        }
        (cap_std::fs::Dir::from_std_file(file), was_writable)
    };
    #[cfg(not(unix))]
    let (root_dir, root_was_writable) = {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
                FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                FILE_TRAVERSE,
            };

            let file = std::fs::OpenOptions::new()
                .access_mode(FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(cache_root)
                .ok()?;
            let opened_meta = file.metadata().ok()?;
            if !opened_meta.is_dir() || lpm_common::is_symlink_or_junction(&opened_meta) {
                return None;
            }
            (cap_std::fs::Dir::from_std_file(file), false)
        }
        #[cfg(not(windows))]
        {
            let root_meta = std::fs::symlink_metadata(cache_root).ok()?;
            if !root_meta.is_dir() || lpm_common::is_symlink_or_junction(&root_meta) {
                return None;
            }
            (
                cap_std::fs::Dir::open_ambient_dir(cache_root, cap_std::ambient_authority())
                    .ok()?,
                false,
            )
        }
    };

    #[cfg(unix)]
    let (sub_dir, sub_was_writable) = {
        use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _};
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let euid = unsafe { libc::geteuid() };
        let root_fd = root_dir.as_fd().as_raw_fd();
        let subdir_cstr = std::ffi::CString::new(subdir).ok()?;
        if create {
            // SAFETY: `root_fd` is a valid open directory descriptor and `subdir_cstr` is NUL-terminated.
            let rc = unsafe { libc::mkdirat(root_fd, subdir_cstr.as_ptr(), 0o700) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                return None;
            }
        }
        // Open with `O_RDONLY` rather than `cap_std`'s Linux `O_PATH` so `fchmod`
        // succeeds on the pinned descriptor even when the process umask widens mode bits.
        // SAFETY: `root_fd` is a valid open directory descriptor and `subdir_cstr` is NUL-terminated.
        let sub_fd = unsafe {
            libc::openat(
                root_fd,
                subdir_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if sub_fd < 0 {
            return None;
        }
        // SAFETY: `sub_fd` was just returned by `openat` and is exclusively owned here.
        let sub_file = unsafe { std::fs::File::from_raw_fd(sub_fd) };
        let sub_meta = sub_file.metadata().ok()?;
        if !sub_meta.is_dir() || sub_meta.uid() != euid {
            return None;
        }
        let sub_mode = sub_meta.permissions().mode() & 0o777;
        let was_writable = (sub_mode & 0o022) != 0;
        let sub_dir = cap_std::fs::Dir::from_std_file(sub_file);
        if create {
            if root_was_writable || was_writable {
                // Purge pre-existing files while the untrusted mode still causes
                // concurrent readers to reject the directory, then seal to 0700
                // and sweep once more to clear any entry planted before fchmod.
                purge_entries(&sub_dir);
            }
            if sub_mode != 0o700 {
                // SAFETY: `sub_dir` wraps a real `O_RDONLY` directory descriptor opened with `O_NOFOLLOW`.
                if unsafe { libc::fchmod(sub_dir.as_fd().as_raw_fd(), 0o700) } != 0 {
                    return None;
                }
            }
            if root_was_writable || was_writable {
                purge_entries(&sub_dir);
            }
        } else if was_writable {
            return None;
        }
        (sub_dir, was_writable)
    };
    #[cfg(not(unix))]
    let (sub_dir, sub_was_writable) = {
        use cap_fs_ext::DirExt as _;

        if create {
            match root_dir.create_dir(subdir) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return None,
            }
        }
        let sub_dir = root_dir.open_dir_nofollow(subdir).ok()?;
        let sub_meta = sub_dir.dir_metadata().ok()?;
        if !sub_meta.is_dir() {
            return None;
        }
        (sub_dir, false)
    };
    Some(OpenedPrivateCacheDir {
        dir: sub_dir,
        root: root_dir,
        was_previously_untrusted: root_was_writable || sub_was_writable,
    })
}

#[cfg(unix)]
fn purge_entries(dir: &cap_std::fs::Dir) {
    let Ok(entries) = dir.entries() else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_dir = entry
            .metadata()
            .ok()
            .is_some_and(|meta| meta.file_type().is_dir());
        if is_dir {
            let _ = dir.remove_dir_all(&name);
        } else {
            let _ = dir.remove_file(&name);
        }
    }
}

/// The contents of `filename` in `dir`, at most `max_bytes`: `None` when it
/// is missing, not a plain file, too large, or, on Unix, not this user's
/// and private to them.
pub(crate) fn read_trusted_file(
    dir: &cap_std::fs::Dir,
    filename: &str,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
    use std::io::Read as _;

    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = dir.open_with(filename, &options).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use cap_std::fs::{MetadataExt as _, PermissionsExt as _};
        let euid = unsafe { libc::geteuid() };
        if !is_trusted_file_unix(metadata.uid(), euid, metadata.permissions().mode()) {
            return None;
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    let mut limited = file.into_std().take(max_bytes.saturating_add(1));
    if limited.read_to_end(&mut bytes).is_err() || bytes.len() as u64 > max_bytes {
        return None;
    }
    Some(bytes)
}

/// Replaces `filename` in `dir` with `bytes`, readable and writable by this
/// user alone.
pub(crate) fn write_owner_only(
    dir: &cap_std::fs::Dir,
    filename: &str,
    bytes: &[u8],
) -> std::io::Result<()> {
    use std::io::Write as _;

    let options = lpm_common::atomic_write::AtomicWriteOptions::new().owner_only();
    lpm_common::atomic_write::write_file_atomic_in_dir_with_options(
        dir,
        std::ffi::OsStr::new(filename),
        options,
        |file| file.write_all(bytes),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_a_file_this_user_owns_and_alone_can_read_is_trusted() {
        assert!(!is_trusted_file_unix(1001, 1000, 0o600));
        assert!(!is_trusted_file_unix(1000, 1000, 0o640));
        assert!(is_trusted_file_unix(1000, 1000, 0o600));
    }

    #[test]
    fn a_trusted_file_reads_back_and_an_oversized_or_missing_one_does_not() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        let opened = open_nofollow(&cache_root, "private", true).unwrap();

        write_owner_only(&opened.dir, "entry.json", b"{}").unwrap();

        assert_eq!(
            read_trusted_file(&opened.dir, "entry.json", 16).as_deref(),
            Some(&b"{}"[..])
        );
        assert!(read_trusted_file(&opened.dir, "entry.json", 1).is_none());
        assert!(read_trusted_file(&opened.dir, "missing.json", 16).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_can_read_is_not_trusted() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        let opened = open_nofollow(&cache_root, "private", true).unwrap();
        write_owner_only(&opened.dir, "entry.json", b"{}").unwrap();
        std::fs::set_permissions(
            cache_root.join("private").join("entry.json"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        assert!(read_trusted_file(&opened.dir, "entry.json", 16).is_none());
    }
}
