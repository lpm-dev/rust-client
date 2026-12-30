use lpm_common::LpmError;
use std::path::Path;

#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
pub(crate) fn relative_symlink_target_from_parent(target: &Path, link_parent: &Path) -> PathBuf {
    let link_parent_canonical = link_parent
        .canonicalize()
        .unwrap_or_else(|_| link_parent.to_path_buf());
    pathdiff::diff_paths(target, &link_parent_canonical).unwrap_or_else(|| target.to_path_buf())
}

/// The `.cmd` shim in `bin_dir` that runs `target` with Node, preferring
/// a `node.exe` next to the shim, with `node_path` ahead of `NODE_PATH`.
///
/// Paths on the shim's volume are written relative to its own directory
/// (`%dp0%`, set by [`lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE`]), so
/// the file holds neither the project's path, whose `'` or `&` the check
/// below refuses, nor the store's, whose non-ASCII user folder cmd.exe would
/// read in the console's code page and get wrong. `Err` says why a path
/// can't be written into a `.cmd` file.
#[cfg(windows)]
pub(crate) fn windows_cmd_shim(
    bin_dir: &Path,
    target: &Path,
    node_path: Option<&Path>,
) -> Result<String, String> {
    windows_cmd_shim_with_hidden(bin_dir, target, node_path, None)
}

/// Like [`windows_cmd_shim`], also appending `hidden_node_path` after any
/// existing `NODE_PATH` when provided (used for `linked` virtual-store shims).
#[cfg(windows)]
pub(crate) fn windows_cmd_shim_with_hidden(
    bin_dir: &Path,
    target: &Path,
    node_path: Option<&Path>,
    hidden_node_path: Option<&Path>,
) -> Result<String, String> {
    let target = windows_cmd_shim_path(bin_dir, target)?;
    let node_path = node_path
        .map(|path| windows_cmd_shim_path(bin_dir, path))
        .transpose()?;
    let hidden_node_path = hidden_node_path
        .map(|path| windows_cmd_shim_path(bin_dir, path))
        .transpose()?;
    Ok(format!(
        "{}{}",
        lpm_common::symlink::WINDOWS_CMD_SHIM_PREAMBLE,
        lpm_common::symlink::windows_node_cmd_shim_body_with_node_paths(
            &target,
            node_path.as_deref(),
            hidden_node_path.as_deref(),
        )
    ))
}

/// `path` as a `.cmd` shim in `bin_dir` names it: `%dp0%` and the way
/// there from `bin_dir` when both are on one volume, else `path` itself.
#[cfg(windows)]
fn windows_cmd_shim_path(bin_dir: &Path, path: &Path) -> Result<String, String> {
    use lpm_common::symlink::{relative_path_on_one_volume, windows_plain_path};
    let path = windows_plain_path(path);
    match relative_path_on_one_volume(&windows_plain_path(bin_dir), &path) {
        Some(relative) => {
            let relative = relative.to_string_lossy();
            validate_cmd_path(&relative)?;
            Ok(format!("%dp0%{relative}"))
        }
        None => {
            let absolute = path.to_string_lossy();
            validate_cmd_path(&absolute)?;
            Ok(absolute.into_owned())
        }
    }
}

#[cfg(unix)]
pub(crate) fn make_bin_target_executable(target: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::PermissionsExt;

    let Ok(meta) = std::fs::metadata(target) else {
        return Ok(());
    };
    let mode = meta.permissions().mode();
    if mode & 0o111 != 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    detach_single_hardlinked_file(target)?;
    #[cfg(all(unix, not(target_os = "linux")))]
    detach_single_hardlinked_file(target);
    std::fs::set_permissions(target, std::fs::Permissions::from_mode(mode | 0o111))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn detach_single_hardlinked_file(path: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.nlink() <= 1 {
        return Ok(());
    }
    let writable_mode = (metadata.permissions().mode() & 0o777) | 0o200;

    lpm_common::write_file_atomic_with(
        path,
        lpm_common::AtomicWriteOptions::new().unix_mode(writable_mode),
        |destination| {
            let mut source = lpm_common::open_nofollow(path)?;
            std::io::copy(&mut source, destination)?;
            Ok(())
        },
    )
    .map_err(LpmError::Io)?;
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn detach_single_hardlinked_file(_path: &Path) {}

// Windows command-path validation is shared with lpm-store so both
// linkers enforce the same executable shim safety contract.
#[cfg(windows)]
pub(crate) use lpm_common::symlink::validate_cmd_path;

/// Create a symlink (Unix) or junction (Windows) from `link` pointing to `target`.
///
/// On Windows this tries a directory symlink first and falls back to an NTFS
/// junction, which needs no admin privileges. Junctions require absolute
/// paths, so relative targets are resolved before creating.
///
// Directory-link creation is shared with lpm-store so v1 and v2 keep
// the same Windows symlink-then-junction fallback behavior.
pub(crate) use lpm_common::symlink::{
    create_dir_symlink_or_junction as create_symlink_or_junction,
    create_symlink as create_fs_symlink,
};
/// Break shared inodes inside a live per-package directory so subsequent
/// writes cannot propagate to any other path referencing those inodes.
///
/// **Why this exists.** On non-CoW Linux (ext4) and Windows NTFS, v2/v3
/// project-local virtual-store entries hardlink immutable read-only CAS files
/// under deferred script detach (`--policy=deny`), including writes-beside
/// scoped generators (`@prisma/client`). Lifecycle execution, rebuilds, and
/// explicit unshared opt-outs rely on this load-bearing detachment boundary to
/// break shared inodes before any in-place write occurs. macOS uses APFS CoW
/// clones, so it does not need inode detachment.
///
/// **What it does.** Walks `dir` recursively. For every regular file
/// with `nlink > 1`, copies the content to a sibling temp file and
/// atomically renames it back over the original. After the rename
/// the live entry points at a fresh inode (nlink = 1) while the
/// other entries still point at the original inode (nlink decremented
/// by 1). Subsequent writes through the live path stay isolated.
///
/// **Why this is fast where it matters.** `std::fs::copy` on Linux
/// uses the `copy_file_range(2)` syscall, which the kernel implements
/// as a copy-on-write reflink on filesystems that support it
/// (Btrfs, XFS with `reflink=1`, F2FS, OverlayFS-on-Btrfs) and as a
/// kernel-side bulk copy elsewhere (ext4). So on CoW filesystems the
/// detach is essentially free; on ext4 it pays the IO cost of one
/// copy of each scripted package's tree, which is bounded by the
/// fact that only packages with lifecycle scripts hit this path
/// (~10% of dependencies in a typical install).
///
/// **Symlinks are preserved**, not detached. Linker layouts use them
/// for dependency edges, and replacing those paths would corrupt the
/// graph. We use [`std::fs::symlink_metadata`] to inspect file type
/// without following links.
///
/// **No-op on macOS.** macOS already gets CoW from `clonefile()`; Linux
/// non-CoW and Windows NTFS hardlink read-only/immutable CAS files into
/// project-local `.lpm/` entries and detach them here before lifecycle scripts
/// or AppContainer DACL grants run.
///
/// Returns the number of files detached (always 0 on macOS, 0 when every file
/// already has `nlink == 1` and writable permissions/DACL).
pub fn detach_package_hardlinks(dir: &Path) -> Result<usize, LpmError> {
    #[cfg(any(target_os = "linux", windows))]
    {
        let _dir_lock = lock_detach_dir(dir);
        detach_hardlinks_recursive(dir)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = dir;
        Ok(0)
    }
}

/// Fast-path wrapper around [`detach_package_hardlinks`] for steady-state
/// `Clone`/`Copy` reuse: when `force_full_walk` is `false` and `dir/package.json`
/// already exists as an independent owner-writable regular file (`nlink == 1`),
/// skip walking the whole package tree.
pub fn detach_package_hardlinks_if_needed(
    dir: &Path,
    force_full_walk: bool,
) -> Result<usize, LpmError> {
    if !force_full_walk && !package_dir_may_contain_hardlinks(dir) {
        return Ok(0);
    }
    detach_package_hardlinks(dir)
}

#[cfg(target_os = "linux")]
fn package_dir_may_contain_hardlinks(dir: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let Ok(meta) = std::fs::symlink_metadata(dir.join("package.json")) else {
        return true;
    };
    if !meta.file_type().is_file() {
        return true;
    }
    meta.nlink() > 1 || (meta.permissions().mode() & 0o200) == 0
}

#[cfg(windows)]
fn package_dir_may_contain_hardlinks(dir: &Path) -> bool {
    let pkg_json = dir.join("package.json");
    let Ok(meta) = std::fs::symlink_metadata(&pkg_json) else {
        return true;
    };
    if !meta.file_type().is_file() || meta.permissions().readonly() {
        return true;
    }
    let Ok(attr_handle) = lpm_common::windows_open_path_attributes_nofollow(&pkg_json) else {
        return true;
    };
    let Ok(nlink) = lpm_common::link_count(&attr_handle) else {
        return true;
    };
    drop(attr_handle);
    nlink > 1 || !lpm_common::windows_file_is_writable_nofollow(&pkg_json)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn package_dir_may_contain_hardlinks(_dir: &Path) -> bool {
    false
}

const COPY_UPGRADE_BUFFER_SIZE: usize = 64 * 1024;

/// Copy bytes with an explicit buffered `Read`/`Write` loop rather than
/// `std::io::copy`, which specializes `(&File, &File)` on Linux to
/// `copy_file_range(2)` and would preserve CoW reflinks on btrfs/XFS.
#[cfg(any(unix, windows))]
fn copy_bytes_buffered(
    source: &mut impl std::io::Read,
    destination: &mut impl std::io::Write,
    buf: &mut [u8],
) -> std::io::Result<()> {
    loop {
        match source.read(buf) {
            Ok(0) => return Ok(()),
            Ok(n) => destination.write_all(&buf[..n])?,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(unix)]
fn replace_file_with_independent_copy(
    path: &Path,
    writable_mode: u32,
    buf: &mut [u8],
) -> std::io::Result<()> {
    lpm_common::write_file_atomic_with(
        path,
        lpm_common::AtomicWriteOptions::new().unix_mode(writable_mode),
        |destination| -> std::io::Result<()> {
            let mut source = lpm_common::open_nofollow(path)?;
            copy_bytes_buffered(&mut source, destination, buf)
        },
    )
}

#[cfg(windows)]
fn replace_file_with_independent_copy(path: &Path, buf: &mut [u8]) -> std::io::Result<()> {
    lpm_common::write_file_atomic_with(
        path,
        lpm_common::AtomicWriteOptions::new(),
        |destination| -> std::io::Result<()> {
            let mut source = lpm_common::open_nofollow(path)?;
            copy_bytes_buffered(&mut source, destination, buf)
        },
    )
}

/// Upgrade every regular file inside `dir` in place into an independent,
/// owner-writable byte copy without renaming or removing `dir` itself.
///
/// Each regular file is copied to a sibling temp file via an explicit buffered
/// read/write loop (never `clonefile`, `FICLONE`, `copy_file_range`, or
/// `hard_link`) and atomically renamed over the original path under
/// [`lock_detach_dir`]. This breaks both hardlinks and CoW reflinks while
/// keeping `dir` continuously present for concurrent readers and preserving
/// `.lpm-built`, build outputs, and patched file contents. Symlinks and
/// junctions are never followed.
pub fn upgrade_package_to_independent_copies(dir: &Path) -> Result<usize, LpmError> {
    let _dir_lock = lock_detach_dir(dir);
    let mut buf = vec![0u8; COPY_UPGRADE_BUFFER_SIZE];
    upgrade_to_independent_copies_recursive(dir, &mut buf)
}

#[cfg(unix)]
fn upgrade_to_independent_copies_recursive(dir: &Path, buf: &mut [u8]) -> Result<usize, LpmError> {
    use std::os::unix::fs::PermissionsExt;

    let entries: Vec<std::fs::DirEntry> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.collect::<Result<_, _>>()?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err.into()),
    };

    let mut upgraded = 0usize;
    for entry in entries {
        let path = entry.path();
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if lpm_common::is_symlink_or_junction(&metadata) {
            continue;
        }
        if metadata.is_dir() {
            upgraded += upgrade_to_independent_copies_recursive(&path, buf)?;
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(lpm_common::atomic_write::is_atomic_temp_name)
        {
            continue;
        }
        let writable_mode = (metadata.permissions().mode() & 0o777) | 0o200;
        match replace_file_with_independent_copy(&path, writable_mode, buf) {
            Ok(()) => upgraded += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(upgraded)
}

#[cfg(windows)]
fn upgrade_to_independent_copies_recursive(dir: &Path, buf: &mut [u8]) -> Result<usize, LpmError> {
    let entries: Vec<std::fs::DirEntry> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.collect::<Result<_, _>>()?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err.into()),
    };

    let mut upgraded = 0usize;
    for entry in entries {
        let path = entry.path();
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if lpm_common::is_symlink_or_junction(&metadata) {
            continue;
        }
        if metadata.is_dir() {
            upgraded += upgrade_to_independent_copies_recursive(&path, buf)?;
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(lpm_common::atomic_write::is_atomic_temp_name)
        {
            continue;
        }
        if metadata.permissions().readonly() {
            let attr_handle = match lpm_common::windows_open_path_attributes_nofollow(&path) {
                Ok(handle) => handle,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let nlink = lpm_common::link_count(&attr_handle)?;
            drop(attr_handle);
            if nlink <= 1 {
                continue;
            }
        }
        match replace_file_with_independent_copy(&path, buf) {
            Ok(()) => upgraded += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(upgraded)
}

#[cfg(not(any(unix, windows)))]
fn upgrade_to_independent_copies_recursive(
    _dir: &Path,
    _buf: &mut [u8],
) -> Result<usize, LpmError> {
    Ok(0)
}

struct DetachDirGuard {
    canonical: std::path::PathBuf,
}

impl Drop for DetachDirGuard {
    fn drop(&mut self) {
        let (lock, cvar) = detach_dir_active_set();
        let mut active = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = active.iter().position(|entry| entry == &self.canonical) {
            active.swap_remove(pos);
        }
        cvar.notify_all();
    }
}

fn detach_dir_active_set() -> &'static (
    std::sync::Mutex<Vec<std::path::PathBuf>>,
    std::sync::Condvar,
) {
    use std::sync::{Condvar, Mutex, OnceLock};
    static ACTIVE: OnceLock<(Mutex<Vec<std::path::PathBuf>>, Condvar)> = OnceLock::new();
    ACTIVE.get_or_init(|| (Mutex::new(Vec::new()), Condvar::new()))
}

fn lock_detach_dir(dir: &Path) -> DetachDirGuard {
    let canonical = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let (lock, cvar) = detach_dir_active_set();
    let mut active = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while active
        .iter()
        .any(|other| other.starts_with(&canonical) || canonical.starts_with(other))
    {
        active = cvar
            .wait(active)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    active.push(canonical.clone());
    DetachDirGuard { canonical }
}

#[cfg(target_os = "linux")]
fn detach_hardlinks_recursive(dir: &Path) -> Result<usize, LpmError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // Materialize the entry list before replacements add and remove
    // same-directory temporary entries.
    let entries: Vec<std::fs::DirEntry> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.collect::<Result<_, _>>()?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err.into()),
    };

    let mut detached = 0usize;
    for entry in entries {
        let path = entry.path();

        // `symlink_metadata` does NOT follow symlinks — required so
        // sibling-dep symlinks under `.lpm/<safe>@<ver>/node_modules/`
        // are left alone (their targets are other packages' live
        // dirs, which get detached by their own pre-script pass if
        // they themselves run scripts).
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        let file_type = metadata.file_type();

        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            detached += detach_hardlinks_recursive(&path)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(lpm_common::atomic_write::is_atomic_temp_name)
        {
            continue;
        }
        let writable_mode = (metadata.mode() & 0o777) | 0o200;
        if metadata.nlink() <= 1 {
            // Already an independent inode. Still restore owner-write when
            // `0o200` is missing (e.g., an immutable hardlinked CAS file whose
            // store object was evicted or replaced via `--force` before
            // `lpm rebuild` / `lpm approve-scripts`).
            if (metadata.mode() & 0o200) != 0 {
                continue;
            }
            match std::fs::set_permissions(&path, std::fs::Permissions::from_mode(writable_mode)) {
                Ok(()) => {
                    detached += 1;
                    continue;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            }
        }

        match lpm_common::write_file_atomic_with(
            &path,
            lpm_common::AtomicWriteOptions::new().unix_mode(writable_mode),
            |destination| -> std::io::Result<()> {
                let mut source = lpm_common::open_nofollow(&path)?;
                std::io::copy(&mut source, destination)?;
                Ok(())
            },
        ) {
            Ok(()) => detached += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(detached)
}

#[cfg(windows)]
fn detach_hardlinks_recursive(dir: &Path) -> Result<usize, LpmError> {
    let entries: Vec<std::fs::DirEntry> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.collect::<Result<_, _>>()?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err.into()),
    };
    let mut detached = 0usize;
    for entry in entries {
        let path = entry.path();
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if lpm_common::is_symlink_or_junction(&metadata) {
            continue;
        }
        if metadata.is_dir() {
            detached += detach_hardlinks_recursive(&path)?;
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(lpm_common::atomic_write::is_atomic_temp_name)
        {
            continue;
        }
        let attr_handle = match lpm_common::windows_open_path_attributes_nofollow(&path) {
            Ok(handle) => handle,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        let nlink = lpm_common::link_count(&attr_handle)?;
        drop(attr_handle);
        // LPM's immutable Windows CAS files use `FILE_ATTRIBUTE_NORMAL` with a
        // No-Write-Data DACL (`0x001f01a9`), never `FILE_ATTRIBUTE_READONLY`.
        // Skip solo (`nlink <= 1`) files that are already writable or carry
        // `FILE_ATTRIBUTE_READONLY` (e.g., `.git/objects/pack/*` or read-only
        // source fixtures), which `write_file_atomic_with` cannot replace.
        if nlink <= 1
            && (metadata.permissions().readonly()
                || lpm_common::windows_file_is_writable_nofollow(&path))
        {
            continue;
        }
        match lpm_common::write_file_atomic_with(
            &path,
            lpm_common::AtomicWriteOptions::new(),
            |destination| -> std::io::Result<()> {
                let mut source = lpm_common::open_nofollow(&path)?;
                std::io::copy(&mut source, destination)?;
                Ok(())
            },
        ) {
            Ok(()) => detached += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(detached)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_package_to_independent_copies_upgrades_tmp_prefixed_files_and_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("store");
        let pkg_dir = tmp.path().join("pkg");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::create_dir_all(pkg_dir.join(".tmp-assets")).unwrap();

        let store_tmp_file = store_dir.join("tmp-data.json");
        let store_nested_file = store_dir.join("nested.js");
        let store_upgrade_named = store_dir.join("upgrade-config.json");
        let store_atomic_temp = store_dir.join("atomic.tmp");
        std::fs::write(&store_tmp_file, br#"{"ok":true}"#).unwrap();
        std::fs::write(&store_nested_file, b"export const asset = 1;\n").unwrap();
        std::fs::write(&store_upgrade_named, br#"{"config":1}"#).unwrap();
        std::fs::write(&store_atomic_temp, b"temp\n").unwrap();

        let live_tmp_file = pkg_dir.join(".tmp-data.json");
        let live_nested_file = pkg_dir.join(".tmp-assets").join("asset.js");
        let live_upgrade_named = pkg_dir.join(".lpm-copy-upgrade-config.json");
        let live_atomic_temp = pkg_dir.join(".lpm-AAAAAAAAAAAAAAAA");
        assert!(lpm_common::atomic_write::is_atomic_temp_name(
            ".lpm-AAAAAAAAAAAAAAAA"
        ));
        std::fs::hard_link(&store_tmp_file, &live_tmp_file).unwrap();
        std::fs::hard_link(&store_nested_file, &live_nested_file).unwrap();
        std::fs::hard_link(&store_upgrade_named, &live_upgrade_named).unwrap();
        std::fs::hard_link(&store_atomic_temp, &live_atomic_temp).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&store_tmp_file, std::fs::Permissions::from_mode(0o444))
                .unwrap();
            std::fs::set_permissions(&store_nested_file, std::fs::Permissions::from_mode(0o444))
                .unwrap();
            std::fs::set_permissions(&store_upgrade_named, std::fs::Permissions::from_mode(0o444))
                .unwrap();
        }

        let upgraded = upgrade_package_to_independent_copies(&pkg_dir).unwrap();
        assert_eq!(
            upgraded, 3,
            "`.tmp-data.json`, `.tmp-assets/asset.js`, and `.lpm-copy-upgrade-config.json` must all be upgraded while skipping atomic-write temp files"
        );
        assert_eq!(
            std::fs::read_to_string(&live_tmp_file).unwrap(),
            r#"{"ok":true}"#
        );
        assert_eq!(
            std::fs::read_to_string(&live_nested_file).unwrap(),
            "export const asset = 1;\n"
        );
        assert_eq!(
            std::fs::read_to_string(&live_upgrade_named).unwrap(),
            r#"{"config":1}"#
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            for (store_path, live_path) in [
                (&store_tmp_file, &live_tmp_file),
                (&store_nested_file, &live_nested_file),
                (&store_upgrade_named, &live_upgrade_named),
            ] {
                let store_ino = std::fs::symlink_metadata(store_path).unwrap().ino();
                let live_meta = std::fs::symlink_metadata(live_path).unwrap();
                assert_eq!(live_meta.nlink(), 1);
                assert_ne!(live_meta.ino(), store_ino);
                assert_ne!(live_meta.permissions().mode() & 0o200, 0);
            }

            let atomic_store_ino = std::fs::symlink_metadata(&store_atomic_temp).unwrap().ino();
            let atomic_live_meta = std::fs::symlink_metadata(&live_atomic_temp).unwrap();
            assert_eq!(
                atomic_live_meta.ino(),
                atomic_store_ino,
                "atomic-write transient temp files must be skipped"
            );
        }
    }
}
