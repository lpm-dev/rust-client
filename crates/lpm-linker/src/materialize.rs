use crate::platform::create_fs_symlink;
use lpm_common::LpmError;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

/// Materialize a `Source::Directory`
/// (file: directory dep) into the consumer's `.lpm/<wrapper>/...`
/// tree via per-file symlinks pointing at the source realpath.
///
/// Walks `src` recursively; mirrors directory structure as real
/// dirs in `dst`; for every regular file (or non-recursive symlink),
/// creates an absolute symlink at the corresponding path inside
/// `dst` pointing at the source file. The source dir is
/// canonicalized first so the realpath is stable even if `src` is
/// a symlink chain.
///
/// **Why per-file symlinks (not a single dir-symlink at
/// `node_modules/<name>`):** a directory symlink would make the
/// wrapped package's *realpath* `src`, which lives outside the
/// consumer's `node_modules/` tree. Node's module-resolution
/// algorithm walks ancestors from the realpath, so transitive
/// `require('lodash')` from inside the wrapped package would NOT
/// find the consumer's `node_modules/lodash/`. Per-file symlinks
/// keep the realpath inside the wrapper, where ancestor walks
/// still land in the consumer's `node_modules/`.
///
/// **Excludes** `node_modules/` and `.git/` at *any* depth.
/// Source-tree `node_modules/` would let untracked host state
/// silently change install output. `.git/` is huge and meaningless to
/// expose. Other dotfiles/dotdirs are NOT excluded — they may
/// carry intentional package metadata (`.npmrc`, `.npmignore`,
/// dotted bin shims).
///
/// **Symlinks are absolute.** Both absolute and relative are equally
/// fragile under moves: identity includes the source path, so any move is
/// already a re-resolve event. Absolute is the simpler default.
///
/// Returns the count of symlinks created (used by the caller's
/// `OnePackageResult::symlinks_created` stat).
pub(crate) fn materialize_directory_source(src: &Path, dst: &Path) -> Result<u64, LpmError> {
    let src = src.canonicalize().map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "failed to canonicalize directory source {}: {e}",
                src.display()
            ),
        ))
    })?;
    let mut count = 0u64;
    walk_directory_source(&src, &src, dst, &mut count, 0)?;
    Ok(count)
}

/// Maximum directory-source walk depth.
///
/// Directory sources can contain symlink cycles or pathological nesting.
/// The linker walks one source tree structurally, so a bounded depth
/// prevents stack exhaustion without affecting normal JavaScript package
/// trees.
pub(crate) const MAX_DIRECTORY_SOURCE_DEPTH: usize = 256;

fn walk_directory_source(
    source_root: &Path,
    src: &Path,
    dst: &Path,
    count: &mut u64,
    depth: usize,
) -> Result<(), LpmError> {
    if depth > MAX_DIRECTORY_SOURCE_DEPTH {
        return Err(LpmError::Io(std::io::Error::other(format!(
            "directory source exceeds maximum walk depth ({MAX_DIRECTORY_SOURCE_DEPTH}) at {}",
            src.display()
        ))));
    }
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        // Recursively exclude node_modules + .git from any depth.
        if name == "node_modules" || name == ".git" {
            continue;
        }
        let entry_src = entry.path();
        let entry_dst = dst.join(&name);
        let metadata = std::fs::symlink_metadata(&entry_src)?;
        let ft = metadata.file_type();
        if ft.is_dir() {
            walk_directory_source(source_root, &entry_src, &entry_dst, count, depth + 1)?;
        } else if ft.is_file() || ft.is_symlink() {
            // For symlinks, dereference once via canonicalize so the
            // wrapper exposes the file's real content rather than a
            // chain. canonicalize on a missing/broken symlink errors;
            // fall back to the entry's lexical path so a broken link
            // in the source doesn't fail the whole materialize (the
            // wrapper will then point at the same broken target,
            // matching what Node would see in the source).
            let abs_target = entry_src
                .canonicalize()
                .unwrap_or_else(|_| entry_src.clone());
            // When a symlink in the source tree resolves outside the source's
            // own realpath (e.g., `a/b → ../../etc`), the wrapper
            // exposes content the consumer probably didn't intend to
            // import. Node never re-follows wrapper symlinks during
            // module resolution (the wrapper is the realpath as far as
            // require() is concerned), so the escape is inert at
            // runtime — but it's worth surfacing so a packager can see
            // they're shipping a path that won't survive a tarball
            // round-trip. `tracing::warn!` lands in `lpm install -v`
            // output; default-level installs see nothing, matching the
            // "passes through what Node would see" contract.
            if ft.is_symlink() && !abs_target.starts_with(source_root) {
                tracing::warn!(
                    source = %source_root.display(),
                    symlink = %entry_src.display(),
                    target = %abs_target.display(),
                    "symlink escapes directory source root; \
                     exposing target as-is (matches Node resolution from the source itself)",
                );
            }
            create_fs_symlink(&abs_target, &entry_dst)?;
            *count += 1;
        }
        // Other file types (devices, sockets, fifos) silently
        // skipped — they have no business in a JS package.
    }
    Ok(())
}

/// Recursively link a directory from the global store into node_modules.
///
/// Strategy priority:
/// 1. macOS APFS: `clonefile()` (copy-on-write, instant, zero disk cost until modified)
/// 2. Hardlink (same filesystem, zero disk cost, shared inode)
/// 3. Copy (fallback for cross-device or permissions)
pub(crate) fn link_dir_recursive(src: &Path, dst: &Path) -> Result<(), LpmError> {
    materialize_dir_recursive(src, dst, true, false, &[])
}

/// Recursively copy a directory without sharing writable file inodes.
/// `warm_source` should only be `true` when the source link entry existed
/// before this install (avoiding writeback stalls on dirty pages under XFS/btrfs).
pub(crate) fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    warm_source: bool,
) -> Result<(), LpmError> {
    copy_dir_recursive_excluding(src, dst, warm_source, &[])
}

/// Recursively copy a directory without sharing writable file inodes,
/// skipping any top-level entries whose names appear in `excluded_root_names`
/// (except on macOS directory `clonefile`, where callers strip markers afterward).
pub(crate) fn copy_dir_recursive_excluding(
    src: &Path,
    dst: &Path,
    warm_source: bool,
    excluded_root_names: &[&str],
) -> Result<(), LpmError> {
    materialize_dir_recursive(src, dst, false, warm_source, excluded_root_names)
}

/// Materialize a package tree from the global store into a project-local
/// virtual store entry (`<virtual_store_root>/<key>/node_modules/<pkg>/`).
///
/// Strategy priority:
/// - macOS APFS: single-syscall `clonefile()` CoW directory clone (writable).
/// - Linux CoW (XFS/Btrfs/ZFS/F2FS): `FICLONE` CoW file clones (writable).
/// - Linux non-CoW (ext4/tmpfs/overlayfs): `linkat(2)` hardlinks for strictly
///   read-only (`mode & 0o222 == 0`) store files when `allow_hardlinks` is true
///   and `src`/`dst` share a filesystem; falls back to detached owner-writable
///   copies for scripted, patched, project-scoped, writable, or cross-device files.
/// - Windows: ReFS block clone when supported, else detached file copy.
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "link_materialize",
    skip_all
)]
pub(crate) fn materialize_project_package_dir(
    src: &Path,
    dst: &Path,
    allow_hardlinks: bool,
    warm_source: bool,
    excluded_root_names: &[&str],
) -> Result<(), LpmError> {
    #[cfg(target_os = "linux")]
    {
        materialize_project_package_dir_linux(
            src,
            dst,
            allow_hardlinks,
            warm_source,
            excluded_root_names,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = allow_hardlinks;
        materialize_dir_recursive(src, dst, false, warm_source, excluded_root_names)
    }
}

#[cfg(target_os = "linux")]
fn materialize_project_package_dir_linux(
    src: &Path,
    dst: &Path,
    allow_hardlinks: bool,
    warm_source: bool,
    excluded_root_names: &[&str],
) -> Result<(), LpmError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    fn open_dir_fd(path: &Path) -> Result<OwnedFd, LpmError> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            LpmError::Store(format!("invalid NUL byte in path: {}", path.display()))
        })?;
        // SAFETY: `c_path` is NUL-terminated.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(LpmError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is an exclusively owned open directory descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn stat_fd(fd: libc::c_int) -> std::io::Result<libc::stat> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `fd` is a live descriptor and `st` is writable.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fstat` succeeded and initialized `st`.
        Ok(unsafe { st.assume_init() })
    }

    fn walk_fds(
        src_path: &Path,
        dst_path: &Path,
        dst_dev: u64,
        warm_source: bool,
        use_hardlinks: &mut bool,
        excluded_root_names: &[&str],
    ) -> Result<(), LpmError> {
        // Scope `src_fd`, `dst_fd`, and `read_dir` inside this block so all
        // directory descriptors are closed BEFORE descending into `subdirs`,
        // bounding open file descriptors to O(1) regardless of tree depth.
        let subdirs = {
            let src_fd = open_dir_fd(src_path)?;
            let dst_fd = open_dir_fd(dst_path)?;
            let mut subdirs: Vec<(PathBuf, PathBuf)> = Vec::new();
            for entry in std::fs::read_dir(src_path)? {
                let entry = entry?;
                let file_name = entry.file_name();
                if !excluded_root_names.is_empty()
                    && file_name
                        .to_str()
                        .is_some_and(|name| excluded_root_names.contains(&name))
                {
                    continue;
                }
                let file_type = entry.file_type()?;
                let c_name = CString::new(file_name.as_bytes()).map_err(|_| {
                    LpmError::Store(format!(
                        "invalid NUL byte in filename under {}",
                        src_path.display()
                    ))
                })?;
                if file_type.is_dir() {
                    // SAFETY: `dst_fd` is a live directory fd and `c_name` is NUL-terminated.
                    let rc = unsafe { libc::mkdirat(dst_fd.as_raw_fd(), c_name.as_ptr(), 0o755) };
                    if rc != 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(err.into());
                        }
                    }
                    subdirs.push((entry.path(), dst_path.join(file_name)));
                } else if file_type.is_symlink() {
                    return Err(LpmError::Store(format!(
                        "refusing to follow symlink while linking package store entry: {}",
                        entry.path().display()
                    )));
                } else if file_type.is_file() {
                    let mut linked = false;
                    if *use_hardlinks {
                        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                        // SAFETY: `src_fd` is live, `c_name` is NUL-terminated, `st` is writable.
                        let stat_ok = unsafe {
                            libc::fstatat(
                                src_fd.as_raw_fd(),
                                c_name.as_ptr(),
                                st.as_mut_ptr(),
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        } == 0;
                        if stat_ok {
                            // SAFETY: `fstatat` initialized `st`.
                            let st = unsafe { st.assume_init() };
                            let is_reg = (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
                            let is_readonly = (st.st_mode & 0o222) == 0;
                            if is_reg && is_readonly {
                                // SAFETY: both directory fds are live and `c_name` is NUL-terminated.
                                let rc = unsafe {
                                    libc::linkat(
                                        src_fd.as_raw_fd(),
                                        c_name.as_ptr(),
                                        dst_fd.as_raw_fd(),
                                        c_name.as_ptr(),
                                        0,
                                    )
                                };
                                if rc == 0 {
                                    linked = true;
                                } else {
                                    let err = std::io::Error::last_os_error();
                                    if err.raw_os_error() == Some(libc::EXDEV) {
                                        *use_hardlinks = false;
                                    }
                                }
                            }
                        }
                    }
                    if !linked {
                        lpm_store::v2::linux_copy_file_at_writable_io(
                            src_fd.as_raw_fd(),
                            dst_fd.as_raw_fd(),
                            &c_name,
                            warm_source,
                            Some(dst_dev),
                        )?;
                    }
                }
            }
            subdirs
        };
        for (child_src_path, child_dst_path) in subdirs {
            walk_fds(
                &child_src_path,
                &child_dst_path,
                dst_dev,
                warm_source,
                use_hardlinks,
                &[],
            )?;
        }
        Ok(())
    }

    std::fs::create_dir_all(dst)?;
    let (src_dev, dst_dev) = {
        let src_fd = open_dir_fd(src)?;
        let dst_fd = open_dir_fd(dst)?;
        (
            stat_fd(src_fd.as_raw_fd())?.st_dev as u64,
            stat_fd(dst_fd.as_raw_fd())?.st_dev as u64,
        )
    };
    // SAFETY: `geteuid` has no preconditions and is thread-safe.
    let euid = unsafe { libc::geteuid() };
    let mut use_hardlinks =
        should_use_linux_hardlinks(allow_hardlinks, src_dev, dst_dev, euid, dst);
    walk_fds(
        src,
        dst,
        dst_dev,
        warm_source,
        &mut use_hardlinks,
        excluded_root_names,
    )
}

#[cfg(target_os = "linux")]
fn should_use_linux_hardlinks(
    allow_hardlinks: bool,
    src_dev: u64,
    dst_dev: u64,
    euid: libc::uid_t,
    dst: &Path,
) -> bool {
    // Root ignores `0o444` via `CAP_DAC_OVERRIDE`, so hardlinking could let a
    // root process mutate shared global CAS objects in place. Probe `dst` (the
    // caller's private staging dir, already verified on the same device as
    // `src`) so no probe file is ever created inside immutable CAS objects.
    allow_hardlinks
        && euid != 0
        && src_dev == dst_dev
        && !lpm_store::v2::linux_dir_supports_reflink(dst)
}

fn materialize_dir_recursive(
    src: &Path,
    dst: &Path,
    allow_hardlinks: bool,
    warm_source: bool,
    excluded_root_names: &[&str],
) -> Result<(), LpmError> {
    let mut allow_hardlinks = allow_hardlinks;
    #[cfg(windows)]
    let refs_capable = {
        std::fs::create_dir_all(dst)?;
        lpm_store::v2::windows_pair_supports_refs(src, dst)
    };
    #[cfg(not(windows))]
    let refs_capable = false;
    materialize_dir_recursive_inner(
        src,
        dst,
        &mut allow_hardlinks,
        warm_source,
        refs_capable,
        true,
        true,
        excluded_root_names,
    )
}

#[allow(clippy::too_many_arguments)]
fn materialize_dir_recursive_inner(
    src: &Path,
    dst: &Path,
    allow_hardlinks: &mut bool,
    warm_source: bool,
    refs_capable: bool,
    allow_clonefile: bool,
    create_parents: bool,
    excluded_root_names: &[&str],
) -> Result<(), LpmError> {
    // On macOS, try clonefile first (copies entire directory tree as CoW in one syscall).
    // Reset the cloned root directory mode to 0o755 so project-local packages do not
    // inherit the owner-only 0o700 mode of `~/.lpm/store/v2/objects/<sri>/`.
    #[cfg(target_os = "macos")]
    if allow_clonefile && try_clonefile(src, dst) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755));
        for &marker in excluded_root_names {
            let path = dst.join(marker);
            if path.symlink_metadata().is_ok() {
                let _ = std::fs::remove_file(&path);
            }
        }
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = allow_clonefile;

    // Fallback: file-by-file hardlink/copy
    if create_parents {
        std::fs::create_dir_all(dst)?;
    } else {
        match std::fs::create_dir(dst) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = std::fs::symlink_metadata(dst)?;
                if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
                    return Err(error.into());
                }
            }
            Err(error) => return Err(error.into()),
        }
    }

    let mut subdirs = Vec::new();
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if !excluded_root_names.is_empty()
            && file_name
                .to_str()
                .is_some_and(|name| excluded_root_names.contains(&name))
        {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(file_name);

        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            subdirs.push((src_path, dst_path));
        } else if file_type.is_symlink() {
            return Err(LpmError::Store(format!(
                "refusing to follow symlink while linking package store entry: {}",
                src_path.display()
            )));
        } else if file_type.is_file() {
            #[cfg(windows)]
            let known_len = refs_capable
                .then(|| entry.metadata().ok().map(|m| m.len()))
                .flatten();
            #[cfg(not(windows))]
            let known_len: Option<u64> = None;
            if !*allow_hardlinks {
                copy_regular_file(&src_path, &dst_path, warm_source, refs_capable, known_len)?;
            } else if let Err(e) = std::fs::hard_link(&src_path, &dst_path) {
                // Short-circuit cross-device (`EXDEV`) failures for the rest of
                // this directory tree so we don't pay a failed `link(2)` syscall
                // on every file when store and workspace live on different mounts.
                let is_cross_device = e.kind() == std::io::ErrorKind::CrossesDevices;
                if is_cross_device {
                    *allow_hardlinks = false;
                }
                tracing::trace!(
                    src = %src_path.display(),
                    dst = %dst_path.display(),
                    error = %e,
                    "link_dir_recursive: hardlink failed, falling back to copy",
                );
                copy_regular_file(
                    &src_path,
                    &dst_path,
                    false,
                    refs_capable && !is_cross_device,
                    known_len,
                )?;
            }
        }
    }
    // `ReadDir` is dropped above before descending, bounding open directory
    // file descriptors to 1 regardless of tree depth under low RLIMIT_NOFILE.
    for (src_path, dst_path) in subdirs {
        materialize_dir_recursive_inner(
            &src_path,
            &dst_path,
            allow_hardlinks,
            warm_source,
            refs_capable,
            false,
            false,
            &[],
        )?;
    }

    Ok(())
}

fn copy_regular_file(
    src: &Path,
    dst: &Path,
    warm_source: bool,
    refs_capable: bool,
    known_len: Option<u64>,
) -> Result<(), LpmError> {
    #[cfg(target_os = "linux")]
    {
        let _ = (refs_capable, known_len);
        if warm_source {
            lpm_store::v2::linux_copy_file_warm_io(src, dst)?;
        } else {
            lpm_store::v2::linux_copy_file_io(src, dst)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        lpm_store::v2::windows_copy_file_io_with_refs(
            src,
            dst,
            warm_source,
            refs_capable,
            known_len,
        )?;
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (warm_source, refs_capable, known_len);
        std::fs::copy(src, dst)?;
        Ok(())
    }
}

/// Try to use macOS `clonefile()` syscall for instant copy-on-write.
/// Returns true if successful, false if not (caller should fall back).
///
/// `clonefile` on a directory recurses the whole subtree (files, dirs, and
/// symlinks) in a single syscall, so callers cloning a pre-built tree get a
/// CoW copy at the cost of one syscall regardless of entry count. Requires
/// `dst` to not already exist and `src`/`dst` to share a volume.
#[cfg(target_os = "macos")]
pub(crate) fn try_clonefile(src: &Path, dst: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let src_c = match CString::new(src.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let dst_c = match CString::new(dst.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return false,
    };

    let _span = tracing::debug_span!(target: "lpm_install_timeline", "clonefile").entered();

    // SAFETY: clonefile takes two NUL-terminated C strings and a flags word.
    // Both pointers outlive the call; CLONE_NOFOLLOW (0x0001) refuses to
    // follow a symlink at `src`. Returns 0 on success, -1 on failure.
    const CLONE_NOFOLLOW: u32 = 0x0001;
    let result = unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
    tracing::event!(
        name: "clone_result",
        target: "lpm_install_timeline",
        tracing::Level::DEBUG,
        success = result == 0
    );

    if result == 0 {
        tracing::debug!("clonefile: {} → {}", src.display(), dst.display());
        true
    } else {
        false
    }
}

// Declare the libc clonefile function for macOS
#[cfg(target_os = "macos")]
mod libc {
    unsafe extern "C" {
        pub fn clonefile(
            src: *const std::os::raw::c_char,
            dst: *const std::os::raw::c_char,
            flags: u32,
        ) -> std::os::raw::c_int;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recursive_materialization_rejects_regular_file_and_symlink_destination_collisions() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        std::fs::create_dir_all(src.join("empty-sub")).unwrap();

        let dst_file = root.path().join("dst-file");
        std::fs::create_dir_all(&dst_file).unwrap();
        std::fs::write(dst_file.join("empty-sub"), b"not a directory").unwrap();
        assert!(
            materialize_dir_recursive_inner(
                &src,
                &dst_file,
                &mut false,
                false,
                false,
                false,
                false,
                &[]
            )
            .is_err(),
            "empty source directory must not materialize over an existing regular file"
        );

        #[cfg(unix)]
        {
            let real_dir = root.path().join("real-target");
            std::fs::create_dir_all(&real_dir).unwrap();
            let dst_link = root.path().join("dst-link");
            std::fs::create_dir_all(&dst_link).unwrap();
            std::os::unix::fs::symlink(&real_dir, dst_link.join("empty-sub")).unwrap();
            assert!(
                materialize_dir_recursive_inner(
                    &src,
                    &dst_link,
                    &mut false,
                    false,
                    false,
                    false,
                    false,
                    &[]
                )
                .is_err(),
                "materialization must not follow an existing directory symlink at destination"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_hardlink_guard_disables_hardlinks_for_root_euid() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            !should_use_linux_hardlinks(true, 1, 1, 0, dir.path()),
            "root (UID 0) must never hardlink shared CAS objects"
        );
        assert!(
            !should_use_linux_hardlinks(false, 1, 1, 1000, dir.path()),
            "allow_hardlinks=false must disable hardlinks"
        );
        assert!(
            !should_use_linux_hardlinks(true, 1, 2, 1000, dir.path()),
            "cross-device src/dst must disable hardlinks"
        );
        let expected = !lpm_store::v2::linux_dir_supports_reflink(dir.path());
        assert_eq!(
            should_use_linux_hardlinks(true, 1, 1, 1000, dir.path()),
            expected
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_materialize_project_package_dir_never_probes_readonly_source_and_writes_owner_writable_copies()
     {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        struct RestoreDirMode(PathBuf);
        impl Drop for RestoreDirMode {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("readonly-object");
        std::fs::create_dir_all(&src).unwrap();
        let src_file = src.join("index.js");
        let src_bin = src.join("cli.js");
        std::fs::write(&src_file, b"module.exports = 1;\n").unwrap();
        std::fs::write(&src_bin, b"#!/usr/bin/env node\n").unwrap();
        std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&src_bin, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = RestoreDirMode(src.clone());

        let dst_copy = dir.path().join("dst-copy");
        materialize_project_package_dir(&src, &dst_copy, false, false, &[]).unwrap();
        let copy_file_meta = std::fs::symlink_metadata(dst_copy.join("index.js")).unwrap();
        let copy_bin_meta = std::fs::symlink_metadata(dst_copy.join("cli.js")).unwrap();
        assert_eq!(copy_file_meta.permissions().mode() & 0o777, 0o644);
        assert_eq!(copy_bin_meta.permissions().mode() & 0o777, 0o755);
        assert_ne!(
            copy_file_meta.ino(),
            std::fs::symlink_metadata(&src_file).unwrap().ino()
        );

        let dst_hl = dir.path().join("dst-hardlink");
        materialize_project_package_dir(&src, &dst_hl, true, false, &[]).unwrap();
        assert_eq!(
            std::fs::read(dst_hl.join("index.js")).unwrap(),
            b"module.exports = 1;\n"
        );
        // Verify no probe debris was ever created inside `src`.
        let src_names: Vec<String> = std::fs::read_dir(&src)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !src_names
                .iter()
                .any(|n| n.starts_with(".lpm-reflink-probe-")),
            "reflink probe must never write into source object dir: {src_names:?}"
        );
    }
}
