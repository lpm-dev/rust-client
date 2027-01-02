use std::path::{Path, PathBuf};

use lpm_common::{LpmError, is_symlink_or_junction};

use super::integrity::has_local_source_sentinel;
use super::tree_hash::{
    TreeMetadataBuilder, TreeMetadataDigests, TreeMetadataKind, is_object_metadata_sidecar,
    is_object_metadata_sidecar_name,
};

pub(crate) fn tmp_sibling(dir: &Path) -> PathBuf {
    // Random 64-bit suffix replaces the pid+tid pair so a same-UID
    // attacker can't predict the tmp path and plant a symlink there
    // before we create the dir. PID + thread::id() are both
    // observable in /proc on Linux; the random suffix is uniformly
    // unpredictable across all UIDs that can read the parent dir.
    use rand::Rng;
    let suffix: u64 = rand::rng().next_u64();
    dir.with_extension(format!("tmp.{suffix:016x}"))
}

/// An unused name beside `dir` that [`is_staging_dir_name`] recognizes.
pub fn staging_sibling(dir: &Path) -> PathBuf {
    tmp_sibling(dir)
}

/// Whether an install may run a script of the package in `dir`, by the rules
/// [`super::ReusableObject::no_lifecycle_scripts`] is recorded with. A manifest
/// that can't be judged counts as having one.
pub fn package_dir_may_run_install_scripts(dir: &Path) -> bool {
    let has_binding_gyp = match dir.join("binding.gyp").symlink_metadata() {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return true,
    };
    let manifest = match lpm_common::read_text_file_capped_nofollow(
        &dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(manifest) => manifest,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return has_binding_gyp,
        Err(_) => return true,
    };
    !lpm_security::script_hash::manifest_text_is_scriptless(&manifest, has_binding_gyp)
        .unwrap_or(false)
}

/// Whether `name` is a staging directory that [`tmp_sibling`] made: an
/// entry an install is still writing, or one an interrupted install left.
pub fn is_staging_dir_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.rsplit_once(".tmp."))
        .is_some_and(|(_, suffix)| {
            suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// Pre-create a tmp staging dir at 0o700 on Unix so partial extracts
/// can't be read by other UIDs on a shared host. The extractor will
/// `create_dir_all` again on this same path — a no-op once the dir
/// already exists at the restricted mode. On filesystems without
/// POSIX modes the mode is silently ignored, which matches the
/// broader credential-metadata posture.
pub(crate) fn create_tmp_dir_locked(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        b.mode(0o700);
        b.create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Ensure a store-tier directory exists at 0o700. Idempotent — if the
/// directory is already present, its perms are tightened in place.
///
/// `~/.lpm/store/v2/objects/` and `~/.lpm/store/v2/links/` carry
/// extracted package bytes (including private `@org/*` packages).
/// `create_dir_all`'s default-umask creation lets shared-host /
/// shared-CI-runner / NFS-mounted layouts disclose those bytes to
/// every other local uid. Stamping 0o700 on the store-tier dirs
/// closes that shape without touching how each link entry stages —
/// the per-entry tmp dir is also 0o700, and intra-tree perms are
/// preserved via the atomic rename.
///
/// No-op on platforms without POSIX modes, where the perms knob does
/// not apply.
pub(crate) fn ensure_store_tier_dir_locked(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    let lpm_root = lpm_common::paths::LpmRoot::from_env()
        .ok()
        .map(|root| root.root().to_path_buf());
    #[cfg(not(unix))]
    let lpm_root: Option<PathBuf> = None;
    ensure_store_tier_dir_locked_for_root(lpm_root.as_deref(), path)
}

pub(crate) fn ensure_store_tier_dir_locked_for_root(
    lpm_root: Option<&Path>,
    path: &Path,
) -> std::io::Result<()> {
    let pre_metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !is_symlink_or_junction(&metadata) => Some(metadata),
        Ok(_) => {
            return Err(std::io::Error::other(format!(
                "refusing non-directory store tier at {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };

    // Validate and tighten store ancestors before any recursive creation so a
    // symlinked intermediate directory cannot be traversed outside `LPM_HOME`.
    #[cfg(unix)]
    let handled_by_lpm_root = if let Some(root) = lpm_root {
        ensure_store_ancestors_tightened_once_for_root(root, path, pre_metadata.is_none())?
    } else {
        false
    };
    #[cfg(not(unix))]
    let handled_by_lpm_root = {
        let _ = lpm_root;
        false
    };

    let metadata = match pre_metadata {
        Some(metadata) if !handled_by_lpm_root => metadata,
        _ => {
            if !handled_by_lpm_root {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = std::fs::DirBuilder::new();
                    builder.recursive(true);
                    builder.mode(0o700);
                    builder.create(path)?;
                }
                #[cfg(not(unix))]
                std::fs::create_dir_all(path)?;
                #[cfg(windows)]
                if matches!(
                    path.file_name().and_then(std::ffi::OsStr::to_str),
                    Some("objects" | "links")
                ) && let Ok(dir) =
                    cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())
                {
                    let _ = lpm_common::owner_only::protect_owner_only_directory(&dir);
                }
            }
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.is_dir() || is_symlink_or_junction(&metadata) {
                return Err(std::io::Error::other(format!(
                    "refusing non-directory store tier at {}",
                    path.display()
                )));
            }
            metadata
        }
    };

    // Only enforce owner-only DACL on existing `"objects"` dirs: Windows
    // sandboxed scripts add non-inheriting AppContainer / capability traversal
    // ACEs on existing `"links"`, which `protect_owner_only_directory` would
    // overwrite if run on an existing `"links"` directory. Fused extraction
    // protects each freshly created `tmp_dir` individually on Windows instead.
    #[cfg(windows)]
    if path.file_name().and_then(std::ffi::OsStr::to_str) == Some("objects")
        && let Ok(dir) = cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())
    {
        let _ = lpm_common::owner_only::protect_owner_only_directory(&dir);
    }

    #[cfg(target_os = "macos")]
    drop_inherited_access(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 == 0o700 {
            Ok(())
        } else {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Ok(())
    }
}

#[cfg(unix)]
fn tightened_store_ancestors()
-> &'static std::sync::Mutex<std::collections::HashSet<(PathBuf, PathBuf)>> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static TIGHTENED: OnceLock<Mutex<HashSet<(PathBuf, PathBuf)>>> = OnceLock::new();
    TIGHTENED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Tighten `LPM_HOME` store ancestors at most once per `(lpm_root, path)` per
/// process so cold installs do not incur repeated open/fstat/close syscalls on
/// every streamed tarball while still closing loose-umask parent directories.
#[cfg(unix)]
fn ensure_store_ancestors_tightened_once_for_root(
    lpm_root: &Path,
    path: &Path,
    force_revalidate: bool,
) -> std::io::Result<bool> {
    use std::sync::PoisonError;

    let key = (lpm_root.to_path_buf(), path.to_path_buf());
    let cache = tightened_store_ancestors();
    if force_revalidate {
        cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
    } else if cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&key)
    {
        return Ok(true);
    }
    let handled = lpm_common::ensure_owner_only_store_dir(&key.0, &key.1)?;
    if handled {
        cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
    }
    Ok(handled)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoreTierDirIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn read_verified_tier_identity(path: &Path) -> Option<StoreTierDirIdentity> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_dir() || is_symlink_or_junction(&metadata) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 {
            return None;
        }
        Some(StoreTierDirIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(StoreTierDirIdentity {})
    }
}

fn ensured_store_tiers()
-> &'static std::sync::RwLock<std::collections::HashMap<PathBuf, StoreTierDirIdentity>> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, RwLock};

    static ENSURED: LazyLock<RwLock<HashMap<PathBuf, StoreTierDirIdentity>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));
    &ENSURED
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReadonlyStoreTierIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(windows)]
    volume: u64,
    #[cfg(windows)]
    file_index: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum VerifiedReadonlyAncestor {
    #[cfg(unix)]
    RealDir {
        path: PathBuf,
        dev: u64,
        ino: u64,
        mode: u32,
        uid: u32,
        requires_rofs: bool,
    },
    #[cfg(unix)]
    Symlink {
        link_path: PathBuf,
        link_dev: u64,
        link_ino: u64,
        link_uid: u32,
        link_parent_requires_rofs: bool,
        raw_target: PathBuf,
        target_path: PathBuf,
        target_dev: u64,
        target_ino: u64,
        target_mode: u32,
        target_uid: u32,
        target_requires_rofs: bool,
        single_hop: bool,
    },
    #[cfg(windows)]
    RealDir {
        path: PathBuf,
        volume: u64,
        file_index: u64,
    },
    #[cfg(not(any(unix, windows)))]
    RealDir { path: PathBuf },
}

impl VerifiedReadonlyAncestor {
    fn still_matches(&self) -> bool {
        self.still_matches_with(&path_is_on_readonly_filesystem)
    }

    fn still_matches_with(&self, is_rofs: &impl Fn(&Path) -> bool) -> bool {
        #[cfg(not(unix))]
        let _ = is_rofs;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            match self {
                Self::RealDir {
                    path,
                    dev,
                    ino,
                    mode,
                    uid,
                    requires_rofs,
                } => {
                    let meta_ok = std::fs::symlink_metadata(path).is_ok_and(|meta| {
                        meta.is_dir()
                            && !is_symlink_or_junction(&meta)
                            && meta.dev() == *dev
                            && meta.ino() == *ino
                            && (meta.permissions().mode() & 0o7777) == *mode
                            && meta.uid() == *uid
                    });
                    meta_ok && (!*requires_rofs || is_rofs(path))
                }
                Self::Symlink {
                    link_path,
                    link_dev,
                    link_ino,
                    link_uid,
                    link_parent_requires_rofs,
                    raw_target,
                    target_path,
                    target_dev,
                    target_ino,
                    target_mode,
                    target_uid,
                    target_requires_rofs,
                    single_hop,
                } => {
                    let link_ok = std::fs::symlink_metadata(link_path).is_ok_and(|meta| {
                        meta.file_type().is_symlink()
                            && meta.dev() == *link_dev
                            && meta.ino() == *link_ino
                            && meta.uid() == *link_uid
                    });
                    if !link_ok
                        || std::fs::read_link(link_path).ok().as_deref()
                            != Some(raw_target.as_path())
                    {
                        return false;
                    }
                    if *link_parent_requires_rofs && !link_path.parent().is_some_and(is_rofs) {
                        return false;
                    }
                    let target_meta = if *single_hop {
                        std::fs::symlink_metadata(target_path)
                            .ok()
                            .filter(|meta| meta.is_dir() && !is_symlink_or_junction(meta))
                    } else {
                        std::fs::metadata(link_path)
                            .ok()
                            .filter(|meta| meta.is_dir())
                    };
                    let target_ok = target_meta.is_some_and(|meta| {
                        meta.dev() == *target_dev
                            && meta.ino() == *target_ino
                            && (meta.permissions().mode() & 0o7777) == *target_mode
                            && meta.uid() == *target_uid
                    });
                    if !target_ok {
                        return false;
                    }
                    if *target_requires_rofs {
                        let probe_path = if *single_hop { target_path } else { link_path };
                        if !is_rofs(probe_path) {
                            return false;
                        }
                    }
                    true
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            };
            let Self::RealDir {
                path,
                volume,
                file_index,
            } = self;
            let Ok(dir) = std::fs::OpenOptions::new()
                .access_mode(0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
            else {
                return false;
            };
            let Ok(meta) = dir.metadata() else {
                return false;
            };
            if !meta.is_dir() || is_symlink_or_junction(&meta) {
                return false;
            }
            lpm_common::atomic_write::file_identity(&dir)
                .is_ok_and(|(v, idx)| v == *volume && idx == *file_index)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let Self::RealDir { path } = self;
            std::fs::symlink_metadata(path)
                .is_ok_and(|meta| meta.is_dir() && !is_symlink_or_junction(&meta))
        }
    }
}

#[derive(Clone, Debug)]
struct ReadonlyStoreTierCacheEntry {
    tier: ReadonlyStoreTierIdentity,
    tier_is_rofs: bool,
    allow_owner_only_writable: bool,
    ancestors: Vec<VerifiedReadonlyAncestor>,
}

/// Returns `true` iff `path` resides on a read-only mounted filesystem
/// (`ST_RDONLY` on Unix, `FILE_READ_ONLY_VOLUME` on Windows). Returns `false`
/// on any probe error so read-only filesystem relaxations fail closed.
pub(crate) fn path_is_on_readonly_filesystem(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut st = std::mem::MaybeUninit::<::libc::statvfs>::uninit();
        // SAFETY: `cpath` is a valid NUL-terminated path and `st` is writable.
        if unsafe { ::libc::statvfs(cpath.as_ptr(), st.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: `statvfs` returned 0 and initialized `st`.
        let st = unsafe { st.assume_init() };
        (st.f_flag & ::libc::ST_RDONLY) != 0
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, GetVolumeInformationByHandleW,
        };
        use windows_sys::Win32::System::SystemServices::FILE_READ_ONLY_VOLUME;

        let Ok(dir) = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        else {
            return false;
        };
        let mut flags: u32 = 0;
        // SAFETY: `dir` is an open directory handle and `flags` is writable;
        // optional output buffer pointers may be null.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                dir.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut flags,
                std::ptr::null_mut(),
                0,
            )
        };
        ok != 0 && (flags & FILE_READ_ONLY_VOLUME) != 0
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// Descriptor-bound `fstatvfs` probe for an already-opened `O_NOFOLLOW`
/// directory handle, eliminating path-based symlink-swap races.
#[cfg(unix)]
fn file_is_on_readonly_filesystem(file: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd as _;
    let mut st = std::mem::MaybeUninit::<::libc::statvfs>::uninit();
    // SAFETY: `file` is a valid open file descriptor and `st` is writable.
    if unsafe { ::libc::fstatvfs(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `fstatvfs` returned 0 and initialized `st`.
    let st = unsafe { st.assume_init() };
    (st.f_flag & ::libc::ST_RDONLY) != 0
}

fn read_verified_readonly_tier_identity_with(
    path: &Path,
    allow_owner_only_writable: bool,
    is_rofs: &impl Fn(&Path) -> bool,
) -> Option<(ReadonlyStoreTierIdentity, bool)> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_dir() || is_symlink_or_junction(&metadata) {
        return None;
    }
    let tier_is_rofs = is_rofs(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = metadata.permissions().mode() & 0o7777;
        if (mode & 0o002) != 0 {
            return None;
        }
        let uid = metadata.uid();
        let euid = lpm_common::current_uid();
        let readonly_ok = if tier_is_rofs {
            true
        } else if (mode & 0o020) != 0 {
            false
        } else {
            ((mode & 0o222) == 0 && (uid == euid || uid == 0))
                || (uid == 0 && euid != 0)
                || (allow_owner_only_writable && uid == euid && (mode & 0o077) == 0)
        };
        if !readonly_ok {
            return None;
        }
        Some((
            ReadonlyStoreTierIdentity {
                dev: metadata.dev(),
                ino: metadata.ino(),
                mode,
                uid,
            },
            tier_is_rofs,
        ))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        let _ = allow_owner_only_writable;
        // On Windows/NTFS, `FILE_ATTRIBUTE_READONLY` on a directory is ignored
        // for file creation; only genuine read-only filesystems may degrade.
        if !tier_is_rofs {
            return None;
        }
        let dir = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .ok()?;
        let handle_meta = dir.metadata().ok()?;
        if !handle_meta.is_dir() || is_symlink_or_junction(&handle_meta) {
            return None;
        }
        let (volume, file_index) = lpm_common::atomic_write::file_identity(&dir).ok()?;
        Some((ReadonlyStoreTierIdentity { volume, file_index }, true))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = allow_owner_only_writable;
        if !tier_is_rofs {
            return None;
        }
        Some((ReadonlyStoreTierIdentity {}, true))
    }
}

#[cfg(unix)]
fn check_readonly_dir_unix_perms(
    dir: &Path,
    meta: &std::fs::Metadata,
    euid: u32,
    dir_is_rofs: bool,
) -> std::io::Result<(u32, u32, bool)> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o002) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing world-writable store ancestor {} (mode {:04o})",
                dir.display(),
                mode
            ),
        ));
    }
    let group_writable = (mode & 0o020) != 0;
    if !dir_is_rofs && group_writable {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing group-writable store ancestor {} (mode {:04o})",
                dir.display(),
                mode
            ),
        ));
    }
    let uid = meta.uid();
    let foreign_non_root = uid != euid && uid != 0;
    if !dir_is_rofs && foreign_non_root {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing store ancestor {} owned by another user (uid {uid})",
                dir.display()
            ),
        ));
    }
    let requires_rofs = group_writable || foreign_non_root;
    Ok((mode, uid, requires_rofs))
}

fn verify_real_dir_ancestor(
    dir: &Path,
    meta: &std::fs::Metadata,
    #[cfg(unix)] euid: u32,
    #[cfg(unix)] dir_is_rofs: bool,
) -> std::io::Result<VerifiedReadonlyAncestor> {
    if !meta.is_dir() || is_symlink_or_junction(meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlinked or non-directory store ancestor {}",
                dir.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let (mode, uid, requires_rofs) =
            check_readonly_dir_unix_perms(dir, meta, euid, dir_is_rofs)?;
        Ok(VerifiedReadonlyAncestor::RealDir {
            path: dir.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
            mode,
            uid,
            requires_rofs,
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        let handle = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)?;
        let handle_meta = handle.metadata()?;
        if !handle_meta.is_dir() || is_symlink_or_junction(&handle_meta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked or non-directory store ancestor {}",
                    dir.display()
                ),
            ));
        }
        let (volume, file_index) = lpm_common::atomic_write::file_identity(&handle)?;
        Ok(VerifiedReadonlyAncestor::RealDir {
            path: dir.to_path_buf(),
            volume,
            file_index,
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(VerifiedReadonlyAncestor::RealDir {
            path: dir.to_path_buf(),
        })
    }
}

/// Validate `LPM_HOME` and all intermediate ancestor directories up to `path`
/// without modifying permissions (purely read-only), determining read-only
/// filesystem status per directory via `is_rofs` so a directory on a writable
/// filesystem never inherits ROFS relaxation from a read-only mount elsewhere
/// in the path.
///
/// - Rejects non-normalized path components (`..`, etc.) beneath `LPM_HOME`.
/// - Always refuses world-writable (`0o002`) directories.
/// - Refuses group-writable (`0o020`) and non-root foreign-owned directories
///   on writable filesystems (`!is_rofs(dir)`).
/// - Preserves the explicitly supported single user-owned symlink at `store`
///   or `store/v2` (verifying its single-hop `O_DIRECTORY | O_NOFOLLOW` target
///   via `fstatvfs` on the opened fd without `chmod`ing), while refusing
///   symlinks anywhere else beneath `LPM_HOME`.
fn verify_readonly_store_ancestors_with(
    path: &Path,
    is_rofs: &impl Fn(&Path) -> bool,
    #[cfg(unix)] is_rofs_file: &impl Fn(&std::fs::File, &Path) -> bool,
) -> std::io::Result<Vec<VerifiedReadonlyAncestor>> {
    let Ok(lpm_root) = lpm_common::LpmRoot::from_env() else {
        return Ok(Vec::new());
    };
    verify_readonly_store_ancestors_for_root_with(
        lpm_root.root(),
        path,
        is_rofs,
        #[cfg(unix)]
        is_rofs_file,
    )
}

fn verify_readonly_store_ancestors_for_root_with(
    root_raw: &Path,
    path: &Path,
    is_rofs: &impl Fn(&Path) -> bool,
    #[cfg(unix)] is_rofs_file: &impl Fn(&std::fs::File, &Path) -> bool,
) -> std::io::Result<Vec<VerifiedReadonlyAncestor>> {
    let (base, relative) = if let Ok(rel) = path.strip_prefix(root_raw) {
        (root_raw.to_path_buf(), rel)
    } else if let Ok(canon) = std::fs::canonicalize(root_raw)
        && let Ok(rel) = path.strip_prefix(&canon)
    {
        (canon, rel)
    } else {
        return Ok(Vec::new());
    };

    let mut normal_components = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(seg) => normal_components.push(seg),
            std::path::Component::CurDir => {}
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing non-normalized store tier path {}", path.display()),
                ));
            }
        }
    }
    if normal_components.is_empty() {
        return Ok(Vec::new());
    }

    #[cfg(unix)]
    let euid = lpm_common::current_uid();
    #[cfg(not(unix))]
    let _ = is_rofs;

    let mut verified = Vec::with_capacity(normal_components.len());

    // Validate `base` (`LPM_HOME`), which may be a real directory or a user- or
    // root-owned symlink pointing to a real non-world-writable directory.
    let base_meta = std::fs::symlink_metadata(&base)?;
    #[cfg(unix)]
    if base_meta.file_type().is_symlink() {
        use std::os::unix::fs::MetadataExt as _;
        let link_uid = base_meta.uid();
        let link_parent_requires_rofs = link_uid != euid && link_uid != 0;
        if link_parent_requires_rofs && !base.parent().is_some_and(is_rofs) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked LPM home directory {} owned by another user (uid {link_uid})",
                    base.display()
                ),
            ));
        }
        let raw_target = std::fs::read_link(&base)?;
        let target_meta = std::fs::metadata(&base)?;
        if !target_meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked LPM home directory {} whose target is not a directory",
                    base.display()
                ),
            ));
        }
        let target_rofs = is_rofs(&base);
        let (target_mode, target_uid, target_requires_rofs) =
            check_readonly_dir_unix_perms(&base, &target_meta, euid, target_rofs)?;
        verified.push(VerifiedReadonlyAncestor::Symlink {
            link_path: base.clone(),
            link_dev: base_meta.dev(),
            link_ino: base_meta.ino(),
            link_uid,
            link_parent_requires_rofs,
            raw_target,
            target_path: base.clone(),
            target_dev: target_meta.dev(),
            target_ino: target_meta.ino(),
            target_mode,
            target_uid,
            target_requires_rofs,
            single_hop: false,
        });
    } else {
        let base_rofs = is_rofs(&base);
        verified.push(verify_real_dir_ancestor(
            &base, &base_meta, euid, base_rofs,
        )?);
    }
    #[cfg(not(unix))]
    {
        if is_symlink_or_junction(&base_meta) {
            let target_meta = std::fs::metadata(&base)?;
            if !target_meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlinked LPM home directory {} whose target is not a directory",
                        base.display()
                    ),
                ));
            }
        } else {
            verified.push(verify_real_dir_ancestor(&base, &base_meta)?);
        }
    }

    let mut cur = base;
    #[cfg(unix)]
    let mut first_was_store = false;
    #[cfg(unix)]
    let mut resolved_store_symlink = false;
    let ancestor_count = normal_components.len().saturating_sub(1);
    for (depth, seg) in normal_components
        .into_iter()
        .take(ancestor_count)
        .enumerate()
    {
        #[cfg(not(unix))]
        let _ = depth;
        cur.push(seg);
        #[cfg(unix)]
        let allows_store_symlink = !resolved_store_symlink
            && ((depth == 0 && seg == std::ffi::OsStr::new("store"))
                || (depth == 1 && first_was_store && seg == std::ffi::OsStr::new("v2")));
        #[cfg(unix)]
        if depth == 0 && seg == std::ffi::OsStr::new("store") {
            first_was_store = true;
        }
        let meta = std::fs::symlink_metadata(&cur)?;
        #[cfg(unix)]
        if allows_store_symlink && meta.file_type().is_symlink() {
            use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
            let link_uid = meta.uid();
            let link_parent_requires_rofs = link_uid != euid;
            if link_parent_requires_rofs && !cur.parent().is_some_and(is_rofs) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlinked store directory {} that is not owned by the current user",
                        cur.display()
                    ),
                ));
            }
            let raw_target = std::fs::read_link(&cur)?;
            let joined = if raw_target.is_absolute() {
                raw_target.clone()
            } else {
                cur.parent()
                    .unwrap_or_else(|| Path::new(""))
                    .join(&raw_target)
            };
            let target: PathBuf = joined.components().collect();
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(::libc::O_DIRECTORY | ::libc::O_NOFOLLOW | ::libc::O_CLOEXEC)
                .open(&target)?;
            let target_meta = file.metadata()?;
            let target_rofs = is_rofs_file(&file, &target);
            let (target_mode, target_uid, target_requires_rofs) =
                check_readonly_dir_unix_perms(&target, &target_meta, euid, target_rofs)?;
            verified.push(VerifiedReadonlyAncestor::Symlink {
                link_path: cur.clone(),
                link_dev: meta.dev(),
                link_ino: meta.ino(),
                link_uid,
                link_parent_requires_rofs,
                raw_target,
                target_path: target.clone(),
                target_dev: target_meta.dev(),
                target_ino: target_meta.ino(),
                target_mode,
                target_uid,
                target_requires_rofs,
                single_hop: true,
            });
            cur = target;
            resolved_store_symlink = true;
            continue;
        }
        #[cfg(unix)]
        let cur_rofs = is_rofs(&cur);
        verified.push(verify_real_dir_ancestor(
            &cur,
            &meta,
            #[cfg(unix)]
            euid,
            #[cfg(unix)]
            cur_rofs,
        )?);
    }
    Ok(verified)
}

fn readonly_store_tiers() -> &'static std::sync::RwLock<
    std::collections::HashMap<PathBuf, std::sync::Arc<ReadonlyStoreTierCacheEntry>>,
> {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, RwLock};

    static READONLY: LazyLock<RwLock<HashMap<PathBuf, Arc<ReadonlyStoreTierCacheEntry>>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));
    &READONLY
}

fn hardened_store_tiers()
-> &'static std::sync::RwLock<std::collections::HashMap<PathBuf, StoreTierDirIdentity>> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, RwLock};

    static HARDENED: LazyLock<RwLock<HashMap<PathBuf, StoreTierDirIdentity>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));
    &HARDENED
}

/// [`ensure_store_tier_dir_locked`] memoized per directory identity so hot
/// per-package callers avoid repeating macOS `acl_get_link_np` and
/// `set_permissions` on the same unchanged tier directory. Every hit still
/// verifies via a single `lstat` that the path remains a real owner-only
/// directory with the same `(dev, ino)`, falling back to full hardening if
/// the directory was removed, widened, or replaced.
pub(crate) fn ensure_store_tier_dir_locked_once(path: &Path) -> std::io::Result<()> {
    ensure_store_tier_dir_locked_once_with(path, || ensure_store_tier_dir_locked(path))
}

#[cfg(all(test, unix))]
pub(crate) fn ensure_store_tier_dir_locked_once_for_root(
    lpm_root: Option<&Path>,
    path: &Path,
) -> std::io::Result<()> {
    ensure_store_tier_dir_locked_once_with(path, || {
        ensure_store_tier_dir_locked_for_root(lpm_root, path)
    })
}

fn ensure_store_tier_dir_locked_once_with(
    path: &Path,
    ensure: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::sync::PoisonError;

    let cached_identity = ensured_store_tiers()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(path)
        .copied();
    if let Some(expected) = cached_identity {
        if read_verified_tier_identity(path) == Some(expected) {
            return Ok(());
        }
        invalidate_hardened_store_tier(path);
    }
    ensure()?;
    if let Some(identity) = read_verified_tier_identity(path) {
        ensured_store_tiers()
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_path_buf(), identity);
    }
    Ok(())
}

pub(crate) fn invalidate_hardened_store_tier(path: &Path) {
    use std::sync::PoisonError;

    ensured_store_tiers()
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(path);
    hardened_store_tiers()
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(path);
    readonly_store_tiers()
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(path);
    #[cfg(unix)]
    tightened_store_ancestors()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|(_, cached_path)| cached_path != path && !cached_path.starts_with(path));
}

/// [`harden_store_tier_once`] for read/reuse paths that also tolerate and
/// memoize verified read-only store tiers (on Unix: `0500`/`0555` user-owned,
/// root-owned non-group/world-writable, or `EROFS` mounts; on non-Unix:
/// `ReadOnlyFilesystem` mounts only) without repeating `chmod` calls on every
/// link entry. Validates `LPM_HOME` and intermediate ancestors beneath it,
/// memoizes their identities on cache hits, and rejects world-writable
/// directories, disallowed symlinks, and non-`EROFS` group-writable or
/// foreign-owned writable tiers.
pub(crate) fn harden_store_tier_once_or_readonly(path: &Path) -> std::io::Result<()> {
    use std::sync::PoisonError;

    let cached_hardened = hardened_store_tiers()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(path)
        .copied();
    if let Some(expected) = cached_hardened {
        if read_verified_tier_identity(path) == Some(expected) {
            return Ok(());
        }
        invalidate_hardened_store_tier(path);
    }
    let cached_readonly = readonly_store_tiers()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(path)
        .cloned();
    if let Some(expected) = cached_readonly {
        let tier_still_rofs = expected.tier_is_rofs && path_is_on_readonly_filesystem(path);
        if read_verified_readonly_tier_identity_with(
            path,
            expected.allow_owner_only_writable,
            &|_| tier_still_rofs,
        ) == Some((expected.tier, expected.tier_is_rofs))
            && expected
                .ancestors
                .iter()
                .all(VerifiedReadonlyAncestor::still_matches)
        {
            return Ok(());
        }
        invalidate_hardened_store_tier(path);
    }

    // Preserve already-read-only non-group/world-writable tiers owned by the
    // current user or root (such as `0500` or `0555` from `chmod -R a-w`, or
    // `0555` on a read-only mount) without chmodding them back to `0700`
    // during read-only warm reuse, after validating `LPM_HOME` and all
    // intermediate ancestors with per-directory ROFS detection.
    #[cfg(unix)]
    if let Some((tier, tier_is_rofs)) =
        read_verified_readonly_tier_identity_with(path, false, &path_is_on_readonly_filesystem)
        && (tier.mode & 0o222) == 0
    {
        let ancestors = verify_readonly_store_ancestors_with(
            path,
            &path_is_on_readonly_filesystem,
            &|f, _| file_is_on_readonly_filesystem(f),
        )?;
        readonly_store_tiers()
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                path.to_path_buf(),
                std::sync::Arc::new(ReadonlyStoreTierCacheEntry {
                    tier,
                    tier_is_rofs,
                    allow_owner_only_writable: false,
                    ancestors,
                }),
            );
        return Ok(());
    }

    match harden_store_tier_once(path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let is_rofs_err = error.kind() == std::io::ErrorKind::ReadOnlyFilesystem;
            let is_os_perm_denied = error.kind() == std::io::ErrorKind::PermissionDenied
                && error.raw_os_error().is_some();
            if (is_rofs_err || is_os_perm_denied)
                && let Some((tier, tier_is_rofs)) = read_verified_readonly_tier_identity_with(
                    path,
                    true,
                    &path_is_on_readonly_filesystem,
                )
            {
                let ancestors = verify_readonly_store_ancestors_with(
                    path,
                    &path_is_on_readonly_filesystem,
                    #[cfg(unix)]
                    &|f, _| file_is_on_readonly_filesystem(f),
                )?;
                readonly_store_tiers()
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(
                        path.to_path_buf(),
                        std::sync::Arc::new(ReadonlyStoreTierCacheEntry {
                            tier,
                            tier_is_rofs,
                            allow_owner_only_writable: true,
                            ancestors,
                        }),
                    );
                return Ok(());
            }
            Err(error)
        }
    }
}

/// [`ensure_store_tier_dir_locked`] for an existing tier a reuse reads,
/// memoized by verified directory identity so unchanged tiers skip repeated
/// ACL/chmod work while deleted or replaced tiers are re-checked. A missing
/// tier is left for the writer that creates it.
pub(crate) fn harden_store_tier_once(path: &Path) -> std::io::Result<()> {
    harden_store_tier_once_if_present(path).map(|_| ())
}

pub(crate) fn harden_store_tier_once_if_present(path: &Path) -> std::io::Result<bool> {
    harden_store_tier_once_if_present_with(path, || ensure_store_tier_dir_locked(path))
}

#[cfg(all(test, unix))]
pub(crate) fn harden_store_tier_once_if_present_for_root(
    lpm_root: Option<&Path>,
    path: &Path,
) -> std::io::Result<bool> {
    harden_store_tier_once_if_present_with(path, || {
        ensure_store_tier_dir_locked_for_root(lpm_root, path)
    })
}

fn harden_store_tier_once_if_present_with(
    path: &Path,
    ensure: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<bool> {
    use std::sync::PoisonError;

    let cached_identity = hardened_store_tiers()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(path)
        .copied();
    if let Some(expected) = cached_identity {
        if read_verified_tier_identity(path) == Some(expected) {
            return Ok(true);
        }
        invalidate_hardened_store_tier(path);
    }
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        _ => {}
    }
    ensure()?;
    if let Some(identity) = read_verified_tier_identity(path) {
        hardened_store_tiers()
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_path_buf(), identity);
    }
    Ok(true)
}

/// Drops the access list entries the store directory at `path` took from
/// the directory above it, which grant access its mode doesn't, and pass on
/// to everything extracted inside.
#[cfg(target_os = "macos")]
fn drop_inherited_access(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    if !lpm_common::macos_acl::has_extended_acl_at(path)? {
        return Ok(());
    }
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(::libc::O_DIRECTORY | ::libc::O_NOFOLLOW | ::libc::O_CLOEXEC)
        .open(path)?;
    lpm_common::macos_acl::drop_extended_acl(&directory)
}

/// Recursively copy `src/` to `dst/`. Used by the v1 → v2 cache-hit
/// translation. `std::fs::copy` invokes the kernel's
/// `copy_file_range(2)` on Linux (CoW reflink on Btrfs/XFS) and
/// `fcopyfile(2)` on macOS, so the copy is essentially free on
/// reflink-capable filesystems and bounded by a single tar-extract's
/// IO cost otherwise. We don't reach for `clonefile()` directly — the
/// translation runs once per package per machine, never on the hot
/// install path.
pub(crate) fn copy_dir_recursively(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let entry_src = entry.path();
        let entry_dst = dst.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_dir_recursively(&entry_src, &entry_dst)?;
        } else if ft.is_symlink() {
            // Refuse to migrate symlinks from a v1 store entry into the
            // v2 object dir. The v1 extractor's `is_file()` filter
            // already prevents symlinks from being written into store
            // entries under normal operation, so a symlink here is
            // either (a) a manually-planted artefact by a local attacker
            // or (b) a regression in the v1 extractor's filter. Both
            // cases would faithfully reproduce the symlink target into
            // every link entry that consumed the migrated object —
            // i.e. a `/etc/passwd` symlink becomes readable through
            // every consuming project's node_modules. Skip with a
            // tracing::warn so the migration completes for the
            // surrounding files but the unsafe link is dropped.
            tracing::warn!(
                src = %entry_src.display(),
                "v1→virtual-store copy: skipping symlink (refused — v1 store entries should not contain symlinks)",
            );
        } else if ft.is_file() {
            std::fs::copy(&entry_src, &entry_dst)?;
        }
        // Block / char / fifo entries inside an extracted npm
        // package would be malformed input — silently skip.
    }
    Ok(())
}

// Centralized symlink helper so v2 inherits the linker's Windows
// `mklink /J` junction fallback automatically — a hand-written
// `symlink_dir`-only path would regress Windows users without
// Developer Mode.
pub(crate) use lpm_common::symlink::create_dir_symlink_or_junction as create_dir_symlink;
pub(crate) use lpm_common::symlink::create_symlink as create_fs_symlink;

/// Materialize `src/` into `dst/` using independent bytes.
///
/// macOS gets `clonefile()` for whole-directory copy-on-write. Other
/// platforms use file copies, which lets Linux choose copy_file_range or
/// filesystem reflinks without sharing hardlink inodes between the object
/// store and executable link entries.
pub(crate) fn materialize_into(src: &Path, dst: &Path) -> Result<(), LpmError> {
    let allow_source_symlinks = has_local_source_sentinel(src);
    materialize_into_inner(src, src, dst, allow_source_symlinks)
}

/// Ensure every regular file copied out of an immutable (possibly read-only)
/// store object has owner-write permission (`0o200`) on Unix so lifecycle
/// scripts and patch edits do not fail with `EACCES`.
pub fn ensure_tree_regular_files_owner_writable(root: &Path) -> Result<(), LpmError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fn walk(dir: &Path) -> std::io::Result<()> {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let ft = entry.file_type()?;
                let path = entry.path();
                if ft.is_dir() {
                    walk(&path)?;
                } else if ft.is_file() {
                    let mode = entry.metadata()?.permissions().mode() & 0o7777;
                    if (mode & 0o200) == 0 {
                        std::fs::set_permissions(
                            &path,
                            std::fs::Permissions::from_mode(mode | 0o200),
                        )?;
                    }
                }
            }
            Ok(())
        }

        walk(root).map_err(|error| {
            LpmError::Store(format!(
                "failed to ensure owner-write permissions under {}: {error}",
                root.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}

#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "link_materialize",
    skip_all
)]
pub(crate) fn materialize_into_with_integrity(
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    warm_source: bool,
    allow_parallel_files: bool,
) -> Result<Option<TreeMetadataDigests>, LpmError> {
    #[cfg(target_os = "macos")]
    {
        let _ = (warm_source, allow_parallel_files);
        if try_clonefile(src, dst) {
            remove_materialized_object_sidecars(dst)?;
            return Ok(None);
        }
    }
    materialize_into_portable_with_integrity_inner(
        src,
        dst,
        allow_source_symlinks,
        warm_source,
        allow_parallel_files,
    )
    .map(Some)
}

fn materialize_into_portable_with_integrity_inner(
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    warm_source: bool,
    allow_parallel_files: bool,
) -> Result<TreeMetadataDigests, LpmError> {
    #[cfg(target_os = "linux")]
    {
        materialize_tree_linux_with_integrity(
            src,
            dst,
            allow_source_symlinks,
            warm_source,
            allow_parallel_files,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        if allow_parallel_files {
            return materialize_tree_parallel_with_integrity(
                src,
                dst,
                allow_source_symlinks,
                warm_source,
            );
        }
        let mut metadata = TreeMetadataBuilder::new();
        materialize_into_inner_impl(
            src,
            src,
            dst,
            dst,
            allow_source_symlinks,
            false,
            warm_source,
            false,
            Some(&mut metadata),
        )?;
        Ok(metadata.finish())
    }
}

enum MaterializeWalkEvent {
    DirEnter(PathBuf),
    DirExit(PathBuf),
    File(usize),
    Symlink { src: PathBuf, dst: PathBuf },
}

#[cfg(target_os = "linux")]
struct LinuxMaterializeFile {
    dir_id: usize,
    name: std::ffi::CString,
}

#[cfg(target_os = "linux")]
fn collect_materialize_tree_plan_linux(
    root: &Path,
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    dirs: &mut Vec<(PathBuf, PathBuf)>,
    files: &mut Vec<LinuxMaterializeFile>,
    events: &mut Vec<MaterializeWalkEvent>,
) -> Result<(), LpmError> {
    use std::os::unix::ffi::OsStrExt;

    std::fs::create_dir_all(dst).map_err(|e| {
        LpmError::Store(format!(
            "failed to create virtual-store link package dir at {}: {e}",
            dst.display()
        ))
    })?;

    let mut entries = Vec::new();
    for entry in std::fs::read_dir(src).map_err(|e| {
        LpmError::Store(format!(
            "failed to read virtual-store source object dir {}: {e}",
            src.display()
        ))
    })? {
        let entry = entry.map_err(|e| {
            LpmError::Store(format!("failed to enumerate virtual-store source dir: {e}"))
        })?;
        let file_type = entry.file_type().map_err(|e| {
            LpmError::Store(format!(
                "failed to stat virtual-store source entry {}: {e}",
                entry.path().display()
            ))
        })?;
        entries.push((entry.file_name(), file_type));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    let mut dir_id: Option<usize> = None;
    for (name, file_type) in entries {
        if is_object_metadata_sidecar_name(root, src, &name) {
            continue;
        }
        if file_type.is_dir() {
            let src_path = src.join(&name);
            let dst_path = dst.join(&name);
            events.push(MaterializeWalkEvent::DirEnter(dst_path.clone()));
            collect_materialize_tree_plan_linux(
                root,
                &src_path,
                &dst_path,
                allow_source_symlinks,
                dirs,
                files,
                events,
            )?;
            events.push(MaterializeWalkEvent::DirExit(dst_path));
        } else if file_type.is_symlink() {
            let src_path = src.join(&name);
            if !allow_source_symlinks {
                let target = std::fs::read_link(&src_path).unwrap_or_default();
                return Err(LpmError::Store(format!(
                    "refusing virtual-store symlink entry {} → {}; symlinks must not appear under objects/",
                    src_path.display(),
                    target.display(),
                )));
            }
            let dst_path = dst.join(&name);
            events.push(MaterializeWalkEvent::Symlink {
                src: src_path,
                dst: dst_path,
            });
        } else if file_type.is_file() {
            let c_name = std::ffi::CString::new(name.as_bytes()).map_err(|e| {
                LpmError::Store(format!(
                    "invalid filename in virtual-store source dir {}: {e}",
                    src.display()
                ))
            })?;
            let id = *dir_id.get_or_insert_with(|| {
                let id = dirs.len();
                dirs.push((src.to_path_buf(), dst.to_path_buf()));
                id
            });
            let slot = files.len();
            files.push(LinuxMaterializeFile {
                dir_id: id,
                name: c_name,
            });
            events.push(MaterializeWalkEvent::File(slot));
        } else {
            return Err(LpmError::Store(format!(
                "refusing non-regular virtual-store source entry {}",
                src.join(&name).display()
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn copy_linux_planned_file(
    dirs: &[(PathBuf, PathBuf)],
    file: &LinuxMaterializeFile,
    warm_source: bool,
    known_dst_dev: Option<u64>,
    cached_dir: &mut Option<(usize, std::os::fd::OwnedFd, std::os::fd::OwnedFd)>,
) -> Result<Option<std::fs::Metadata>, LpmError> {
    use std::ffi::OsStr;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let (src_dir, dst_dir) = &dirs[file.dir_id];
    let needs_open = cached_dir
        .as_ref()
        .is_none_or(|(cached_id, _, _)| *cached_id != file.dir_id);
    if needs_open {
        // Close previous pair first so each worker holds at most two directory fds.
        *cached_dir = None;
        if let (Ok(src_fd), Ok(dst_fd)) = (
            linux_copy::open_dir_fd(src_dir),
            linux_copy::open_dir_fd(dst_dir),
        ) {
            *cached_dir = Some((file.dir_id, src_fd, dst_fd));
        }
    }
    if let Some((_, src_fd, dst_fd)) = cached_dir.as_ref() {
        return linux_copy::copy_file_at_with_metadata(
            src_fd.as_raw_fd(),
            dst_fd.as_raw_fd(),
            &file.name,
            src_dir,
            dst_dir,
            warm_source,
            known_dst_dev,
        );
    }
    let os_name = OsStr::from_bytes(file.name.as_bytes());
    linux_copy::copy_file_with_metadata_and_dst_dev(
        &src_dir.join(os_name),
        &dst_dir.join(os_name),
        warm_source,
        known_dst_dev,
    )
}

#[cfg(target_os = "linux")]
fn materialize_regular_files_parallel_linux(
    dirs: &[(PathBuf, PathBuf)],
    files: &[LinuxMaterializeFile],
    warm_source: bool,
    known_dst_dev: Option<u64>,
    workers: usize,
) -> Result<Vec<Option<std::fs::Metadata>>, LpmError> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let global_helper_cap = lpm_common::resources::effective_cpu_count().clamp(2, 8);
    let desired_helpers = workers.min(files.len()).saturating_sub(1);
    let chunk_size = (files.len() / (workers.max(1) * 4)).clamp(1, 16);
    let next_index = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);

    let run_worker = || -> MaterializeWorkerResult {
        let mut local = Vec::new();
        let mut cached_dir: Option<(usize, std::os::fd::OwnedFd, std::os::fd::OwnedFd)> = None;
        while !failed.load(Ordering::Relaxed) {
            let start = next_index.fetch_add(chunk_size, Ordering::Relaxed);
            if start >= files.len() {
                break;
            }
            let end = (start + chunk_size).min(files.len());
            for (idx, file) in files[start..end].iter().enumerate() {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                match copy_linux_planned_file(
                    dirs,
                    file,
                    warm_source,
                    known_dst_dev,
                    &mut cached_dir,
                ) {
                    Ok(meta) => local.push((start + idx, meta)),
                    Err(error) => {
                        failed.store(true, Ordering::Relaxed);
                        return Err(error);
                    }
                }
            }
        }
        Ok(local)
    };

    let worker_outputs: Vec<MaterializeWorkerResult> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(desired_helpers);
        for _ in 0..desired_helpers {
            let Some(slot) = MaterializeHelperSlot::try_acquire(global_helper_cap) else {
                break;
            };
            match spawn_materialize_helper(scope, move || {
                let _slot = slot;
                run_worker()
            }) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let local_result = run_worker();
        let mut outputs = Vec::with_capacity(handles.len() + 1);
        outputs.push(local_result);
        for handle in handles {
            outputs.push(match handle.join() {
                Ok(res) => res,
                Err(_) => Err(LpmError::Store(
                    "virtual-store parallel file materialization panicked".into(),
                )),
            });
        }
        outputs
    });

    let mut results: Vec<Option<std::fs::Metadata>> = vec![None; files.len()];
    for output in worker_outputs {
        for (idx, meta) in output? {
            results[idx] = meta;
        }
    }
    Ok(results)
}

#[cfg(target_os = "linux")]
fn materialize_tree_linux_with_integrity(
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    warm_source: bool,
    allow_parallel_files: bool,
) -> Result<TreeMetadataDigests, LpmError> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut events = Vec::new();
    collect_materialize_tree_plan_linux(
        src,
        src,
        dst,
        allow_source_symlinks,
        &mut dirs,
        &mut files,
        &mut events,
    )?;

    // All directories created under `dst` share its filesystem device on
    // non-overlayfs local volumes, so querying `dst_dev` once eliminates a
    // pre-copy `fstat` on every file. OverlayFS uses a separate anonymous
    // `st_dev` for directories vs upperdir files, so skip caching there.
    let known_dst_dev = (linux_copy::statfs_type_cached(dst)
        != Some(linux_copy::OVERLAYFS_SUPER_MAGIC))
    .then(|| std::fs::metadata(dst).ok().map(|meta| meta.dev()))
    .flatten();
    let workers = if allow_parallel_files && files.len() >= PARALLEL_MATERIALIZE_FILES_MIN {
        lpm_common::resources::effective_cpu_count().clamp(1, PARALLEL_MATERIALIZE_MAX_WORKERS)
    } else {
        1
    };
    let file_metas = if workers > 1 {
        materialize_regular_files_parallel_linux(
            &dirs,
            &files,
            warm_source,
            known_dst_dev,
            workers,
        )?
    } else {
        let mut metas = Vec::with_capacity(files.len());
        let mut cached_dir: Option<(usize, std::os::fd::OwnedFd, std::os::fd::OwnedFd)> = None;
        for file in &files {
            metas.push(copy_linux_planned_file(
                &dirs,
                file,
                warm_source,
                known_dst_dev,
                &mut cached_dir,
            )?);
        }
        metas
    };

    let mut metadata = TreeMetadataBuilder::new();
    let mut dir_stack: Vec<usize> = Vec::new();
    let mut dst_path_scratch = PathBuf::with_capacity(dst.as_os_str().len().saturating_add(128));
    for event in events {
        match event {
            MaterializeWalkEvent::DirEnter(dst_path) => {
                let record = metadata.reserve(dst, &dst_path, TreeMetadataKind::Directory)?;
                dir_stack.push(record);
            }
            MaterializeWalkEvent::DirExit(dst_path) => {
                let record = dir_stack.pop().ok_or_else(|| {
                    LpmError::Store("unbalanced directory walk stack during materialization".into())
                })?;
                metadata.refresh(record, &dst_path, Vec::new())?;
            }
            MaterializeWalkEvent::File(slot) => {
                let file = &files[slot];
                dst_path_scratch.clear();
                dst_path_scratch.push(&dirs[file.dir_id].1);
                dst_path_scratch.push(OsStr::from_bytes(file.name.as_bytes()));
                if let Some(dst_meta) = &file_metas[slot] {
                    metadata.record_with_metadata(
                        dst,
                        &dst_path_scratch,
                        TreeMetadataKind::File,
                        dst_meta,
                        Vec::new(),
                    )?;
                } else {
                    metadata.record(dst, &dst_path_scratch, TreeMetadataKind::File, Vec::new())?;
                }
            }
            MaterializeWalkEvent::Symlink {
                src: src_path,
                dst: dst_path,
            } => {
                materialize_symlink_entry(
                    &src_path,
                    &dst_path,
                    dst,
                    allow_source_symlinks,
                    Some(&mut metadata),
                )?;
            }
        }
    }
    Ok(metadata.finish())
}

#[cfg(not(target_os = "linux"))]
fn collect_materialize_tree_plan(
    root: &Path,
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    files: &mut Vec<(PathBuf, PathBuf, Option<u64>)>,
    events: &mut Vec<MaterializeWalkEvent>,
) -> Result<(), LpmError> {
    std::fs::create_dir_all(dst).map_err(|e| {
        LpmError::Store(format!(
            "failed to create virtual-store link package dir at {}: {e}",
            dst.display()
        ))
    })?;

    let mut entries = Vec::new();
    for entry in std::fs::read_dir(src).map_err(|e| {
        LpmError::Store(format!(
            "failed to read virtual-store source object dir {}: {e}",
            src.display()
        ))
    })? {
        let entry = entry.map_err(|e| {
            LpmError::Store(format!("failed to enumerate virtual-store source dir: {e}"))
        })?;
        let file_type = entry.file_type().map_err(|e| {
            LpmError::Store(format!(
                "failed to stat virtual-store source entry {}: {e}",
                entry.path().display()
            ))
        })?;
        #[cfg(windows)]
        let known_len = if file_type.is_file() {
            entry.metadata().ok().map(|meta| meta.len())
        } else {
            None
        };
        #[cfg(not(windows))]
        let known_len = None;
        entries.push((entry.file_name(), file_type, known_len));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    for (name, file_type, known_len) in entries {
        if is_object_metadata_sidecar_name(root, src, &name) {
            continue;
        }
        let src_path = src.join(&name);
        let dst_path = dst.join(&name);
        if file_type.is_dir() {
            events.push(MaterializeWalkEvent::DirEnter(dst_path.clone()));
            collect_materialize_tree_plan(
                root,
                &src_path,
                &dst_path,
                allow_source_symlinks,
                files,
                events,
            )?;
            events.push(MaterializeWalkEvent::DirExit(dst_path));
        } else if file_type.is_symlink() {
            if !allow_source_symlinks {
                let target = std::fs::read_link(&src_path).unwrap_or_default();
                return Err(LpmError::Store(format!(
                    "refusing virtual-store symlink entry {} → {}; symlinks must not appear under objects/",
                    src_path.display(),
                    target.display(),
                )));
            }
            events.push(MaterializeWalkEvent::Symlink {
                src: src_path,
                dst: dst_path,
            });
        } else {
            let slot = files.len();
            files.push((src_path, dst_path, known_len));
            events.push(MaterializeWalkEvent::File(slot));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn materialize_tree_parallel_with_integrity(
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    warm_source: bool,
) -> Result<TreeMetadataDigests, LpmError> {
    let mut files = Vec::new();
    let mut events = Vec::new();
    collect_materialize_tree_plan(
        src,
        src,
        dst,
        allow_source_symlinks,
        &mut files,
        &mut events,
    )?;

    #[cfg(windows)]
    let refs_support = windows_copy::pair_refs_support(src, dst);
    #[cfg(not(windows))]
    let refs_support: Option<Option<u64>> = None;

    let workers = if files.len() >= PARALLEL_MATERIALIZE_FILES_MIN {
        lpm_common::resources::effective_cpu_count().clamp(1, PARALLEL_MATERIALIZE_MAX_WORKERS)
    } else {
        1
    };
    let file_metas = if workers > 1 {
        materialize_regular_files_parallel(&files, warm_source, refs_support, workers)?
    } else {
        let mut metas = Vec::with_capacity(files.len());
        for (src_path, dst_path, known_len) in &files {
            metas.push(materialize_regular_file(
                src_path,
                dst_path,
                warm_source,
                *known_len,
                refs_support,
            )?);
        }
        metas
    };

    let mut metadata = TreeMetadataBuilder::new();
    let mut dir_stack: Vec<usize> = Vec::new();
    for event in events {
        match event {
            MaterializeWalkEvent::DirEnter(dst_path) => {
                let record = metadata.reserve(dst, &dst_path, TreeMetadataKind::Directory)?;
                dir_stack.push(record);
            }
            MaterializeWalkEvent::DirExit(dst_path) => {
                let record = dir_stack.pop().ok_or_else(|| {
                    LpmError::Store("unbalanced directory walk stack during materialization".into())
                })?;
                metadata.refresh(record, &dst_path, Vec::new())?;
            }
            MaterializeWalkEvent::File(slot) => {
                let (_, dst_path, _) = &files[slot];
                if let Some(dst_meta) = &file_metas[slot] {
                    metadata.record_with_metadata(
                        dst,
                        dst_path,
                        TreeMetadataKind::File,
                        dst_meta,
                        Vec::new(),
                    )?;
                } else {
                    metadata.record(dst, dst_path, TreeMetadataKind::File, Vec::new())?;
                }
            }
            MaterializeWalkEvent::Symlink {
                src: src_path,
                dst: dst_path,
            } => {
                materialize_symlink_entry(
                    &src_path,
                    &dst_path,
                    dst,
                    allow_source_symlinks,
                    Some(&mut metadata),
                )?;
            }
        }
    }
    Ok(metadata.finish())
}

#[cfg(test)]
pub(crate) fn materialize_into_portable_with_integrity(
    src: &Path,
    dst: &Path,
) -> Result<String, LpmError> {
    materialize_into_portable_with_integrity_inner(
        src,
        dst,
        has_local_source_sentinel(src),
        false,
        false,
    )
    .map(|digests| digests.metadata)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn materialize_into_portable_with_integrity_warm(
    src: &Path,
    dst: &Path,
) -> Result<String, LpmError> {
    materialize_into_portable_with_integrity_inner(
        src,
        dst,
        has_local_source_sentinel(src),
        true,
        false,
    )
    .map(|digests| digests.metadata)
}

#[cfg(all(test, unix))]
pub(crate) fn materialize_into_portable_with_integrity_and_symlink_policy(
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
) -> Result<String, LpmError> {
    materialize_into_portable_with_integrity_inner(src, dst, allow_source_symlinks, false, false)
        .map(|digests| digests.metadata)
}

pub(crate) fn materialize_into_inner(
    root: &Path,
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
) -> Result<(), LpmError> {
    materialize_into_inner_impl(
        root,
        src,
        dst,
        dst,
        allow_source_symlinks,
        true,
        true,
        false,
        None,
    )
}

const PARALLEL_MATERIALIZE_FILES_MIN: usize = 64;
const PARALLEL_MATERIALIZE_MAX_WORKERS: usize = 6;

#[allow(clippy::too_many_arguments)]
fn materialize_into_inner_impl(
    root: &Path,
    src: &Path,
    dst: &Path,
    destination_root: &Path,
    allow_source_symlinks: bool,
    allow_clonefile: bool,
    warm_source: bool,
    allow_parallel_files: bool,
    mut tree_metadata: Option<&mut TreeMetadataBuilder>,
) -> Result<(), LpmError> {
    #[cfg(target_os = "macos")]
    {
        if allow_clonefile && try_clonefile(src, dst) {
            remove_materialized_object_sidecars(dst)?;
            return Ok(());
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = allow_clonefile;

    std::fs::create_dir_all(dst).map_err(|e| {
        LpmError::Store(format!(
            "failed to create virtual-store link package dir at {}: {e}",
            dst.display()
        ))
    })?;

    let mut entries = Vec::new();
    for entry in std::fs::read_dir(src).map_err(|e| {
        LpmError::Store(format!(
            "failed to read virtual-store source object dir {}: {e}",
            src.display()
        ))
    })? {
        let entry = entry.map_err(|e| {
            LpmError::Store(format!("failed to enumerate virtual-store source dir: {e}"))
        })?;
        // The listing reports entry types on the file systems stores live
        // on; `file_type` stats only where it doesn't.
        let file_type = entry.file_type().map_err(|e| {
            LpmError::Store(format!(
                "failed to stat virtual-store source entry {}: {e}",
                entry.path().display()
            ))
        })?;
        #[cfg(windows)]
        let known_len = if file_type.is_file() {
            entry.metadata().ok().map(|meta| meta.len())
        } else {
            None
        };
        #[cfg(not(windows))]
        let known_len = None;
        entries.push((entry.file_name(), file_type, known_len));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    #[cfg(windows)]
    let refs_support = windows_copy::pair_refs_support(src, dst);
    #[cfg(not(windows))]
    let refs_support: Option<Option<u64>> = None;

    let regular_file_count = if allow_parallel_files {
        entries
            .iter()
            .filter(|(name, ft, _)| {
                ft.is_file() && !is_object_metadata_sidecar_name(root, src, name)
            })
            .count()
    } else {
        0
    };
    let parallel_workers = if regular_file_count >= PARALLEL_MATERIALIZE_FILES_MIN {
        lpm_common::resources::effective_cpu_count().clamp(1, PARALLEL_MATERIALIZE_MAX_WORKERS)
    } else {
        1
    };

    if parallel_workers > 1 {
        let mut regular_files = Vec::with_capacity(regular_file_count);
        let mut regular_slots = Vec::with_capacity(entries.len());
        for (idx, (name, file_type, known_len)) in entries.iter().enumerate() {
            if is_object_metadata_sidecar_name(root, src, name) {
                regular_slots.push(None);
                continue;
            }
            if file_type.is_file() {
                let slot = regular_files.len();
                regular_files.push((src.join(name), dst.join(name), *known_len));
                regular_slots.push(Some(slot));
            } else if !file_type.is_dir() && !file_type.is_symlink() {
                return Err(LpmError::Store(format!(
                    "refusing non-regular virtual-store source entry {}",
                    src.join(name).display()
                )));
            } else {
                regular_slots.push(None);
            }
            let _ = idx;
        }
        let parallel_results = materialize_regular_files_parallel(
            &regular_files,
            warm_source,
            refs_support,
            parallel_workers,
        )?;
        for ((name, file_type, _), regular_slot) in entries.into_iter().zip(regular_slots) {
            if is_object_metadata_sidecar_name(root, src, &name) {
                continue;
            }
            if let Some(slot) = regular_slot {
                let (_, dst_path, _) = &regular_files[slot];
                if let Some(metadata) = tree_metadata.as_deref_mut() {
                    if let Some(dst_meta) = &parallel_results[slot] {
                        metadata.record_with_metadata(
                            destination_root,
                            dst_path,
                            TreeMetadataKind::File,
                            dst_meta,
                            Vec::new(),
                        )?;
                    } else {
                        metadata.record(
                            destination_root,
                            dst_path,
                            TreeMetadataKind::File,
                            Vec::new(),
                        )?;
                    }
                }
                continue;
            }
            let src_path = src.join(&name);
            let dst_path = dst.join(&name);
            if file_type.is_dir() {
                let record = tree_metadata
                    .as_deref_mut()
                    .map(|metadata| {
                        metadata.reserve(destination_root, &dst_path, TreeMetadataKind::Directory)
                    })
                    .transpose()?;
                materialize_into_inner_impl(
                    root,
                    &src_path,
                    &dst_path,
                    destination_root,
                    allow_source_symlinks,
                    allow_clonefile,
                    warm_source,
                    allow_parallel_files,
                    tree_metadata.as_deref_mut(),
                )?;
                if let (Some(metadata), Some(record)) = (tree_metadata.as_deref_mut(), record) {
                    metadata.refresh(record, &dst_path, Vec::new())?;
                }
            } else if file_type.is_symlink() {
                materialize_symlink_entry(
                    &src_path,
                    &dst_path,
                    destination_root,
                    allow_source_symlinks,
                    tree_metadata.as_deref_mut(),
                )?;
            }
        }
        return Ok(());
    }

    for (name, file_type, known_len) in entries {
        let src_path = src.join(&name);
        if is_object_metadata_sidecar(root, &src_path) {
            continue;
        }
        let dst_path = dst.join(&name);

        if file_type.is_dir() {
            let record = tree_metadata
                .as_deref_mut()
                .map(|metadata| {
                    metadata.reserve(destination_root, &dst_path, TreeMetadataKind::Directory)
                })
                .transpose()?;
            materialize_into_inner_impl(
                root,
                &src_path,
                &dst_path,
                destination_root,
                allow_source_symlinks,
                allow_clonefile,
                warm_source,
                allow_parallel_files,
                tree_metadata.as_deref_mut(),
            )?;
            if let (Some(metadata), Some(record)) = (tree_metadata.as_deref_mut(), record) {
                metadata.refresh(record, &dst_path, Vec::new())?;
            }
        } else if file_type.is_symlink() {
            materialize_symlink_entry(
                &src_path,
                &dst_path,
                destination_root,
                allow_source_symlinks,
                tree_metadata.as_deref_mut(),
            )?;
        } else if file_type.is_file() {
            let file_metadata = materialize_regular_file(
                &src_path,
                &dst_path,
                warm_source,
                known_len,
                refs_support,
            )?;
            if let Some(metadata) = tree_metadata.as_deref_mut() {
                if let Some(dst_meta) = file_metadata {
                    metadata.record_with_metadata(
                        destination_root,
                        &dst_path,
                        TreeMetadataKind::File,
                        &dst_meta,
                        Vec::new(),
                    )?;
                } else {
                    // Stat by path once the copy is closed: NFS and some FUSE
                    // mounts settle mtime at close, after any handle stat.
                    metadata.record(
                        destination_root,
                        &dst_path,
                        TreeMetadataKind::File,
                        Vec::new(),
                    )?;
                }
            }
        } else {
            return Err(LpmError::Store(format!(
                "refusing non-regular virtual-store source entry {}",
                src_path.display()
            )));
        }
    }

    Ok(())
}

fn materialize_symlink_entry(
    src_path: &Path,
    dst_path: &Path,
    destination_root: &Path,
    allow_source_symlinks: bool,
    tree_metadata: Option<&mut TreeMetadataBuilder>,
) -> Result<(), LpmError> {
    if !allow_source_symlinks {
        let target = std::fs::read_link(src_path).unwrap_or_default();
        return Err(LpmError::Store(format!(
            "refusing virtual-store symlink entry {} → {}; symlinks must not appear under objects/",
            src_path.display(),
            target.display(),
        )));
    }
    let target = std::fs::read_link(src_path).map_err(|e| {
        LpmError::Store(format!(
            "failed to read virtual-store local-source symlink {}: {e}",
            src_path.display()
        ))
    })?;
    create_fs_symlink(&target, dst_path).map_err(|e| {
        LpmError::Store(format!(
            "failed to recreate virtual-store local-source symlink {} → {}: {e}",
            dst_path.display(),
            target.display()
        ))
    })?;
    if let Some(metadata) = tree_metadata {
        metadata.record(
            destination_root,
            dst_path,
            TreeMetadataKind::Symlink,
            os_str_bytes(target.as_os_str()),
        )?;
    }
    Ok(())
}

static ACTIVE_MATERIALIZE_HELPERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct MaterializeHelperSlot;

impl MaterializeHelperSlot {
    fn try_acquire(cap: usize) -> Option<Self> {
        use std::sync::atomic::Ordering;

        ACTIVE_MATERIALIZE_HELPERS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < cap).then_some(active + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for MaterializeHelperSlot {
    fn drop(&mut self) {
        ACTIVE_MATERIALIZE_HELPERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(test)]
thread_local! {
    static FORCE_MATERIALIZE_SPAWN_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

type MaterializeWorkerResult = Result<Vec<(usize, Option<std::fs::Metadata>)>, LpmError>;

fn spawn_materialize_helper<'scope, 'env, F>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    f: F,
) -> std::io::Result<std::thread::ScopedJoinHandle<'scope, MaterializeWorkerResult>>
where
    F: FnOnce() -> MaterializeWorkerResult + Send + 'scope,
{
    #[cfg(test)]
    if FORCE_MATERIALIZE_SPAWN_FAILURE.with(std::cell::Cell::get) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "injected materialize worker spawn failure",
        ));
    }
    std::thread::Builder::new().spawn_scoped(scope, f)
}

fn materialize_regular_files_parallel(
    files: &[(PathBuf, PathBuf, Option<u64>)],
    warm_source: bool,
    refs_support: Option<Option<u64>>,
    workers: usize,
) -> Result<Vec<Option<std::fs::Metadata>>, LpmError> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let global_helper_cap = lpm_common::resources::effective_cpu_count().clamp(2, 8);
    let desired_helpers = workers.min(files.len()).saturating_sub(1);
    let chunk_size = (files.len() / (workers.max(1) * 4)).clamp(1, 16);
    let next_index = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);

    let run_worker = || -> MaterializeWorkerResult {
        let mut local = Vec::new();
        while !failed.load(Ordering::Relaxed) {
            let start = next_index.fetch_add(chunk_size, Ordering::Relaxed);
            if start >= files.len() {
                break;
            }
            let end = (start + chunk_size).min(files.len());
            for (offset, (src_path, dst_path, known_len)) in files[start..end].iter().enumerate() {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                match materialize_regular_file(
                    src_path,
                    dst_path,
                    warm_source,
                    *known_len,
                    refs_support,
                ) {
                    Ok(meta) => local.push((start + offset, meta)),
                    Err(error) => {
                        failed.store(true, Ordering::Relaxed);
                        return Err(error);
                    }
                }
            }
        }
        Ok(local)
    };

    let worker_outputs: Vec<MaterializeWorkerResult> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(desired_helpers);
        for _ in 0..desired_helpers {
            let Some(slot) = MaterializeHelperSlot::try_acquire(global_helper_cap) else {
                break;
            };
            match spawn_materialize_helper(scope, move || {
                let _slot = slot;
                run_worker()
            }) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let local_result = run_worker();
        let mut outputs = Vec::with_capacity(handles.len() + 1);
        outputs.push(local_result);
        for handle in handles {
            outputs.push(match handle.join() {
                Ok(res) => res,
                Err(_) => Err(LpmError::Store(
                    "virtual-store parallel file materialization panicked".into(),
                )),
            });
        }
        outputs
    });

    let mut results: Vec<Option<std::fs::Metadata>> = vec![None; files.len()];
    for output in worker_outputs {
        for (idx, meta) in output? {
            results[idx] = meta;
        }
    }
    Ok(results)
}

fn materialize_regular_file(
    src: &Path,
    dst: &Path,
    warm_source: bool,
    known_len: Option<u64>,
    refs_support: Option<Option<u64>>,
) -> Result<Option<std::fs::Metadata>, LpmError> {
    #[cfg(target_os = "linux")]
    {
        let _ = (known_len, refs_support);
        linux_copy::copy_file_with_metadata(src, dst, warm_source)
    }
    #[cfg(windows)]
    {
        windows_copy::copy_file_with_metadata(src, dst, warm_source, known_len, refs_support)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (warm_source, known_len, refs_support);
        std::fs::copy(src, dst).map_err(|copy_err| {
            LpmError::Store(format!(
                "failed to copy virtual-store source file {} → {}: {copy_err}",
                src.display(),
                dst.display()
            ))
        })?;
        Ok(None)
    }
}

/// Windows file materialization:
/// - On ReFS volumes (including Windows 11 Dev Drive), uses zero-copy
///   `FSCTL_DUPLICATE_EXTENTS_TO_FILE` block cloning for files `>= 64 KiB`
///   (cold) or `>= 4 KiB` (warm), preserving sparse flags and integrity stream
///   metadata, with automatic fallback to `CopyFileExW` on any refusal.
/// - On NTFS and other volumes, copies small files (`<= 64 KiB`) through a
///   thread-local buffer and skips directly to `CopyFileExW` (`std::fs::copy`)
///   for larger files when `known_len` from `FindNextFileW` already exceeds
///   64 KiB.
#[cfg(windows)]
pub(crate) mod windows_copy {
    use lpm_common::LpmError;
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::windows::io::AsRawHandle as _;
    use std::path::Path;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_SPARSE_FILE, FILE_END_OF_FILE_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileEndOfFileInfo, GetVolumeInformationByHandleW, GetVolumePathNameW,
        SetFileInformationByHandle,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE, FSCTL_GET_INTEGRITY_INFORMATION,
        FSCTL_GET_INTEGRITY_INFORMATION_BUFFER, FSCTL_SET_INTEGRITY_INFORMATION,
        FSCTL_SET_INTEGRITY_INFORMATION_BUFFER, FSCTL_SET_SPARSE,
    };
    use windows_sys::Win32::System::SystemServices::{
        FILE_PERSISTENT_ACLS, FILE_SUPPORTS_BLOCK_REFCOUNTING, FILE_SUPPORTS_HARD_LINKS,
    };

    const WINDOWS_SMALL_COPY_MAX_BYTES: u64 = 64 * 1024;
    const MIN_REFS_CLONE_BYTES: u64 = 64 * 1024;
    const WARM_MIN_REFS_CLONE_BYTES: u64 = 4 * 1024;
    const MAX_DUPLICATE_EXTENTS_CHUNK_BYTES: u64 = 1024 * 1024 * 1024;
    const FILE_ATTRIBUTE_INTEGRITY_STREAM: u32 = 0x0000_8000;

    #[derive(Clone, Copy)]
    struct WindowsVolumeInfo {
        serial: u32,
        volume_id: Option<u64>,
        flags: u32,
        is_local_ntfs: bool,
        refs_cluster_size: Option<u64>,
    }

    fn query_handle_integrity_info(handle: &File) -> Option<(u64, u16, u32)> {
        let mut integrity = FSCTL_GET_INTEGRITY_INFORMATION_BUFFER {
            ChecksumAlgorithm: 0,
            Reserved: 0,
            Flags: 0,
            ChecksumChunkSizeInBytes: 0,
            ClusterSizeInBytes: 0,
        };
        let mut bytes_returned = 0u32;
        // SAFETY: `handle` is live and `integrity` is writable storage.
        let ok = unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                FSCTL_GET_INTEGRITY_INFORMATION,
                std::ptr::null(),
                0,
                (&raw mut integrity).cast(),
                std::mem::size_of::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let cluster_size = u64::from(integrity.ClusterSizeInBytes);
        if cluster_size == 0 || !cluster_size.is_power_of_two() {
            return None;
        }
        Some((cluster_size, integrity.ChecksumAlgorithm, integrity.Flags))
    }

    fn volume_mount_root(dir: &Path) -> Option<Vec<u16>> {
        let wide_dir: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf = vec![0u16; wide_dir.len().max(260) + 16];
        // SAFETY: `wide_dir` is NUL-terminated and `buf` holds `buf.len()` UTF-16 units.
        let ok = unsafe {
            GetVolumePathNameW(
                wide_dir.as_ptr(),
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).ok()?,
            )
        };
        if ok == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        buf.truncate(end);
        (!buf.is_empty()).then_some(buf)
    }

    fn dir_volume_info_uncached(dir: &Path) -> Option<WindowsVolumeInfo> {
        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)
            .ok()?;
        let mut serial = 0u32;
        let mut flags = 0u32;
        // SAFETY: `handle` is live and both output pointers are writable.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                handle.as_raw_handle(),
                std::ptr::null_mut(),
                0,
                &mut serial,
                std::ptr::null_mut(),
                &mut flags,
                std::ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            return None;
        }
        let is_local_ntfs = (flags & FILE_PERSISTENT_ACLS) != 0
            && (flags & FILE_SUPPORTS_HARD_LINKS) != 0
            && (flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) == 0
            && lpm_common::volume::Volume::of(&handle).is_ok_and(|vol| {
                vol.keeps_permissions()
                    && !vol.is_network()
                    && vol.file_system().eq_ignore_ascii_case("NTFS")
            });
        let refs_cluster_size = if (flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0 {
            query_handle_integrity_info(&handle).map(|(cluster_size, _, _)| cluster_size)
        } else {
            None
        };
        let volume_id = lpm_common::FileIdentity::from_open_file(&handle)
            .ok()
            .map(|id| id.volume);
        Some(WindowsVolumeInfo {
            serial,
            volume_id,
            flags,
            is_local_ntfs,
            refs_cluster_size,
        })
    }

    fn dir_volume_info(dir: &Path) -> Option<WindowsVolumeInfo> {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};

        type VolumeInfoCache = HashMap<Vec<u16>, WindowsVolumeInfo>;
        static CACHE: OnceLock<Mutex<VolumeInfoCache>> = OnceLock::new();
        let Some(key) = volume_mount_root(dir) else {
            return dir_volume_info_uncached(dir);
        };
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock()
            && let Some(cached) = guard.get(&key)
        {
            return Some(*cached);
        }
        let info = dir_volume_info_uncached(dir)?;
        if let Ok(mut guard) = cache.lock() {
            if guard.len() > 64 {
                guard.clear();
            }
            guard.insert(key, info);
        }
        Some(info)
    }

    /// Returns `true` when `dir` resides on a local NTFS volume supporting
    /// persistent ACLs and hard links (and not ReFS block cloning).
    pub fn dir_is_local_ntfs(dir: &Path) -> bool {
        dir_volume_info(dir).is_some_and(|info| info.is_local_ntfs)
    }

    /// Returns `Some(cluster_size_opt)` when `src_dir` and `dst_dir` live on
    /// the same local volume supporting `FILE_SUPPORTS_BLOCK_REFCOUNTING`
    /// (ReFS / Dev Drive), carrying the mount-root-cached cluster size if
    /// probed, or `None` when ReFS block cloning is unavailable.
    pub fn pair_refs_support(src_dir: &Path, dst_dir: &Path) -> Option<Option<u64>> {
        let src = dir_volume_info(src_dir)?;
        if (src.flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) == 0 {
            return None;
        }
        let dst = dir_volume_info(dst_dir)?;
        let same_volume = match (src.volume_id, dst.volume_id) {
            (Some(a), Some(b)) => a == b,
            _ => {
                src.serial == dst.serial && volume_mount_root(src_dir) == volume_mount_root(dst_dir)
            }
        };
        if same_volume && (dst.flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0 {
            Some(src.refs_cluster_size.or(dst.refs_cluster_size))
        } else {
            None
        }
    }

    /// Returns `true` when `src_dir` and `dst_dir` live on the same local
    /// volume supporting `FILE_SUPPORTS_BLOCK_REFCOUNTING` (ReFS / Dev Drive).
    pub fn pair_supports_refs(src_dir: &Path, dst_dir: &Path) -> bool {
        pair_refs_support(src_dir, dst_dir).is_some()
    }

    fn try_refs_block_clone(
        source: &File,
        source_meta: &Metadata,
        dst: &Path,
        cached_cluster_size: Option<u64>,
    ) -> std::io::Result<bool> {
        let len = source_meta.len();
        if len == 0 {
            return Ok(false);
        }
        let has_integrity_stream =
            (source_meta.file_attributes() & FILE_ATTRIBUTE_INTEGRITY_STREAM) != 0;
        if !has_integrity_stream
            && let Some(cluster_size) = cached_cluster_size
            && try_refs_block_clone_with_params(source, source_meta, dst, cluster_size, 0, 0)?
        {
            return Ok(true);
        }
        // Fallback / integrity-stream path (also retries once if a cached
        // mount-root cluster size was stale or mismatched): query the file
        // handle directly via `FSCTL_GET_INTEGRITY_INFORMATION`.
        let Some((cluster_size, checksum_algorithm, integrity_flags)) =
            query_handle_integrity_info(source)
        else {
            return Ok(false);
        };
        // Avoid repeating the exact same FSCTL attempt if the cached
        // mount-root cluster size already tried `(cluster_size, 0, 0)`.
        if !has_integrity_stream
            && cached_cluster_size == Some(cluster_size)
            && checksum_algorithm == 0
            && integrity_flags == 0
        {
            return Ok(false);
        }
        try_refs_block_clone_with_params(
            source,
            source_meta,
            dst,
            cluster_size,
            checksum_algorithm,
            integrity_flags,
        )
    }

    fn try_refs_block_clone_with_params(
        source: &File,
        source_meta: &Metadata,
        dst: &Path,
        cluster_size: u64,
        checksum_algorithm: u16,
        integrity_flags: u32,
    ) -> std::io::Result<bool> {
        let len = source_meta.len();

        // `FSCTL_SET_INTEGRITY_INFORMATION` (`0x9C280`) requires both read and
        // write data access on the destination handle.
        let destination = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dst)?;
        let cloned = (|| -> std::io::Result<bool> {
            if (source_meta.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE) != 0 {
                let mut returned = 0u32;
                // SAFETY: `destination` is a live writable handle.
                if unsafe {
                    DeviceIoControl(
                        destination.as_raw_handle(),
                        FSCTL_SET_SPARSE,
                        std::ptr::null(),
                        0,
                        std::ptr::null_mut(),
                        0,
                        &mut returned,
                        std::ptr::null_mut(),
                    )
                } == 0
                {
                    return Ok(false);
                }
            }

            if checksum_algorithm != 0 || integrity_flags != 0 {
                let set_integrity = FSCTL_SET_INTEGRITY_INFORMATION_BUFFER {
                    ChecksumAlgorithm: checksum_algorithm,
                    Reserved: 0,
                    Flags: integrity_flags,
                };
                let mut returned = 0u32;
                // SAFETY: `destination` is live and `set_integrity` is valid for the call.
                if unsafe {
                    DeviceIoControl(
                        destination.as_raw_handle(),
                        FSCTL_SET_INTEGRITY_INFORMATION,
                        (&raw const set_integrity).cast(),
                        std::mem::size_of::<FSCTL_SET_INTEGRITY_INFORMATION_BUFFER>() as u32,
                        std::ptr::null_mut(),
                        0,
                        &mut returned,
                        std::ptr::null_mut(),
                    )
                } == 0
                {
                    return Ok(false);
                }
            }

            let Ok(eof_i64) = i64::try_from(len) else {
                return Ok(false);
            };
            let eof = FILE_END_OF_FILE_INFO { EndOfFile: eof_i64 };
            // SAFETY: `destination` is live and `eof` is valid for the call.
            if unsafe {
                SetFileInformationByHandle(
                    destination.as_raw_handle(),
                    FileEndOfFileInfo,
                    (&raw const eof).cast(),
                    std::mem::size_of::<FILE_END_OF_FILE_INFO>() as u32,
                )
            } == 0
            {
                return Ok(false);
            }

            let mut offset = 0u64;
            while offset < len {
                let remaining = len - offset;
                let raw_chunk = remaining.min(MAX_DUPLICATE_EXTENTS_CHUNK_BYTES);
                let Some(aligned_chunk) = raw_chunk.checked_next_multiple_of(cluster_size) else {
                    return Ok(false);
                };
                let (Ok(off_i64), Ok(count_i64)) =
                    (i64::try_from(offset), i64::try_from(aligned_chunk))
                else {
                    return Ok(false);
                };
                let dup = DUPLICATE_EXTENTS_DATA {
                    FileHandle: source.as_raw_handle(),
                    SourceFileOffset: off_i64,
                    TargetFileOffset: off_i64,
                    ByteCount: count_i64,
                };
                let mut returned = 0u32;
                // SAFETY: `source` and `destination` are live regular file handles on ReFS.
                if unsafe {
                    DeviceIoControl(
                        destination.as_raw_handle(),
                        FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                        (&raw const dup).cast(),
                        std::mem::size_of::<DUPLICATE_EXTENTS_DATA>() as u32,
                        std::ptr::null_mut(),
                        0,
                        &mut returned,
                        std::ptr::null_mut(),
                    )
                } == 0
                {
                    return Ok(false);
                }
                offset = offset.saturating_add(raw_chunk);
            }

            if source_meta.permissions().readonly() {
                let mut perms = destination.metadata()?.permissions();
                perms.set_readonly(true);
                destination.set_permissions(perms)?;
            }
            Ok(true)
        })();
        drop(destination);
        match cloned {
            Ok(true) => Ok(true),
            Ok(false) => {
                let _ = std::fs::remove_file(dst);
                Ok(false)
            }
            Err(error) => {
                let _ = std::fs::remove_file(dst);
                Err(error)
            }
        }
    }

    pub(super) fn copy_file_with_metadata(
        src: &Path,
        dst: &Path,
        warm_source: bool,
        known_len: Option<u64>,
        refs_support: Option<Option<u64>>,
    ) -> Result<Option<Metadata>, LpmError> {
        if refs_support.is_none() && known_len.is_some_and(|len| len > WINDOWS_SMALL_COPY_MAX_BYTES)
        {
            std::fs::copy(src, dst).map_err(|copy_err| {
                LpmError::Store(format!(
                    "failed to copy virtual-store source file {} → {}: {copy_err}",
                    src.display(),
                    dst.display()
                ))
            })?;
            return Ok(None);
        }
        let mut source = File::open(src).map_err(|e| {
            LpmError::Store(format!(
                "failed to open virtual-store source file {} → {}: {e}",
                src.display(),
                dst.display()
            ))
        })?;
        let source_meta = source.metadata().map_err(|e| {
            LpmError::Store(format!(
                "failed to inspect virtual-store source file {} → {}: {e}",
                src.display(),
                dst.display()
            ))
        })?;
        let refs_threshold = if warm_source {
            WARM_MIN_REFS_CLONE_BYTES
        } else {
            MIN_REFS_CLONE_BYTES
        };
        if let Some(cached_cluster_size) = refs_support
            && source_meta.is_file()
            && source_meta.len() >= refs_threshold
            && matches!(
                try_refs_block_clone(&source, &source_meta, dst, cached_cluster_size),
                Ok(true)
            )
        {
            return Ok(None);
        }
        if !source_meta.is_file() || source_meta.len() > WINDOWS_SMALL_COPY_MAX_BYTES {
            drop(source);
            std::fs::copy(src, dst).map_err(|copy_err| {
                LpmError::Store(format!(
                    "failed to copy virtual-store source file {} → {}: {copy_err}",
                    src.display(),
                    dst.display()
                ))
            })?;
            return Ok(None);
        }
        let expected_len = source_meta.len() as usize;
        let readonly = source_meta.permissions().readonly();
        thread_local! {
            static SMALL_COPY_BUF: std::cell::RefCell<Vec<u8>> =
                std::cell::RefCell::new(vec![0u8; WINDOWS_SMALL_COPY_MAX_BYTES as usize + 1]);
        }
        SMALL_COPY_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            let mut copied = 0usize;
            while copied < expected_len {
                match source.read(&mut buf[copied..=expected_len]) {
                    Ok(0) => break,
                    Ok(n) => {
                        copied += n;
                        if copied > expected_len {
                            return Err(LpmError::Store(format!(
                                "virtual-store source file changed during copy: {}",
                                src.display()
                            )));
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        return Err(LpmError::Store(format!(
                            "failed to read virtual-store source file {} → {}: {error}",
                            src.display(),
                            dst.display()
                        )));
                    }
                }
            }
            if copied != expected_len {
                return Err(LpmError::Store(format!(
                    "virtual-store source file truncated during copy: {}",
                    src.display()
                )));
            }
            let mut destination = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dst)
                .map_err(|e| {
                    LpmError::Store(format!(
                        "failed to create virtual-store file {} → {}: {e}",
                        src.display(),
                        dst.display()
                    ))
                })?;
            let written = (|| -> std::io::Result<()> {
                if copied > 0 {
                    destination.write_all(&buf[..copied])?;
                }
                if readonly {
                    let mut perms = destination.metadata()?.permissions();
                    perms.set_readonly(true);
                    destination.set_permissions(perms)?;
                }
                Ok(())
            })();
            drop(destination);
            match written {
                // Return `None` so the caller stats `dst` after handle close,
                // when Windows (NTFS, ReFS, SMB, shared folders) guarantees
                // `LastWriteTime` has settled.
                Ok(()) => Ok(None),
                Err(error) => {
                    let _ = std::fs::remove_file(dst);
                    Err(LpmError::Store(format!(
                        "failed to copy virtual-store source file {} → {}: {error}",
                        src.display(),
                        dst.display()
                    )))
                }
            }
        })
    }

    pub fn copy_file_plain_io_with_refs(
        src: &Path,
        dst: &Path,
        warm_source: bool,
        refs_support: Option<Option<u64>>,
        known_len: Option<u64>,
    ) -> std::io::Result<()> {
        let threshold = if warm_source {
            WARM_MIN_REFS_CLONE_BYTES
        } else {
            MIN_REFS_CLONE_BYTES
        };
        if let Some(cached_cluster_size) = refs_support
            && known_len.is_none_or(|len| len >= threshold)
        {
            let source = File::open(src)?;
            let source_meta = source.metadata()?;
            if source_meta.is_file()
                && source_meta.len() >= threshold
                && matches!(
                    try_refs_block_clone(&source, &source_meta, dst, cached_cluster_size),
                    Ok(true)
                )
            {
                return Ok(());
            }
        }
        std::fs::copy(src, dst).map(|_| ())
    }
}

#[cfg(unix)]
fn os_str_bytes(value: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().to_vec()
}

#[cfg(windows)]
fn os_str_bytes(value: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    value
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>()
}

#[cfg(not(any(unix, windows)))]
fn os_str_bytes(value: &std::ffi::OsStr) -> Vec<u8> {
    value.to_string_lossy().into_owned().into_bytes()
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_copy {
    use lpm_common::LpmError;
    use std::ffi::{CStr, OsStr};
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Freshly extracted objects below this size are copied through user space
    /// rather than reflinked. Cloning a file written moments earlier forces its
    /// dirty pages to disk, which on XFS and btrfs costs more than copying a
    /// small file; `copy_file_range` clones too on those filesystems.
    pub(crate) const MIN_REFLINK_BYTES: u64 = 64 * 1024;

    /// Warm objects (already flushed from an earlier install) benefit from
    /// reflinks / `copy_file_range` down to 4 KiB without touching btrfs
    /// sub-4 KiB inline extents.
    pub(crate) const WARM_MIN_REFLINK_BYTES: u64 = 4 * 1024;

    const COPY_BUFFER_BYTES: usize = 64 * 1024;
    const DEVICE_FLAG_SET_SLOTS: usize = 16;

    /// Fixed-size lock-free set of device IDs or `(src_dev, dst_dev)` tags so
    /// multi-mount containers and btrfs subvolumes do not thrash a single slot.
    struct DeviceFlagSet {
        slots: [AtomicU64; DEVICE_FLAG_SET_SLOTS],
    }

    impl DeviceFlagSet {
        const EMPTY: u64 = u64::MAX;

        const fn new() -> Self {
            Self {
                slots: [const { AtomicU64::new(Self::EMPTY) }; DEVICE_FLAG_SET_SLOTS],
            }
        }

        #[inline]
        fn normalize(key: u64) -> u64 {
            if key == Self::EMPTY { 0 } else { key }
        }

        #[inline]
        fn contains(&self, raw_key: u64) -> bool {
            let key = Self::normalize(raw_key);
            for slot in &self.slots {
                let value = slot.load(Ordering::Relaxed);
                if value == key {
                    return true;
                }
                if value == Self::EMPTY {
                    return false;
                }
            }
            false
        }

        fn insert(&self, raw_key: u64) {
            let key = Self::normalize(raw_key);
            for slot in &self.slots {
                let value = slot.load(Ordering::Relaxed);
                if value == key {
                    return;
                }
                if value == Self::EMPTY {
                    match slot.compare_exchange(
                        Self::EMPTY,
                        key,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => return,
                        Err(existing) if existing == key => return,
                        Err(_) => continue,
                    }
                }
            }
        }
    }

    static NO_REFLINK_DEVICES: DeviceFlagSet = DeviceFlagSet::new();
    static REFLINK_SUPPORTED_DEVICES: DeviceFlagSet = DeviceFlagSet::new();
    static REFLINK_BLOCKED_PAIRS: DeviceFlagSet = DeviceFlagSet::new();
    static NO_COPY_FILE_RANGE_PAIRS: DeviceFlagSet = DeviceFlagSet::new();
    static LOCAL_LINUX_FS_DEVICES: DeviceFlagSet = DeviceFlagSet::new();
    static NON_LOCAL_LINUX_FS_DEVICES: DeviceFlagSet = DeviceFlagSet::new();

    #[inline]
    fn device_pair_tag(src_dev: u64, dst_dev: u64) -> u64 {
        let mixed = src_dev.rotate_left(17) ^ dst_dev.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        DeviceFlagSet::normalize(mixed)
    }

    pub(crate) const EXT4_SUPER_MAGIC: u64 = 0x0000_ef53;
    pub(crate) const XFS_SB_MAGIC: u64 = 0x5846_5342;
    pub(crate) const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    pub(crate) const TMPFS_MAGIC: u64 = 0x0102_1994;
    pub(crate) const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
    pub(crate) const ZFS_SUPER_MAGIC: u64 = 0x2fc1_2fc1;
    pub(crate) const BCACHEFS_SUPER_MAGIC: u64 = 0xca45_1a4e;
    pub(crate) const F2FS_SUPER_MAGIC: u64 = 0xf2f5_2010;

    /// Query `statfs(2)` for `path` (walking to the nearest existing ancestor
    /// when `path` does not exist yet) with a process-wide `st_dev -> f_type`
    /// cache so repeated `Store` handles avoid redundant syscalls.
    pub(crate) fn statfs_type_cached(path: &Path) -> Option<u64> {
        use std::collections::HashMap;
        use std::ffi::CString;
        use std::sync::{Mutex, OnceLock};

        let mut candidate = path;
        let dev: Option<u64> = loop {
            match std::fs::metadata(candidate) {
                Ok(meta) => break Some(meta.dev()),
                Err(_) => match candidate.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => candidate = parent,
                    _ => {
                        candidate = Path::new(".");
                        break std::fs::metadata(candidate).ok().map(|m| m.dev());
                    }
                },
            }
        };
        static DEV_FS_TYPE_CACHE: OnceLock<Mutex<HashMap<u64, u64>>> = OnceLock::new();
        if let Some(dev_id) = dev {
            let guard = DEV_FS_TYPE_CACHE
                .get_or_init(Default::default)
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(&fs_type) = guard.get(&dev_id) {
                return Some(fs_type);
            }
        }
        let c_path = CString::new(candidate.as_os_str().as_bytes()).ok()?;
        let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `c_path` is NUL-terminated and `stats` is writable.
        if unsafe { libc::statfs(c_path.as_ptr(), stats.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: `statfs` initialized `stats` on success.
        let fs_type = unsafe { stats.assume_init().f_type } as u64;
        if let Some(dev_id) = dev {
            DEV_FS_TYPE_CACHE
                .get_or_init(Default::default)
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(dev_id, fs_type);
        }
        Some(fs_type)
    }

    /// Local Linux filesystems settle file `mtime`/`ctime` synchronously on
    /// write/clone/chmod, so `fstat(dst)` matches post-close `statx`. NFS and
    /// FUSE mounts are excluded so callers fall back to post-close path stats.
    fn is_local_linux_fs(fd: libc::c_int, dev: u64) -> bool {
        if LOCAL_LINUX_FS_DEVICES.contains(dev) {
            return true;
        }
        if NON_LOCAL_LINUX_FS_DEVICES.contains(dev) {
            return false;
        }
        let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `fd` is a valid open file descriptor and `stats` is writable.
        if unsafe { libc::fstatfs(fd, stats.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: `fstatfs` initialized `stats` on success.
        let fs_type = unsafe { stats.assume_init().f_type } as u64;
        let is_local = matches!(
            fs_type,
            EXT4_SUPER_MAGIC
                | XFS_SB_MAGIC
                | BTRFS_SUPER_MAGIC
                | TMPFS_MAGIC
                | OVERLAYFS_SUPER_MAGIC
                | ZFS_SUPER_MAGIC
                | BCACHEFS_SUPER_MAGIC
                | F2FS_SUPER_MAGIC
        );
        if is_local {
            LOCAL_LINUX_FS_DEVICES.insert(dev);
        } else {
            NON_LOCAL_LINUX_FS_DEVICES.insert(dev);
        }
        is_local
    }

    #[cfg(test)]
    thread_local! {
        pub(crate) static REFLINK_CANDIDATES: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    pub(super) fn open_dir_fd(path: &Path) -> std::io::Result<OwnedFd> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        Ok(file.into())
    }

    pub fn copy_file(src: &Path, dst: &Path) -> Result<(), LpmError> {
        copy_file_io(src, dst, false, None)
            .map(|_| ())
            .map_err(|(action, error)| {
                LpmError::Store(format!(
                    "failed to {action} virtual-store source file {} → {}: {error}",
                    src.display(),
                    dst.display()
                ))
            })
    }

    pub fn copy_file_with_metadata(
        src: &Path,
        dst: &Path,
        warm_source: bool,
    ) -> Result<Option<Metadata>, LpmError> {
        copy_file_with_metadata_and_dst_dev(src, dst, warm_source, None)
    }

    pub(super) fn copy_file_with_metadata_and_dst_dev(
        src: &Path,
        dst: &Path,
        warm_source: bool,
        known_dst_dev: Option<u64>,
    ) -> Result<Option<Metadata>, LpmError> {
        copy_file_io(src, dst, warm_source, known_dst_dev).map_err(|(action, error)| {
            LpmError::Store(format!(
                "failed to {action} virtual-store source file {} → {}: {error}",
                src.display(),
                dst.display()
            ))
        })
    }

    pub(super) fn copy_file_at_with_metadata(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &CStr,
        src_display_dir: &Path,
        dst_display_dir: &Path,
        warm_source: bool,
        known_dst_dev: Option<u64>,
    ) -> Result<Option<Metadata>, LpmError> {
        copy_file_at_io(src_dir_fd, dst_dir_fd, name, warm_source, known_dst_dev).map_err(
            |(action, error)| {
                let os_name = OsStr::from_bytes(name.to_bytes());
                LpmError::Store(format!(
                    "failed to {action} virtual-store source file {} → {}: {error}",
                    src_display_dir.join(os_name).display(),
                    dst_display_dir.join(os_name).display()
                ))
            },
        )
    }

    /// Copies the open regular file `source` to a new file at `dst` with its
    /// permissions.
    pub(crate) fn copy_open_file(
        source: &mut File,
        source_metadata: &Metadata,
        dst: &Path,
    ) -> std::io::Result<()> {
        let mode = source_metadata.permissions().mode() & 0o7777;
        let mut destination = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(dst)?;
        let copied = copy_open_files(
            source,
            &mut destination,
            source_metadata,
            mode,
            false,
            None,
            true,
            true,
        );
        if copied.is_err() {
            drop(destination);
            let _ = std::fs::remove_file(dst);
        }
        copied.map(|_| ())
    }

    /// Return `true` when `dir` lives on a Linux filesystem that supports
    /// `FICLONE` reflinks (e.g. XFS with `reflink=1`, Btrfs, ZFS, F2FS).
    /// Returns `false` immediately on ext4 and tmpfs without creating files.
    pub fn dir_supports_reflink(dir: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(dir) else {
            return false;
        };
        let dev = meta.dev();
        if NO_REFLINK_DEVICES.contains(dev) {
            return false;
        }
        if REFLINK_SUPPORTED_DEVICES.contains(dev) {
            return true;
        }
        if let Some(fs_type) = statfs_type_cached(dir)
            && matches!(fs_type, EXT4_SUPER_MAGIC | TMPFS_MAGIC)
        {
            NO_REFLINK_DEVICES.insert(dev);
            return false;
        }
        let supported = probe_dir_reflink(dir).unwrap_or(false);
        if supported {
            REFLINK_SUPPORTED_DEVICES.insert(dev);
        } else {
            NO_REFLINK_DEVICES.insert(dev);
        }
        supported
    }

    fn probe_dir_reflink(dir: &Path) -> std::io::Result<bool> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);
        let dir_fd = open_dir_fd(dir)?;
        let open_tmp = |suffix: &str| -> std::io::Result<(File, Option<std::path::PathBuf>)> {
            let dot = std::ffi::CString::new(".").unwrap();
            // SAFETY: `dir_fd` is a live directory descriptor and `dot` is NUL-terminated.
            let fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    dot.as_ptr(),
                    libc::O_RDWR | libc::O_TMPFILE | libc::O_CLOEXEC,
                    0o600 as libc::mode_t,
                )
            };
            if fd >= 0 {
                // SAFETY: `fd` is an exclusively owned file descriptor.
                return Ok((unsafe { File::from_raw_fd(fd) }, None));
            }
            let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(
                ".lpm-reflink-probe-{}-{seq}-{suffix}",
                std::process::id()
            ));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            Ok((file, Some(path)))
        };

        let (mut src, src_path) = open_tmp("src")?;
        let dst_res = open_tmp("dst");
        let (dst, dst_path) = match dst_res {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(p) = src_path {
                    let _ = std::fs::remove_file(p);
                }
                return Err(e);
            }
        };
        let res = (|| -> std::io::Result<bool> {
            let buf = [0xA5u8; 4096];
            src.write_all(&buf)?;
            const FICLONE: libc::Ioctl = 0x4004_9409;
            // SAFETY: both descriptors are live regular files.
            Ok(unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE, src.as_raw_fd()) } == 0)
        })();
        drop(src);
        drop(dst);
        if let Some(p) = src_path {
            let _ = std::fs::remove_file(p);
        }
        if let Some(p) = dst_path {
            let _ = std::fs::remove_file(p);
        }
        res
    }

    pub fn copy_file_at_writable_io(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &CStr,
        warm_source: bool,
        known_dst_dev: Option<u64>,
    ) -> std::io::Result<u64> {
        copy_file_at_writable_io_with_reflink(
            src_dir_fd,
            dst_dir_fd,
            name,
            warm_source,
            known_dst_dev,
            true,
        )
    }

    pub fn copy_file_at_writable_io_with_reflink(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &CStr,
        warm_source: bool,
        known_dst_dev: Option<u64>,
        allow_reflink: bool,
    ) -> std::io::Result<u64> {
        copy_file_at_io_with_mode(
            src_dir_fd,
            dst_dir_fd,
            name,
            warm_source,
            known_dst_dev,
            true,
            false,
            allow_reflink,
        )
        .map(|(_, len)| len)
        .map_err(|(_, error)| error)
    }

    pub fn copy_file_plain_io(src: &Path, dst: &Path) -> std::io::Result<()> {
        copy_file_io(src, dst, false, None)
            .map(|_| ())
            .map_err(|(_, error)| error)
    }

    pub fn copy_file_warm_plain_io(src: &Path, dst: &Path) -> std::io::Result<()> {
        copy_file_io(src, dst, true, None)
            .map(|_| ())
            .map_err(|(_, error)| error)
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_open_files(
        source: &mut File,
        destination: &mut File,
        source_metadata: &Metadata,
        mode: u32,
        warm_source: bool,
        known_dst_dev: Option<u64>,
        need_metadata: bool,
        allow_reflink: bool,
    ) -> std::io::Result<Option<Metadata>> {
        fill(
            source,
            destination,
            source_metadata,
            warm_source,
            known_dst_dev,
            allow_reflink,
        )?;
        let mut dst_meta = destination.metadata()?;
        if (dst_meta.permissions().mode() & 0o7777) != mode {
            destination.set_permissions(std::fs::Permissions::from_mode(mode))?;
            if need_metadata {
                dst_meta = destination.metadata()?;
            }
        }
        if !need_metadata {
            return Ok(None);
        }
        Ok(is_local_linux_fs(destination.as_raw_fd(), dst_meta.dev()).then_some(dst_meta))
    }

    fn copy_file_io(
        src: &Path,
        dst: &Path,
        warm_source: bool,
        known_dst_dev: Option<u64>,
    ) -> Result<Option<Metadata>, (&'static str, std::io::Error)> {
        let mut source = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(src)
            .map_err(|error| ("open", error))?;
        let source_metadata = source.metadata().map_err(|error| ("inspect", error))?;
        if !source_metadata.is_file() {
            return Err((
                "copy",
                std::io::Error::other("the source is not a regular file"),
            ));
        }
        let mode = source_metadata.permissions().mode() & 0o7777;
        let mut destination = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(dst)
            .map_err(|error| ("create", error))?;
        let copied = copy_open_files(
            &mut source,
            &mut destination,
            &source_metadata,
            mode,
            warm_source,
            known_dst_dev,
            true,
            true,
        );
        copied.map_err(|error| {
            drop(destination);
            let _ = std::fs::remove_file(dst);
            ("copy", error)
        })
    }

    fn copy_file_at_io(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &CStr,
        warm_source: bool,
        known_dst_dev: Option<u64>,
    ) -> Result<Option<Metadata>, (&'static str, std::io::Error)> {
        copy_file_at_io_with_mode(
            src_dir_fd,
            dst_dir_fd,
            name,
            warm_source,
            known_dst_dev,
            false,
            true,
            true,
        )
        .map(|(meta, _)| meta)
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_file_at_io_with_mode(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &CStr,
        warm_source: bool,
        known_dst_dev: Option<u64>,
        ensure_owner_writable: bool,
        need_metadata: bool,
        allow_reflink: bool,
    ) -> Result<(Option<Metadata>, u64), (&'static str, std::io::Error)> {
        // SAFETY: `src_dir_fd` is an open directory descriptor and `name` is NUL-terminated.
        let src_fd = unsafe {
            libc::openat(
                src_dir_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if src_fd < 0 {
            return Err(("open", std::io::Error::last_os_error()));
        }
        // SAFETY: `src_fd` is a newly created descriptor owned exclusively by `source`.
        let mut source = unsafe { File::from_raw_fd(src_fd) };
        let source_metadata = source.metadata().map_err(|error| ("inspect", error))?;
        if !source_metadata.is_file() {
            return Err((
                "copy",
                std::io::Error::other("the source is not a regular file"),
            ));
        }
        let source_len = source_metadata.len();
        let mut mode = source_metadata.permissions().mode() & 0o7777;
        if ensure_owner_writable {
            mode |= 0o200;
        }
        // SAFETY: `dst_dir_fd` is an open directory descriptor and `name` is NUL-terminated.
        let dst_fd = unsafe {
            libc::openat(
                dst_dir_fd,
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                mode as libc::mode_t,
            )
        };
        if dst_fd < 0 {
            return Err(("create", std::io::Error::last_os_error()));
        }
        // SAFETY: `dst_fd` is a newly created descriptor owned exclusively by `destination`.
        let mut destination = unsafe { File::from_raw_fd(dst_fd) };
        let copied = copy_open_files(
            &mut source,
            &mut destination,
            &source_metadata,
            mode,
            warm_source,
            known_dst_dev,
            need_metadata,
            allow_reflink,
        );
        copied.map(|meta| (meta, source_len)).map_err(|error| {
            drop(destination);
            // SAFETY: `dst_dir_fd` is an open directory descriptor and `name` is NUL-terminated.
            unsafe {
                libc::unlinkat(dst_dir_fd, name.as_ptr(), 0);
            }
            ("copy", error)
        })
    }

    fn fill(
        source: &mut File,
        destination: &mut File,
        source_metadata: &Metadata,
        warm_source: bool,
        known_dst_dev: Option<u64>,
        allow_reflink: bool,
    ) -> std::io::Result<()> {
        let len = source_metadata.len();
        if !allow_reflink {
            return copy_through_buffer(source, destination, len);
        }
        let src_dev = source_metadata.dev();
        let non_reflink_device = NO_REFLINK_DEVICES.contains(src_dev);
        let threshold = if warm_source || non_reflink_device {
            WARM_MIN_REFLINK_BYTES
        } else {
            MIN_REFLINK_BYTES
        };
        #[cfg(test)]
        {
            let reflink_threshold = if warm_source {
                WARM_MIN_REFLINK_BYTES
            } else {
                MIN_REFLINK_BYTES
            };
            if len >= reflink_threshold {
                REFLINK_CANDIDATES.with(|candidates| candidates.set(candidates.get() + 1));
            }
        }
        if len >= threshold {
            let mut cached_dst_dev: Option<u64> = known_dst_dev;
            let mut dst_dev_for = || -> std::io::Result<u64> {
                if let Some(dst_dev) = cached_dst_dev {
                    return Ok(dst_dev);
                }
                let dst_dev = destination.metadata()?.dev();
                cached_dst_dev = Some(dst_dev);
                Ok(dst_dev)
            };
            if (!non_reflink_device && reflink(source, destination, src_dev, &mut dst_dev_for)?)
                || copy_file_range(source, destination, len, src_dev, &mut dst_dev_for)?
            {
                return Ok(());
            }
        }
        copy_through_buffer(source, destination, len)
    }

    fn reflink(
        source: &File,
        destination: &File,
        device: u64,
        dst_dev_for: &mut impl FnMut() -> std::io::Result<u64>,
    ) -> std::io::Result<bool> {
        if NO_REFLINK_DEVICES.contains(device) {
            return Ok(false);
        }
        let dst_dev = dst_dev_for()?;
        let pair = device_pair_tag(device, dst_dev);
        if REFLINK_BLOCKED_PAIRS.contains(pair) {
            return Ok(false);
        }
        const FICLONE: libc::Ioctl = 0x4004_9409;
        // SAFETY: both descriptors are live regular files, and FICLONE only
        // reads the source and fills the empty destination.
        if unsafe { libc::ioctl(destination.as_raw_fd(), FICLONE, source.as_raw_fd()) } == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL | libc::ENOSYS) => {
                NO_REFLINK_DEVICES.insert(device);
                Ok(false)
            }
            // OpenZFS (`zfs_bclone_wait_dirty=0`) can return transient
            // EAGAIN/EBUSY when source blocks are still dirty in ARC; fall
            // back to copy_file_range/buffered copy without failing or
            // poisoning device caches.
            Some(libc::EAGAIN | libc::EBUSY) => Ok(false),
            // Only cache EXDEV when devices genuinely differ; OpenZFS and
            // Bcachefs can emit transient/subvolume EXDEV on the same st_dev.
            Some(libc::EXDEV) => {
                if device != dst_dev {
                    REFLINK_BLOCKED_PAIRS.insert(pair);
                }
                Ok(false)
            }
            Some(libc::EPERM) => {
                REFLINK_BLOCKED_PAIRS.insert(pair);
                Ok(false)
            }
            _ => Err(error),
        }
    }

    fn copy_file_range(
        source: &File,
        destination: &File,
        len: u64,
        src_dev: u64,
        dst_dev_for: &mut impl FnMut() -> std::io::Result<u64>,
    ) -> std::io::Result<bool> {
        let pair = device_pair_tag(src_dev, dst_dev_for()?);
        if NO_COPY_FILE_RANGE_PAIRS.contains(pair) {
            return Ok(false);
        }
        let copied = copy_in_kernel(len, |requested| {
            // SAFETY: both descriptors are live; null offsets use and advance
            // each file's own position.
            let written = unsafe {
                libc::copy_file_range(
                    source.as_raw_fd(),
                    std::ptr::null_mut(),
                    destination.as_raw_fd(),
                    std::ptr::null_mut(),
                    requested,
                    0,
                )
            };
            usize::try_from(written).map_err(|_| std::io::Error::last_os_error())
        })?;
        if !copied {
            NO_COPY_FILE_RANGE_PAIRS.insert(pair);
        }
        Ok(copied)
    }

    /// Runs `copy_chunk` until `len` bytes moved. `Ok(false)` when the file
    /// system refused before any byte moved, which some (overlayfs, FUSE and
    /// network mounts) signal by copying nothing, as `std::fs::copy` treats it.
    pub(crate) fn copy_in_kernel(
        len: u64,
        mut copy_chunk: impl FnMut(usize) -> std::io::Result<usize>,
    ) -> std::io::Result<bool> {
        let mut copied = 0u64;
        while copied < len {
            let requested = usize::try_from(len - copied)
                .unwrap_or(usize::MAX)
                .min(1 << 30);
            match copy_chunk(requested) {
                Ok(0) if copied == 0 => return Ok(false),
                Ok(0) => break,
                Ok(written) => copied += written as u64,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error)
                    if copied == 0
                        && matches!(
                            error.raw_os_error(),
                            Some(
                                libc::EXDEV
                                    | libc::ENOSYS
                                    | libc::EOPNOTSUPP
                                    | libc::EINVAL
                                    | libc::EPERM
                                    | libc::EBADF
                                    | libc::EOVERFLOW
                            )
                        ) =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }
        if copied != len {
            return Err(source_changed());
        }
        Ok(true)
    }

    fn copy_through_buffer(
        source: &mut File,
        destination: &mut File,
        len: u64,
    ) -> std::io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        thread_local! {
            static BUFFER: std::cell::RefCell<Vec<u8>> =
                std::cell::RefCell::new(vec![0; COPY_BUFFER_BYTES + 1]);
        }
        BUFFER.with(|buffer| {
            let mut buffer = buffer.borrow_mut();
            if let Ok(len_usize) = usize::try_from(len)
                && len_usize < COPY_BUFFER_BYTES
            {
                let mut copied = 0usize;
                loop {
                    let read = match source.read(&mut buffer[copied..=len_usize]) {
                        Ok(0) => break,
                        Ok(read) => read,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    };
                    copied += read;
                    if copied > len_usize {
                        return Err(source_changed());
                    }
                    // `buffer[copied..=len_usize]` requests one byte past EOF, so
                    // returning exactly `len_usize` proves EOF in a single read.
                    if copied == len_usize {
                        break;
                    }
                }
                if copied != len_usize {
                    return Err(source_changed());
                }
                destination.write_all(&buffer[..copied])?;
                return Ok(());
            }

            let mut copied = 0u64;
            loop {
                let read = match source.read(&mut buffer[..COPY_BUFFER_BYTES]) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                };
                destination.write_all(&buffer[..read])?;
                copied += read as u64;
            }
            if copied != len {
                return Err(source_changed());
            }
            Ok(())
        })
    }

    fn source_changed() -> std::io::Error {
        std::io::Error::other("the source changed while it was copied")
    }

    #[cfg(test)]
    mod tests {
        use super::{DeviceFlagSet, WARM_MIN_REFLINK_BYTES, copy_in_kernel};

        fn os_error(code: i32) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(code))
        }

        #[test]
        fn a_first_copy_of_nothing_falls_back_to_reading_and_writing() {
            assert!(!copy_in_kernel(100, |_| Ok(0)).unwrap());
        }

        #[test]
        fn a_refusal_before_any_byte_moved_falls_back() {
            for code in [
                libc::EXDEV,
                libc::EBADF,
                libc::EOVERFLOW,
                libc::EOPNOTSUPP,
                libc::EPERM,
            ] {
                assert!(!copy_in_kernel(100, |_| os_error(code)).unwrap(), "{code}");
            }
        }

        #[test]
        fn a_copy_that_stops_after_progress_is_an_error() {
            let mut calls = [Ok(60), Ok(0)].into_iter();
            assert!(copy_in_kernel(100, |_| calls.next().unwrap()).is_err());
            let mut calls = [Ok(60), os_error(libc::EXDEV)].into_iter();
            assert!(copy_in_kernel(100, |_| calls.next().unwrap()).is_err());
        }

        #[test]
        fn an_interrupted_copy_is_retried() {
            let mut calls = [os_error(libc::EINTR), Ok(40), Ok(60)].into_iter();
            assert!(copy_in_kernel(100, |_| calls.next().unwrap()).unwrap());
        }

        #[test]
        fn device_flag_set_remembers_multiple_devices_without_thrashing() {
            let set = DeviceFlagSet::new();
            for dev in [1_u64, 2, 42, 99, u64::MAX] {
                assert!(!set.contains(dev));
                set.insert(dev);
                assert!(set.contains(dev));
            }
            for dev in [1_u64, 2, 42, 99, u64::MAX] {
                assert!(set.contains(dev));
            }
            assert!(!set.contains(777));
        }

        #[test]
        fn zero_byte_and_warm_threshold_copies_preserve_bytes_and_metadata() {
            use std::os::unix::fs::MetadataExt;

            let dir = tempfile::tempdir().unwrap();
            let empty_src = dir.path().join("empty.txt");
            let empty_dst = dir.path().join("empty-copy.txt");
            std::fs::write(&empty_src, b"").unwrap();
            let meta = super::copy_file_with_metadata(&empty_src, &empty_dst, true)
                .unwrap()
                .expect("local linux tmpdir should return inline destination metadata");
            assert_eq!(std::fs::read(&empty_dst).unwrap(), b"");
            let stat_meta = std::fs::symlink_metadata(&empty_dst).unwrap();
            assert_eq!(meta.len(), stat_meta.len());
            assert_eq!(meta.mode(), stat_meta.mode());
            assert_eq!(meta.mtime_nsec(), stat_meta.mtime_nsec());

            let warm_src = dir.path().join("warm-4k.js");
            let warm_dst = dir.path().join("warm-4k-copy.js");
            let payload = vec![0x5au8; usize::try_from(WARM_MIN_REFLINK_BYTES).unwrap()];
            std::fs::write(&warm_src, &payload).unwrap();
            let before = super::REFLINK_CANDIDATES.with(std::cell::Cell::get);
            super::copy_file_with_metadata(&warm_src, &warm_dst, true).unwrap();
            let after = super::REFLINK_CANDIDATES.with(std::cell::Cell::get);
            assert_eq!(after - before, 1);
            assert_eq!(std::fs::read(&warm_dst).unwrap(), payload);
        }

        #[test]
        fn small_file_copy_preserves_bytes_and_permissions_including_owner_only() {
            use std::os::unix::fs::PermissionsExt;

            let dir = tempfile::tempdir().unwrap();
            let src_600 = dir.path().join("secret.txt");
            let dst_600 = dir.path().join("secret-copy.txt");
            std::fs::write(&src_600, b"hello small file").unwrap();
            std::fs::set_permissions(&src_600, std::fs::Permissions::from_mode(0o600)).unwrap();
            super::copy_file(&src_600, &dst_600).unwrap();
            assert_eq!(std::fs::read(&dst_600).unwrap(), b"hello small file");
            assert_eq!(
                std::fs::metadata(&dst_600).unwrap().permissions().mode() & 0o777,
                0o600
            );

            let src_755 = dir.path().join("bin.sh");
            let dst_755 = dir.path().join("bin-copy.sh");
            std::fs::write(&src_755, b"#!/bin/sh\necho ok\n").unwrap();
            std::fs::set_permissions(&src_755, std::fs::Permissions::from_mode(0o755)).unwrap();
            super::copy_file(&src_755, &dst_755).unwrap();
            assert_eq!(std::fs::read(&dst_755).unwrap(), b"#!/bin/sh\necho ok\n");
            assert_eq!(
                std::fs::metadata(&dst_755).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }

        #[test]
        fn copy_file_at_preserves_bytes_permissions_and_rejects_symlinks_and_existing_dst() {
            use std::ffi::CString;
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            let dir = tempfile::tempdir().unwrap();
            let src_dir = dir.path().join("src");
            let dst_dir = dir.path().join("dst");
            std::fs::create_dir_all(&src_dir).unwrap();
            std::fs::create_dir_all(&dst_dir).unwrap();

            let payload = vec![0x42u8; usize::try_from(WARM_MIN_REFLINK_BYTES).unwrap() + 123];
            let src_file = src_dir.join("run.sh");
            std::fs::write(&src_file, &payload).unwrap();
            std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o755)).unwrap();

            let src_link = src_dir.join("link.js");
            std::os::unix::fs::symlink(&src_file, &src_link).unwrap();

            let src_fd = super::open_dir_fd(&src_dir).unwrap();
            let dst_fd = super::open_dir_fd(&dst_dir).unwrap();
            let dst_dev = std::fs::metadata(&dst_dir).unwrap().dev();

            let run_name = CString::new("run.sh").unwrap();
            let meta = super::copy_file_at_with_metadata(
                src_fd.as_raw_fd(),
                dst_fd.as_raw_fd(),
                &run_name,
                &src_dir,
                &dst_dir,
                true,
                Some(dst_dev),
            )
            .unwrap()
            .expect("local linux directory must return inline destination metadata");
            let dst_file = dst_dir.join("run.sh");
            assert_eq!(std::fs::read(&dst_file).unwrap(), payload);
            assert_eq!(
                std::fs::metadata(&dst_file).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(meta.len(), payload.len() as u64);

            // Second copy to the same destination must fail with O_EXCL.
            assert!(
                super::copy_file_at_with_metadata(
                    src_fd.as_raw_fd(),
                    dst_fd.as_raw_fd(),
                    &run_name,
                    &src_dir,
                    &dst_dir,
                    true,
                    Some(dst_dev),
                )
                .is_err()
            );

            // Source symlink must fail with O_NOFOLLOW.
            let link_name = CString::new("link.js").unwrap();
            assert!(
                super::copy_file_at_with_metadata(
                    src_fd.as_raw_fd(),
                    dst_fd.as_raw_fd(),
                    &link_name,
                    &src_dir,
                    &dst_dir,
                    true,
                    Some(dst_dev),
                )
                .is_err()
            );
            assert!(!dst_dir.join("link.js").exists());
        }
    }
}

#[cfg(target_os = "macos")]
fn remove_materialized_object_sidecars(dst: &Path) -> Result<(), LpmError> {
    use super::integrity::{OBJECT_INTEGRITY_FILENAME, TREE_SNAPSHOT_FILENAME};
    use std::ffi::CStr;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    const SIDECARS: [&CStr; 4] = [
        c".integrity",
        c".lpm-security.json",
        c".lpm-object-integrity",
        c".lpm-tree-snapshot.json",
    ];
    const _: () = {
        const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() {
                return false;
            }
            let mut i = 0;
            while i < a.len() {
                if a[i] != b[i] {
                    return false;
                }
                i += 1;
            }
            true
        }
        assert!(bytes_eq(
            SIDECARS[2].to_bytes(),
            OBJECT_INTEGRITY_FILENAME.as_bytes()
        ));
        assert!(bytes_eq(
            SIDECARS[3].to_bytes(),
            TREE_SNAPSHOT_FILENAME.as_bytes()
        ));
    };

    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(::libc::O_DIRECTORY | ::libc::O_NOFOLLOW | ::libc::O_CLOEXEC)
        .open(dst)
        .map_err(|e| {
            LpmError::Store(format!(
                "failed to open materialized package dir {} to clean metadata sidecars: {e}",
                dst.display()
            ))
        })?;
    let dirfd = dir.as_raw_fd();
    for name in SIDECARS {
        // SAFETY: `dirfd` is a valid open directory fd and `name` is a static NUL-terminated CStr.
        if unsafe { ::libc::unlinkat(dirfd, name.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(LpmError::Store(format!(
                    "failed to remove virtual-store metadata sidecar from materialized package at {}: {error}",
                    dst.join(name.to_string_lossy().as_ref()).display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn try_clonefile(src: &Path, dst: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(src_c) = CString::new(src.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(dst_c) = CString::new(dst.as_os_str().as_bytes()) else {
        return false;
    };

    let _span = tracing::debug_span!(target: "lpm_install_timeline", "clonefile").entered();

    // SAFETY: clonefile takes two NUL-terminated C strings and a flags
    // word. Both pointers are valid for the duration of the call (the
    // CStrings outlive it), and `CLONE_NOFOLLOW` (0x0001) refuses to clone
    // through a symlinked source directory. Returns 0 on success, -1 on failure.
    const CLONE_NOFOLLOW: u32 = 0x0001;
    let result = unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
    tracing::event!(name: "clone_result", target: "lpm_install_timeline", tracing::Level::DEBUG, success = result == 0);
    if result == 0 {
        tracing::debug!(
            src = %src.display(),
            dst = %dst.display(),
            "virtual-store materialize: clonefile"
        );
        true
    } else {
        false
    }
}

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
mod parallel_fallback_tests {
    use super::*;

    #[test]
    fn parallel_materialization_falls_back_serially_when_worker_spawn_fails() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        let mut files = Vec::new();
        for idx in 0..80 {
            let s = src.join(format!("f-{idx:03}.js"));
            let d = dst.join(format!("f-{idx:03}.js"));
            std::fs::write(&s, format!("export const x = {idx};\n")).unwrap();
            files.push((s, d, None));
        }

        FORCE_MATERIALIZE_SPAWN_FAILURE.with(|flag| flag.set(true));
        let res = materialize_regular_files_parallel(&files, false, None, 4);
        FORCE_MATERIALIZE_SPAWN_FAILURE.with(|flag| flag.set(false));

        let metas =
            res.expect("spawn failure must fall back to serial execution without panicking");
        assert_eq!(metas.len(), 80);
        for (idx, (_, dst_path, _)) in files.iter().enumerate() {
            assert_eq!(
                std::fs::read_to_string(dst_path).unwrap(),
                format!("export const x = {idx};\n")
            );
        }
        assert_eq!(
            ACTIVE_MATERIALIZE_HELPERS.load(std::sync::atomic::Ordering::Acquire),
            0
        );
    }

    #[test]
    fn whole_tree_parallel_materialization_handles_nested_subdirectories_with_valid_digest() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst_parallel = dir.path().join("dst-parallel");
        std::fs::create_dir_all(&src).unwrap();
        // 16 subdirs x 6 files = 96 regular files: no single directory reaches
        // PARALLEL_MATERIALIZE_FILES_MIN, but the package tree as a whole does.
        for sub in 0..16 {
            let sub_dir = src.join(format!("dir-{sub:02}")).join("nested");
            std::fs::create_dir_all(&sub_dir).unwrap();
            for idx in 0..6 {
                std::fs::write(
                    sub_dir.join(format!("mod-{idx}.js")),
                    format!("export const v = {sub}_{idx};\n"),
                )
                .unwrap();
            }
        }

        let digests =
            materialize_into_portable_with_integrity_inner(&src, &dst_parallel, false, false, true)
                .expect("whole-tree parallel materialization should succeed");
        let recomputed = crate::v2::tree_hash::compute_tree_metadata_integrity(&dst_parallel)
            .expect("recomputed tree metadata hash");
        assert_eq!(digests.metadata, recomputed);
        for sub in 0..16 {
            for idx in 0..6 {
                let p = dst_parallel
                    .join(format!("dir-{sub:02}"))
                    .join("nested")
                    .join(format!("mod-{idx}.js"));
                assert_eq!(
                    std::fs::read_to_string(&p).unwrap(),
                    format!("export const v = {sub}_{idx};\n")
                );
            }
        }
        assert_eq!(
            ACTIVE_MATERIALIZE_HELPERS.load(std::sync::atomic::Ordering::Acquire),
            0
        );
    }
}

#[cfg(all(test, unix))]
mod readonly_tier_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    struct RestoreModes(Vec<PathBuf>);
    impl Drop for RestoreModes {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
            }
        }
    }

    #[test]
    fn verify_readonly_store_ancestors_validates_base_symlinks_and_rofs_rules() {
        if lpm_common::current_uid() == 0 {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("home");
        let objects = lpm_home.join("store/v2/objects");
        std::fs::create_dir_all(&objects).unwrap();
        std::fs::set_permissions(&lpm_home, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            lpm_home.join("store"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        std::fs::set_permissions(
            lpm_home.join("store/v2"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        std::fs::set_permissions(&objects, std::fs::Permissions::from_mode(0o500)).unwrap();

        let _restore = RestoreModes(vec![
            lpm_home.clone(),
            lpm_home.join("store"),
            lpm_home.join("store/v2"),
            objects.clone(),
        ]);

        let never_rofs = |_: &Path| false;
        let always_rofs = |_: &Path| true;
        let never_rofs_file = |_: &std::fs::File, _: &Path| false;
        let always_rofs_file = |_: &std::fs::File, _: &Path| true;

        // Clean hierarchy passes and memoized ancestor identities match.
        let ancestors = verify_readonly_store_ancestors_for_root_with(
            &lpm_home,
            &objects,
            &never_rofs,
            &never_rofs_file,
        )
        .unwrap();
        assert_eq!(ancestors.len(), 3);
        assert!(
            ancestors
                .iter()
                .all(VerifiedReadonlyAncestor::still_matches)
        );

        // Non-normalized `..` components beneath LPM_HOME must be rejected.
        let parent_traversal = lpm_home.join("store/v2/../v2/objects");
        assert!(
            verify_readonly_store_ancestors_for_root_with(
                &lpm_home,
                &parent_traversal,
                &never_rofs,
                &never_rofs_file,
            )
            .is_err(),
            "non-normalized `..` store tier path must be rejected"
        );

        // Group-writable ancestor is rejected on non-ROFS, allowed on ROFS.
        std::fs::set_permissions(
            lpm_home.join("store"),
            std::fs::Permissions::from_mode(0o770),
        )
        .unwrap();
        assert!(
            !ancestors
                .iter()
                .all(VerifiedReadonlyAncestor::still_matches),
            "cached ancestor identity must invalidate when mode widens"
        );
        assert!(
            verify_readonly_store_ancestors_for_root_with(
                &lpm_home,
                &objects,
                &never_rofs,
                &never_rofs_file,
            )
            .is_err(),
            "group-writable ancestor must be rejected on a writable filesystem"
        );
        assert!(
            verify_readonly_store_ancestors_for_root_with(
                &lpm_home,
                &objects,
                &always_rofs,
                &always_rofs_file,
            )
            .is_ok(),
            "group-writable ancestor must be allowed on genuine ROFS mounts"
        );

        // World-writable ancestor or LPM_HOME must always be rejected, even on ROFS.
        std::fs::set_permissions(
            lpm_home.join("store"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(
            verify_readonly_store_ancestors_for_root_with(
                &lpm_home,
                &objects,
                &always_rofs,
                &always_rofs_file,
            )
            .is_err(),
            "world-writable store ancestor must always be rejected"
        );
        std::fs::set_permissions(
            lpm_home.join("store"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        std::fs::set_permissions(&lpm_home, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            verify_readonly_store_ancestors_for_root_with(
                &lpm_home,
                &objects,
                &always_rofs,
                &always_rofs_file,
            )
            .is_err(),
            "world-writable LPM_HOME base must always be rejected"
        );
        std::fs::set_permissions(&lpm_home, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Single user-owned symlink at `store/v2` pointing to a real non-world-writable dir
        // is supported; a chained 2-hop symlink must be rejected.
        let sym_home = dir.path().join("sym-store-home");
        let real_v2 = dir.path().join("real-v2");
        let real_objects = real_v2.join("objects");
        std::fs::create_dir_all(sym_home.join("store")).unwrap();
        std::fs::create_dir_all(&real_objects).unwrap();
        std::fs::set_permissions(&sym_home, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            sym_home.join("store"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&real_v2, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::set_permissions(&real_objects, std::fs::Permissions::from_mode(0o500)).unwrap();
        let _restore_sym = RestoreModes(vec![real_v2.clone(), real_objects]);
        std::os::unix::fs::symlink(&real_v2, sym_home.join("store/v2")).unwrap();

        let sym_objects = sym_home.join("store/v2/objects");
        let sym_ancestors = verify_readonly_store_ancestors_for_root_with(
            &sym_home,
            &sym_objects,
            &never_rofs,
            &never_rofs_file,
        )
        .expect("single user-owned symlink at store/v2 must be accepted");
        assert!(
            sym_ancestors
                .iter()
                .all(VerifiedReadonlyAncestor::still_matches)
        );

        let chain_target = dir.path().join("chain-v2");
        std::os::unix::fs::symlink(&real_v2, &chain_target).unwrap();
        std::fs::remove_file(sym_home.join("store/v2")).unwrap();
        std::os::unix::fs::symlink(&chain_target, sym_home.join("store/v2")).unwrap();
        assert!(
            verify_readonly_store_ancestors_for_root_with(
                &sym_home,
                &sym_objects,
                &never_rofs,
                &never_rofs_file,
            )
            .is_err(),
            "chained 2-hop symlink at store/v2 must be rejected"
        );
    }

    #[test]
    fn per_directory_rofs_rejects_writable_group_writable_tier_and_accepts_rofs_mount_with_0775_ancestor()
     {
        if lpm_common::current_uid() == 0 {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("home");
        let store_dir = lpm_home.join("store");
        let v2_dir = store_dir.join("v2");
        let objects = v2_dir.join("objects");
        std::fs::create_dir_all(&objects).unwrap();

        let _restore = RestoreModes(vec![
            lpm_home.clone(),
            store_dir.clone(),
            v2_dir.clone(),
            objects.clone(),
        ]);

        // Case A: read-only mounted ancestor (`store` is ROFS) + writable `0770` tier
        // (`objects` is NOT on ROFS) must be REJECTED — tier must not inherit ROFS from ancestor.
        std::fs::set_permissions(&lpm_home, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::fs::set_permissions(&v2_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&objects, std::fs::Permissions::from_mode(0o770)).unwrap();
        let only_store_is_rofs = |p: &Path| p == store_dir;
        assert!(
            read_verified_readonly_tier_identity_with(&objects, false, &only_store_is_rofs)
                .is_none(),
            "writable 0770 tier must be rejected even when an ancestor is on a read-only mount"
        );
        assert!(
            read_verified_readonly_tier_identity_with(&objects, true, &only_store_is_rofs)
                .is_none(),
            "writable 0770 tier must stay rejected even when owner-only writable tiers are allowed"
        );

        // Similarly, a writable `0770` ancestor beneath a read-only tier must be REJECTED.
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        std::fs::set_permissions(&objects, std::fs::Permissions::from_mode(0o555)).unwrap();
        let only_objects_is_rofs = |p: &Path| p == objects;
        let only_objects_is_rofs_file = |_: &std::fs::File, p: &Path| p == objects;
        assert!(
            verify_readonly_store_ancestors_for_root_with(
                &lpm_home,
                &objects,
                &only_objects_is_rofs,
                &only_objects_is_rofs_file,
            )
            .is_err(),
            "writable 0770 ancestor must be rejected even when the child tier is on a read-only mount"
        );

        // Case B: `0555` tier on a genuine ROFS mount with `0775` ROFS ancestors (`store`, `v2`)
        // must be ACCEPTED, and cached ancestor identities must invalidate immediately if an
        // ancestor requiring ROFS (`0775`) flips to writable (`remount,rw`) while the tier stays ROFS.
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::fs::set_permissions(&v2_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::fs::set_permissions(&objects, std::fs::Permissions::from_mode(0o555)).unwrap();
        let store_tree_is_rofs = |p: &Path| p.starts_with(&store_dir);
        let store_tree_is_rofs_file = |_: &std::fs::File, p: &Path| p.starts_with(&store_dir);
        let (tier, tier_is_rofs) =
            read_verified_readonly_tier_identity_with(&objects, false, &store_tree_is_rofs)
                .expect("0555 tier on a genuine ROFS mount must be accepted");
        assert!(tier_is_rofs);
        assert_eq!(tier.mode & 0o777, 0o555);
        let ancestors = verify_readonly_store_ancestors_for_root_with(
            &lpm_home,
            &objects,
            &store_tree_is_rofs,
            &store_tree_is_rofs_file,
        )
        .expect("0775 ancestors on a genuine ROFS mount must be accepted");
        assert_eq!(ancestors.len(), 3);
        assert!(
            ancestors
                .iter()
                .all(|a| a.still_matches_with(&store_tree_is_rofs)),
            "cached 0775 ROFS ancestors must match while still on a read-only mount"
        );
        // Simulate cross-mount `mount -o remount,rw` on `store/` while `objects/` remains ROFS.
        assert!(
            !ancestors
                .iter()
                .all(|a| a.still_matches_with(&only_objects_is_rofs)),
            "cached 0775 ancestor requiring ROFS must invalidate when remounted writable"
        );

        // Case C: Owner-only `0700` writable tier under a read-only `0755` ancestor is ACCEPTED
        // when `allow_owner_only_writable = true` (after ancestor tightening fails with EROFS)
        // and ancestor probe returns `true` while tier probe returns `false`.
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&v2_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&objects, std::fs::Permissions::from_mode(0o700)).unwrap();
        let ancestors_rofs_tier_rw = |p: &Path| p == store_dir || p == v2_dir;
        let ancestors_rofs_tier_rw_file =
            |_: &std::fs::File, p: &Path| p == store_dir || p == v2_dir;
        let never_rofs = |_: &Path| false;
        let (owner_tier, owner_tier_is_rofs) =
            read_verified_readonly_tier_identity_with(&objects, true, &ancestors_rofs_tier_rw)
                .expect("owner-only 0700 tier under ROFS 0755 ancestor must be accepted");
        assert!(!owner_tier_is_rofs);
        assert_eq!(owner_tier.mode & 0o777, 0o700);
        let owner_ancestors = verify_readonly_store_ancestors_for_root_with(
            &lpm_home,
            &objects,
            &ancestors_rofs_tier_rw,
            &ancestors_rofs_tier_rw_file,
        )
        .expect("read-only 0755 ancestors must validate cleanly");
        assert!(
            owner_ancestors
                .iter()
                .all(|a| a.still_matches_with(&never_rofs)),
            "0755 ancestors owned by current user do not require ROFS on cache hit"
        );
    }

    #[test]
    fn path_is_on_readonly_filesystem_reports_false_for_writable_tempdir_and_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            !path_is_on_readonly_filesystem(dir.path()),
            "writable tempdir must not be reported as a read-only filesystem"
        );
        assert!(
            !path_is_on_readonly_filesystem(&dir.path().join("does-not-exist")),
            "missing path probe must fail closed to false"
        );
    }
}
