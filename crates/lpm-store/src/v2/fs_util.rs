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
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !is_symlink_or_junction(&metadata) => metadata,
        Ok(_) => {
            return Err(std::io::Error::other(format!(
                "refusing non-directory store tier at {}",
                path.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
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
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.is_dir() || is_symlink_or_junction(&metadata) {
                return Err(std::io::Error::other(format!(
                    "refusing non-directory store tier at {}",
                    path.display()
                )));
            }
            metadata
        }
        Err(error) => return Err(error),
    };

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

/// [`ensure_store_tier_dir_locked`] memoized per directory identity so hot
/// per-package callers avoid repeating macOS `acl_get_link_np` and
/// `set_permissions` on the same unchanged tier directory. Every hit still
/// verifies via a single `lstat` that the path remains a real owner-only
/// directory with the same `(dev, ino)`, falling back to full hardening if
/// the directory was removed, widened, or replaced.
pub(crate) fn ensure_store_tier_dir_locked_once(path: &Path) -> std::io::Result<()> {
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
        ensured_store_tiers()
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(path);
    }
    ensure_store_tier_dir_locked(path)?;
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
}

/// [`ensure_store_tier_dir_locked`] for an existing tier a reuse reads,
/// memoized by verified directory identity so unchanged tiers skip repeated
/// ACL/chmod work while deleted or replaced tiers are re-checked. A missing
/// tier is left for the writer that creates it.
pub(crate) fn harden_store_tier_once(path: &Path) -> std::io::Result<()> {
    harden_store_tier_once_if_present(path).map(|_| ())
}

pub(crate) fn harden_store_tier_once_if_present(path: &Path) -> std::io::Result<bool> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, PoisonError, RwLock};

    static HARDENED: LazyLock<RwLock<HashMap<PathBuf, StoreTierDirIdentity>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));
    let cached_identity = HARDENED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(path)
        .copied();
    if let Some(expected) = cached_identity {
        if read_verified_tier_identity(path) == Some(expected) {
            return Ok(true);
        }
        HARDENED
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(path);
    }
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        _ => {}
    }
    ensure_store_tier_dir_locked(path)?;
    if let Some(identity) = read_verified_tier_identity(path) {
        HARDENED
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

#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "trace",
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
    materialize_into_with_integrity_and_hardlinks(
        src,
        dst,
        allow_source_symlinks,
        warm_source,
        allow_parallel_files,
        false,
    )
}

pub(crate) fn materialize_into_with_integrity_and_hardlinks(
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    warm_source: bool,
    allow_parallel_files: bool,
    allow_hardlinks: bool,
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
        allow_hardlinks,
    )
    .map(Some)
}

fn materialize_into_portable_with_integrity_inner(
    src: &Path,
    dst: &Path,
    allow_source_symlinks: bool,
    warm_source: bool,
    allow_parallel_files: bool,
    allow_hardlinks: bool,
) -> Result<TreeMetadataDigests, LpmError> {
    #[cfg(target_os = "linux")]
    {
        materialize_tree_linux_with_integrity(
            src,
            dst,
            allow_source_symlinks,
            warm_source,
            allow_parallel_files,
            allow_hardlinks,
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
                allow_hardlinks,
            );
        }
        let mut metadata = TreeMetadataBuilder::new();
        let hardlinks_enabled = std::sync::atomic::AtomicBool::new(allow_hardlinks);
        materialize_into_inner_impl(
            src,
            src,
            dst,
            dst,
            allow_source_symlinks,
            false,
            warm_source,
            false,
            Some(&hardlinks_enabled),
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
        } else {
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
    hardlinks_enabled: &std::sync::atomic::AtomicBool,
    cached_dir: &mut Option<(usize, std::os::fd::OwnedFd, std::os::fd::OwnedFd)>,
) -> Result<Option<std::fs::Metadata>, LpmError> {
    use std::ffi::OsStr;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::Ordering;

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
        if hardlinks_enabled.load(Ordering::Relaxed)
            && linux_copy::try_hardlink_readonly_at(
                src_fd.as_raw_fd(),
                dst_fd.as_raw_fd(),
                &file.name,
                hardlinks_enabled,
            )
        {
            return Ok(None);
        }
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
    let src_path = src_dir.join(os_name);
    let dst_path = dst_dir.join(os_name);
    if hardlinks_enabled.load(Ordering::Relaxed)
        && let Some(meta) = try_hardlink_readonly_file(&src_path, &dst_path, hardlinks_enabled)
    {
        return Ok(meta);
    }
    linux_copy::copy_file_with_metadata_and_dst_dev(
        &src_path,
        &dst_path,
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
    hardlinks_enabled: &std::sync::atomic::AtomicBool,
    workers: usize,
) -> Result<Vec<Option<std::fs::Metadata>>, LpmError> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const WORKER_CHUNK_FILES: usize = 16;

    let global_helper_cap = lpm_common::resources::effective_cpu_count().clamp(2, 8);
    let desired_helpers = workers.min(files.len()).saturating_sub(1);
    let next_index = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);

    let run_worker = || -> MaterializeWorkerResult {
        let mut local = Vec::new();
        let mut cached_dir: Option<(usize, std::os::fd::OwnedFd, std::os::fd::OwnedFd)> = None;
        while !failed.load(Ordering::Relaxed) {
            let start = next_index.fetch_add(WORKER_CHUNK_FILES, Ordering::Relaxed);
            if start >= files.len() {
                break;
            }
            let end = (start + WORKER_CHUNK_FILES).min(files.len());
            for (idx, file) in files[start..end].iter().enumerate() {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                match copy_linux_planned_file(
                    dirs,
                    file,
                    warm_source,
                    known_dst_dev,
                    hardlinks_enabled,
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
    allow_hardlinks: bool,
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

    // All directories created under `dst` share its filesystem device, so
    // querying `dst_dev` once eliminates a pre-copy `fstat` on every file.
    let known_dst_dev = std::fs::metadata(dst).ok().map(|meta| meta.dev());
    let hardlinks_enabled = std::sync::atomic::AtomicBool::new(allow_hardlinks);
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
            &hardlinks_enabled,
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
                &hardlinks_enabled,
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
    files: &mut Vec<(PathBuf, PathBuf)>,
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
        entries.push((entry.file_name(), file_type));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    for (name, file_type) in entries {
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
            files.push((src_path, dst_path));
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
    allow_hardlinks: bool,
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

    let hardlinks_enabled = std::sync::atomic::AtomicBool::new(allow_hardlinks);
    let workers = if files.len() >= PARALLEL_MATERIALIZE_FILES_MIN {
        lpm_common::resources::effective_cpu_count().clamp(1, PARALLEL_MATERIALIZE_MAX_WORKERS)
    } else {
        1
    };
    let file_metas = if workers > 1 {
        materialize_regular_files_parallel(&files, warm_source, Some(&hardlinks_enabled), workers)?
    } else {
        let mut metas = Vec::with_capacity(files.len());
        for (src_path, dst_path) in &files {
            metas.push(materialize_regular_file(
                src_path,
                dst_path,
                warm_source,
                Some(&hardlinks_enabled),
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
                let (_, dst_path) = &files[slot];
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
    materialize_into_portable_with_integrity_inner(
        src,
        dst,
        allow_source_symlinks,
        false,
        false,
        false,
    )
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
    hardlinks_enabled: Option<&std::sync::atomic::AtomicBool>,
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
        entries.push((entry.file_name(), file_type));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));

    let regular_file_count = if allow_parallel_files {
        entries
            .iter()
            .filter(|(name, ft)| {
                !ft.is_dir()
                    && !ft.is_symlink()
                    && !is_object_metadata_sidecar_name(root, src, name)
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
        for (idx, (name, file_type)) in entries.iter().enumerate() {
            if is_object_metadata_sidecar_name(root, src, name) {
                regular_slots.push(None);
                continue;
            }
            if !file_type.is_dir() && !file_type.is_symlink() {
                let slot = regular_files.len();
                regular_files.push((src.join(name), dst.join(name)));
                regular_slots.push(Some(slot));
            } else {
                regular_slots.push(None);
            }
            let _ = idx;
        }
        let parallel_results = materialize_regular_files_parallel(
            &regular_files,
            warm_source,
            hardlinks_enabled,
            parallel_workers,
        )?;
        for ((name, file_type), regular_slot) in entries.into_iter().zip(regular_slots) {
            if is_object_metadata_sidecar_name(root, src, &name) {
                continue;
            }
            if let Some(slot) = regular_slot {
                let (_, dst_path) = &regular_files[slot];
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
                    hardlinks_enabled,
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

    for (name, file_type) in entries {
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
                hardlinks_enabled,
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
        } else {
            let file_metadata =
                materialize_regular_file(&src_path, &dst_path, warm_source, hardlinks_enabled)?;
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
    files: &[(PathBuf, PathBuf)],
    warm_source: bool,
    hardlinks_enabled: Option<&std::sync::atomic::AtomicBool>,
    workers: usize,
) -> Result<Vec<Option<std::fs::Metadata>>, LpmError> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let global_helper_cap = lpm_common::resources::effective_cpu_count().clamp(2, 8);
    let desired_helpers = workers.min(files.len()).saturating_sub(1);
    let next_index = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);

    let run_worker = || -> MaterializeWorkerResult {
        let mut local = Vec::new();
        while !failed.load(Ordering::Relaxed) {
            let idx = next_index.fetch_add(1, Ordering::Relaxed);
            let Some((src_path, dst_path)) = files.get(idx) else {
                break;
            };
            match materialize_regular_file(src_path, dst_path, warm_source, hardlinks_enabled) {
                Ok(meta) => local.push((idx, meta)),
                Err(error) => {
                    failed.store(true, Ordering::Relaxed);
                    return Err(error);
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

fn try_hardlink_readonly_file(
    src: &Path,
    dst: &Path,
    hardlinks_enabled: &std::sync::atomic::AtomicBool,
) -> Option<Option<std::fs::Metadata>> {
    use std::sync::atomic::Ordering;

    let meta = std::fs::symlink_metadata(src).ok()?;
    if !meta.is_file() || is_symlink_or_junction(&meta) {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o222 != 0 {
            let _ = std::fs::set_permissions(src, std::fs::Permissions::from_mode(mode & !0o222));
        }
    }
    #[cfg(windows)]
    {
        let mut perms = meta.permissions();
        if !perms.readonly() {
            perms.set_readonly(true);
            let _ = std::fs::set_permissions(src, perms);
        }
    }
    match std::fs::hard_link(src, dst) {
        Ok(()) => Some(std::fs::symlink_metadata(dst).ok()),
        Err(error) => {
            if error.kind() == std::io::ErrorKind::CrossesDevices {
                hardlinks_enabled.store(false, Ordering::Relaxed);
            }
            None
        }
    }
}

fn materialize_regular_file(
    src: &Path,
    dst: &Path,
    warm_source: bool,
    hardlinks_enabled: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Option<std::fs::Metadata>, LpmError> {
    if let Some(enabled) = hardlinks_enabled
        && enabled.load(std::sync::atomic::Ordering::Relaxed)
        && let Some(meta) = try_hardlink_readonly_file(src, dst, enabled)
    {
        return Ok(meta);
    }
    #[cfg(target_os = "linux")]
    {
        linux_copy::copy_file_with_metadata(src, dst, warm_source)
    }
    #[cfg(windows)]
    {
        let _ = warm_source;
        windows_copy_file_with_metadata(src, dst)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = warm_source;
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

/// Copy small regular files (`<= 64 KiB`) on Windows via open handles so we
/// can read the settled destination metadata directly from the destination
/// handle without a follow-up path stat; larger files delegate to `CopyFileExW`
/// via `std::fs::copy`.
#[cfg(windows)]
fn windows_copy_file_with_metadata(
    src: &Path,
    dst: &Path,
) -> Result<Option<std::fs::Metadata>, LpmError> {
    use std::io::{Read as _, Write as _};

    const WINDOWS_SMALL_COPY_MAX_BYTES: u64 = 64 * 1024;
    let mut source = std::fs::File::open(src).map_err(|e| {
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
        let mut destination = std::fs::OpenOptions::new()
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
            // Return `None` so the caller stats `dst` after handle close, when
            // Windows (NTFS, ReFS, SMB, shared folders) guarantees `LastWriteTime`
            // has settled.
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
    static REFLINK_BLOCKED_PAIRS: DeviceFlagSet = DeviceFlagSet::new();
    static NO_COPY_FILE_RANGE_PAIRS: DeviceFlagSet = DeviceFlagSet::new();
    static LOCAL_LINUX_FS_DEVICES: DeviceFlagSet = DeviceFlagSet::new();
    static NON_LOCAL_LINUX_FS_DEVICES: DeviceFlagSet = DeviceFlagSet::new();

    #[inline]
    fn device_pair_tag(src_dev: u64, dst_dev: u64) -> u64 {
        let mixed = src_dev.rotate_left(17) ^ dst_dev.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        DeviceFlagSet::normalize(mixed)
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
        const EXT4_SUPER_MAGIC: u64 = 0xef53;
        const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
        const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
        const TMPFS_SUPER_MAGIC: u64 = 0x0102_1994;
        const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
        let is_local = matches!(
            fs_type,
            EXT4_SUPER_MAGIC
                | XFS_SUPER_MAGIC
                | BTRFS_SUPER_MAGIC
                | TMPFS_SUPER_MAGIC
                | OVERLAYFS_SUPER_MAGIC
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
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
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
        let copied = copy_open_files(source, &mut destination, source_metadata, mode, false, None);
        if copied.is_err() {
            drop(destination);
            let _ = std::fs::remove_file(dst);
        }
        copied.map(|_| ())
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

    fn copy_open_files(
        source: &mut File,
        destination: &mut File,
        source_metadata: &Metadata,
        mode: u32,
        warm_source: bool,
        known_dst_dev: Option<u64>,
    ) -> std::io::Result<Option<Metadata>> {
        fill(
            source,
            destination,
            source_metadata,
            warm_source,
            known_dst_dev,
        )?;
        let mut dst_meta = destination.metadata()?;
        if (dst_meta.permissions().mode() & 0o7777) != mode {
            destination.set_permissions(std::fs::Permissions::from_mode(mode))?;
            dst_meta = destination.metadata()?;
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
            .custom_flags(libc::O_NOFOLLOW)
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
        );
        copied.map_err(|error| {
            drop(destination);
            let _ = std::fs::remove_file(dst);
            ("copy", error)
        })
    }

    pub(super) fn try_hardlink_readonly_at(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &CStr,
        hardlinks_enabled: &std::sync::atomic::AtomicBool,
    ) -> bool {
        use std::sync::atomic::Ordering;

        let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `src_dir_fd` is an open directory fd, `name` is NUL-terminated, and `stat_buf` is valid.
        let stat_rc = unsafe {
            libc::fstatat(
                src_dir_fd,
                name.as_ptr(),
                stat_buf.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc != 0 {
            return false;
        }
        // SAFETY: `fstatat` succeeded.
        let st = unsafe { stat_buf.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return false;
        }
        let mode = st.st_mode & 0o7777;
        if mode & 0o222 != 0 {
            // SAFETY: `src_dir_fd` is an open directory fd and `name` is NUL-terminated.
            let _ = unsafe { libc::fchmodat(src_dir_fd, name.as_ptr(), mode & !0o222, 0) };
        }
        // SAFETY: `src_dir_fd` and `dst_dir_fd` are open directory fds and `name` is NUL-terminated.
        let link_rc =
            unsafe { libc::linkat(src_dir_fd, name.as_ptr(), dst_dir_fd, name.as_ptr(), 0) };
        if link_rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EXDEV) {
            hardlinks_enabled.store(false, Ordering::Relaxed);
        }
        false
    }

    fn copy_file_at_io(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &CStr,
        warm_source: bool,
        known_dst_dev: Option<u64>,
    ) -> Result<Option<Metadata>, (&'static str, std::io::Error)> {
        // SAFETY: `src_dir_fd` is an open directory descriptor and `name` is NUL-terminated.
        let src_fd = unsafe {
            libc::openat(
                src_dir_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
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
        let mode = source_metadata.permissions().mode() & 0o7777;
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
        );
        copied.map_err(|error| {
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
    ) -> std::io::Result<()> {
        let len = source_metadata.len();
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
            let mut cached_pair: Option<u64> =
                known_dst_dev.map(|dst_dev| device_pair_tag(src_dev, dst_dev));
            let mut pair_for = || -> std::io::Result<u64> {
                if let Some(pair) = cached_pair {
                    return Ok(pair);
                }
                let dst_dev = destination.metadata()?.dev();
                let pair = device_pair_tag(src_dev, dst_dev);
                cached_pair = Some(pair);
                Ok(pair)
            };
            if (!non_reflink_device && reflink(source, destination, src_dev, &mut pair_for)?)
                || copy_file_range(source, destination, len, &mut pair_for)?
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
        pair_for: &mut impl FnMut() -> std::io::Result<u64>,
    ) -> std::io::Result<bool> {
        if NO_REFLINK_DEVICES.contains(device) {
            return Ok(false);
        }
        if REFLINK_BLOCKED_PAIRS.contains(pair_for()?) {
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
            Some(libc::EXDEV | libc::EPERM) => {
                if let Ok(pair) = pair_for() {
                    REFLINK_BLOCKED_PAIRS.insert(pair);
                }
                Ok(false)
            }
            _ => Err(error),
        }
    }

    fn copy_file_range(
        source: &File,
        destination: &File,
        len: u64,
        pair_for: &mut impl FnMut() -> std::io::Result<u64>,
    ) -> std::io::Result<bool> {
        let pair = pair_for()?;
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

    let _span = tracing::trace_span!(target: "lpm_install_timeline", "clonefile").entered();

    // SAFETY: clonefile takes two NUL-terminated C strings and a flags
    // word. Both pointers are valid for the duration of the call (the
    // CStrings outlive it), and we pass `0` for flags (no special
    // behavior). Returns 0 on success, -1 on failure.
    let result = unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
    tracing::event!(name: "clone_result", target: "lpm_install_timeline", tracing::Level::TRACE, success = result == 0);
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
            files.push((s, d));
        }

        FORCE_MATERIALIZE_SPAWN_FAILURE.with(|flag| flag.set(true));
        let res = materialize_regular_files_parallel(&files, false, None, 4);
        FORCE_MATERIALIZE_SPAWN_FAILURE.with(|flag| flag.set(false));

        let metas =
            res.expect("spawn failure must fall back to serial execution without panicking");
        assert_eq!(metas.len(), 80);
        for (idx, (_, dst_path)) in files.iter().enumerate() {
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

        let digests = materialize_into_portable_with_integrity_inner(
            &src,
            &dst_parallel,
            false,
            false,
            true,
            false,
        )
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

    #[test]
    fn portable_hardlink_materialization_seals_readonly_shares_inode_and_validates_tree() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        std::fs::create_dir_all(src.join("lib")).unwrap();
        let src_file = src.join("lib/index.js");
        std::fs::write(&src_file, b"export const ok = true;\n").unwrap();

        let digests =
            materialize_into_portable_with_integrity_inner(&src, &dst, false, false, false, true)
                .expect("hardlink materialization must succeed");
        let recomputed = crate::v2::tree_hash::compute_tree_metadata_integrity(&dst)
            .expect("recomputed tree metadata hash");
        assert_eq!(digests.metadata, recomputed);

        let dst_file = dst.join("lib/index.js");
        assert_eq!(
            std::fs::read(&dst_file).unwrap(),
            b"export const ok = true;\n"
        );
        let dst_meta = std::fs::symlink_metadata(&dst_file).unwrap();
        assert!(
            dst_meta.permissions().readonly(),
            "hardlinked file must be sealed read-only to protect object store"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let src_meta = std::fs::symlink_metadata(&src_file).unwrap();
            assert_eq!(src_meta.ino(), dst_meta.ino());
            assert_eq!(dst_meta.nlink(), 2);
        }
    }
}
