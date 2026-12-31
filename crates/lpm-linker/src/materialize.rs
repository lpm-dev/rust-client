use crate::platform::create_fs_symlink;
use lpm_common::LpmError;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

#[cfg(any(target_os = "linux", windows))]
struct IntraPkgHelperSlots {
    count: usize,
}

#[cfg(any(target_os = "linux", windows))]
impl IntraPkgHelperSlots {
    fn active_counter() -> &'static std::sync::atomic::AtomicUsize {
        static ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        &ACTIVE
    }

    fn acquire(desired: usize) -> Self {
        use std::sync::atomic::Ordering;
        if desired == 0 {
            return Self { count: 0 };
        }
        #[cfg(target_os = "linux")]
        let max_helpers = linux_helper_pool::worker_count();
        #[cfg(not(target_os = "linux"))]
        let max_helpers = lpm_common::resources::effective_cpu_count().clamp(2, 8);
        let counter = Self::active_counter();
        let mut acquired = 0usize;
        while acquired < desired {
            let current = counter.load(Ordering::Relaxed);
            if current >= max_helpers {
                break;
            }
            let take = (desired - acquired).min(max_helpers - current);
            if counter
                .compare_exchange_weak(current, current + take, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                acquired += take;
            }
        }
        Self { count: acquired }
    }
}

#[cfg(any(target_os = "linux", windows))]
impl Drop for IntraPkgHelperSlots {
    fn drop(&mut self) {
        if self.count > 0 {
            Self::active_counter().fetch_sub(self.count, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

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

/// Pre-computed per-install / per-object hints to avoid repeated per-package
/// syscalls (`geteuid`, `stat`, `dir_supports_reflink`, per-file `fstatat`, and
/// macOS post-`clonefile` `chmod`/marker `lstat`s).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProjectMaterializeHints {
    /// True when the global store object's regular files are known immutable
    /// (`0o444`/`0o555` on Linux, or No-Write-Data DACL on Windows NTFS).
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    pub(crate) source_known_readonly: bool,
    /// True when the global store object has no internal `.lpm-*`/`.integrity`
    /// markers inside its tree and (on macOS) already carries `0o755` root mode.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) clean_package_root: bool,
    /// True when CoW reflinks / `clonefile` / ReFS block clones are permitted
    /// (`false` under `package-import-method = copy`).
    pub(crate) allow_reflink: bool,
    /// True when the macOS source object directory was verified owner-writable
    /// (`mode & 0o200 != 0`) so post-`clonefile` root `lstat` can be skipped.
    #[cfg(target_os = "macos")]
    pub(crate) object_dir_owner_writable: bool,
    #[cfg(target_os = "linux")]
    pub(crate) linux_src_dev: Option<u64>,
    #[cfg(target_os = "linux")]
    pub(crate) linux_dst_dev: Option<u64>,
    /// Pre-opened destination package root directory fd on Linux (created via
    /// `mkdirat` from cached `vstore_fd`), letting materialization skip
    /// `create_dir_all(dst)` and `open(dst)`.
    #[cfg(target_os = "linux")]
    pub(crate) linux_dst_base_fd: Option<std::os::fd::RawFd>,
    #[cfg(windows)]
    pub(crate) windows_refs_support: Option<Option<Option<u64>>>,
}

impl Default for ProjectMaterializeHints {
    fn default() -> Self {
        Self {
            source_known_readonly: false,
            clean_package_root: false,
            allow_reflink: true,
            #[cfg(target_os = "macos")]
            object_dir_owner_writable: false,
            #[cfg(target_os = "linux")]
            linux_src_dev: None,
            #[cfg(target_os = "linux")]
            linux_dst_dev: None,
            #[cfg(target_os = "linux")]
            linux_dst_base_fd: None,
            #[cfg(windows)]
            windows_refs_support: None,
        }
    }
}

/// Regular-file tallies observed during file-by-file linking or copying,
/// excluding optional root OS metadata files (`.DS_Store`, `Thumbs.db`,
/// `desktop.ini`) to match the non-junk extraction expectations.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) struct MaterializedFileCounts {
    pub(crate) non_junk_files: u64,
    pub(crate) non_junk_bytes: Option<u64>,
}

#[cfg(any(target_os = "linux", windows))]
impl MaterializedFileCounts {
    pub(crate) fn matches_expected(&self, expected_files: u64, expected_bytes: u64) -> bool {
        self.non_junk_files == expected_files
            && self.non_junk_bytes.is_none_or(|b| b == expected_bytes)
    }

    pub(crate) fn total_files(&self) -> u64 {
        self.non_junk_files
    }

    pub(crate) fn total_bytes(&self) -> Option<u64> {
        self.non_junk_bytes
    }
}

/// Materialized regular-file tally observed during file-by-file linking or
/// copying (`Some(MaterializedFileCounts)`), or `None` when a whole-directory
/// clone (`clonefile`) bypassed per-file traversal.
pub(crate) type MaterializedFileTally = Option<MaterializedFileCounts>;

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
/// - Windows: ReFS block clone when supported; immutable No-Write-Data DACL
///   NTFS hardlinks when `allow_hardlinks && source_known_readonly`; else detached file copy.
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
    hints: ProjectMaterializeHints,
) -> Result<MaterializedFileTally, LpmError> {
    #[cfg(target_os = "linux")]
    {
        // Always filter `excluded_root_names` on the root readdir (5 short
        // in-memory string compares) so backfilled markers like
        // `.lpm-security.json` can never leak into `node_modules/`.
        materialize_project_package_dir_linux(
            src,
            dst,
            allow_hardlinks,
            warm_source,
            excluded_root_names,
            hints,
        )
    }
    #[cfg(windows)]
    {
        materialize_project_package_dir_windows(
            src,
            dst,
            allow_hardlinks,
            warm_source,
            excluded_root_names,
            hints,
        )
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = allow_hardlinks;
        materialize_dir_recursive_with_hints(
            src,
            dst,
            false,
            false,
            warm_source,
            excluded_root_names,
            hints.clean_package_root,
            hints.allow_reflink,
            #[cfg(target_os = "macos")]
            hints.object_dir_owner_writable,
        )?;
        Ok(None)
    }
}

#[cfg(windows)]
fn materialize_project_package_dir_windows(
    src: &Path,
    dst: &Path,
    allow_hardlinks: bool,
    warm_source: bool,
    excluded_root_names: &[&str],
    hints: ProjectMaterializeHints,
) -> Result<MaterializedFileTally, LpmError> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    #[derive(Clone, Copy)]
    struct WinWalkCfg<'a> {
        windows_verify_immutable: bool,
        warm_source: bool,
        refs_support: Option<Option<u64>>,
        allow_hardlinks: &'a AtomicBool,
        observed_files: &'a AtomicU64,
        observed_bytes: &'a AtomicU64,
    }

    fn process_single_dir_win(
        src: &Path,
        dst: &Path,
        cfg: WinWalkCfg<'_>,
        excluded_root_names: &[&str],
    ) -> Result<Vec<(PathBuf, PathBuf)>, LpmError> {
        let src_meta = std::fs::symlink_metadata(src)?;
        if !src_meta.is_dir() || lpm_common::is_symlink_or_junction(&src_meta) {
            return Err(LpmError::Store(format!(
                "refusing to follow symlink or non-directory while linking package store entry: {}",
                src.display()
            )));
        }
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
        let mut subdirs = Vec::new();
        let mut src_buf = PathBuf::with_capacity(src.as_os_str().len() + 64);
        src_buf.push(src);
        let mut dst_buf = PathBuf::with_capacity(dst.as_os_str().len() + 64);
        dst_buf.push(dst);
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
            src_buf.push(&file_name);
            dst_buf.push(&file_name);
            let file_type = entry.file_type()?;
            let entry_meta = entry.metadata()?;
            if file_type.is_symlink() || lpm_common::is_symlink_or_junction(&entry_meta) {
                let bad = src_buf.display().to_string();
                src_buf.pop();
                dst_buf.pop();
                return Err(LpmError::Store(format!(
                    "refusing to follow symlink while linking package store entry: {bad}"
                )));
            } else if file_type.is_dir() {
                subdirs.push((src_buf.clone(), dst_buf.clone()));
            } else if file_type.is_file() {
                let can_try_hardlink = cfg.allow_hardlinks.load(Ordering::Relaxed);
                let file_len = entry_meta.len();
                let known_len = Some(file_len);
                let is_root_os_junk = !excluded_root_names.is_empty()
                    && file_name
                        .to_str()
                        .is_some_and(|n| matches!(n, ".DS_Store" | "Thumbs.db" | "desktop.ini"));
                if !is_root_os_junk {
                    cfg.observed_files.fetch_add(1, Ordering::Relaxed);
                    cfg.observed_bytes.fetch_add(file_len, Ordering::Relaxed);
                }
                let file_can_hardlink = can_try_hardlink
                    && (!cfg.windows_verify_immutable
                        || (!entry_meta.permissions().readonly()
                            && !lpm_common::windows_file_is_writable_nofollow(&src_buf)));
                if !file_can_hardlink {
                    copy_regular_file(
                        &src_buf,
                        &dst_buf,
                        cfg.warm_source,
                        cfg.refs_support,
                        known_len,
                        cfg.refs_support.is_some(),
                    )?;
                } else if let Err(e) = std::fs::hard_link(&src_buf, &dst_buf) {
                    let is_cross_device = e.kind() == std::io::ErrorKind::CrossesDevices;
                    if is_cross_device {
                        cfg.allow_hardlinks.store(false, Ordering::Relaxed);
                    }
                    tracing::trace!(
                        src = %src_buf.display(),
                        dst = %dst_buf.display(),
                        error = %e,
                        "link_dir_recursive: hardlink failed, falling back to copy",
                    );
                    copy_regular_file(
                        &src_buf,
                        &dst_buf,
                        false,
                        if is_cross_device {
                            None
                        } else {
                            cfg.refs_support
                        },
                        known_len,
                        !is_cross_device && cfg.refs_support.is_some(),
                    )?;
                }
            }
            src_buf.pop();
            dst_buf.pop();
        }
        Ok(subdirs)
    }

    std::fs::create_dir_all(dst)?;
    let refs_support = if !hints.allow_reflink {
        None
    } else {
        hints
            .windows_refs_support
            .unwrap_or_else(|| lpm_store::v2::windows_pair_refs_support(src, dst))
    };
    let effective_hardlinks = allow_hardlinks && refs_support.is_none();
    let allow_hardlinks_atomic = AtomicBool::new(effective_hardlinks);
    let observed_files = AtomicU64::new(0);
    let observed_bytes = AtomicU64::new(0);
    let finish_tally = || {
        Some(MaterializedFileCounts {
            non_junk_files: observed_files.load(Ordering::Relaxed),
            non_junk_bytes: Some(observed_bytes.load(Ordering::Relaxed)),
        })
    };
    let cfg = WinWalkCfg {
        windows_verify_immutable: effective_hardlinks && !hints.source_known_readonly,
        warm_source,
        refs_support,
        allow_hardlinks: &allow_hardlinks_atomic,
        observed_files: &observed_files,
        observed_bytes: &observed_bytes,
    };

    let depth1 = process_single_dir_win(src, dst, cfg, excluded_root_names)?;
    if depth1.is_empty() {
        return Ok(finish_tally());
    }

    const INTRA_PKG_PARALLEL_MIN_QUEUED_DIRS: usize = 12;
    let mut stack = depth1;
    while stack.len() < INTRA_PKG_PARALLEL_MIN_QUEUED_DIRS {
        let Some((s, d)) = stack.pop() else {
            return Ok(finish_tally());
        };
        let kids = process_single_dir_win(&s, &d, cfg, &[])?;
        stack.extend(kids);
    }

    struct WinDirQueue {
        items: Vec<(PathBuf, PathBuf)>,
        pending: usize,
        err: Option<LpmError>,
    }
    let init_len = stack.len();
    let queue = std::sync::Mutex::new(WinDirQueue {
        items: stack,
        pending: init_len,
        err: None,
    });
    let cv = std::sync::Condvar::new();
    let drain = || {
        struct WinPendingPanicGuard<'a> {
            queue: &'a std::sync::Mutex<WinDirQueue>,
            cv: &'a std::sync::Condvar,
            armed: bool,
        }
        impl Drop for WinPendingPanicGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut g = self
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if g.err.is_none() {
                        g.err = Some(LpmError::Store(
                            "directory materialization worker panicked".to_owned(),
                        ));
                    }
                    g.pending = g.pending.saturating_sub(1);
                    self.cv.notify_all();
                }
            }
        }
        loop {
            let (s, d) = {
                let mut g = queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    if g.err.is_some() || g.pending == 0 {
                        cv.notify_all();
                        return;
                    }
                    if let Some(pair) = g.items.pop() {
                        break pair;
                    }
                    g = cv
                        .wait(g)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            let mut panic_guard = WinPendingPanicGuard {
                queue: &queue,
                cv: &cv,
                armed: true,
            };
            let res = process_single_dir_win(&s, &d, cfg, &[]);
            // Inner lock block so `g` always drops BEFORE `panic_guard` on unwind.
            {
                let mut g = queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match res {
                    Ok(kids) => {
                        let added = kids.len();
                        if added > 0 {
                            g.items.reserve(added);
                            g.items.extend(kids);
                            g.pending += added;
                        }
                        g.pending -= 1;
                        if added > 0 || g.pending == 0 {
                            cv.notify_all();
                        }
                    }
                    Err(err) => {
                        if g.err.is_none() {
                            g.err = Some(err);
                        }
                        g.pending -= 1;
                        cv.notify_all();
                    }
                }
                panic_guard.armed = false;
            }
        }
    };

    let desired_helpers = lpm_common::resources::effective_cpu_count()
        .clamp(1, 4)
        .saturating_sub(1);
    let helper_slots = IntraPkgHelperSlots::acquire(desired_helpers);
    if helper_slots.count == 0 {
        drain();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..helper_slots.count {
                let _ = std::thread::Builder::new().spawn_scoped(scope, drain);
            }
            drain();
        });
    }
    drop(helper_slots);
    if let Some(err) = queue
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .err
    {
        return Err(err);
    }
    Ok(finish_tally())
}

#[cfg(target_os = "linux")]
mod linux_helper_pool {
    use std::collections::VecDeque;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, OnceLock};

    struct ScopeCompletionState {
        remaining: usize,
        panicked: bool,
    }

    struct ScopeCompletion {
        state: Mutex<ScopeCompletionState>,
        cv: Condvar,
    }

    struct ScopedJob {
        scope_id: u64,
        func: fn(*const ()),
        data: *const (),
        completion: Arc<ScopeCompletion>,
    }

    // SAFETY: `ScopedJob` carries a pointer to a `Sync` closure `work: &F`
    // that stays alive on the submitting thread's stack until
    // `ScopeGuard::drop` observes `completion.state.remaining == 0` under
    // `completion.state` mutex. The completion latch itself lives on the heap
    // in `Arc<ScopeCompletion>` so workers never touch stack memory after
    // decrementing `remaining` or unlocking the futex.
    unsafe impl Send for ScopedJob {}

    struct PoolState {
        queue: Mutex<VecDeque<ScopedJob>>,
        cv: Condvar,
        worker_count: AtomicUsize,
        next_scope_id: AtomicU64,
    }

    fn pool() -> &'static PoolState {
        static POOL: OnceLock<&'static PoolState> = OnceLock::new();
        POOL.get_or_init(|| {
            let max_workers = lpm_common::resources::effective_cpu_count()
                .clamp(1, 4)
                .saturating_sub(1);
            let state: &'static PoolState = Box::leak(Box::new(PoolState {
                queue: Mutex::new(VecDeque::new()),
                cv: Condvar::new(),
                worker_count: AtomicUsize::new(0),
                next_scope_id: AtomicU64::new(1),
            }));
            let mut spawned = 0usize;
            for idx in 0..max_workers {
                let res = std::thread::Builder::new()
                    .name(format!("lpm-mat-helper-{idx}"))
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        loop {
                            let job = {
                                let mut q = state
                                    .queue
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                loop {
                                    if let Some(job) = q.pop_front() {
                                        break job;
                                    }
                                    q = state
                                        .cv
                                        .wait(q)
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                }
                            };
                            let panicked = catch_unwind(AssertUnwindSafe(|| {
                                (job.func)(job.data);
                            }))
                            .is_err();
                            let mut comp = job
                                .completion
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if panicked {
                                comp.panicked = true;
                            }
                            comp.remaining -= 1;
                            if comp.remaining == 0 {
                                job.completion.cv.notify_one();
                            }
                            // `job.completion` (Arc) stays alive until after `comp` drops.
                        }
                    });
                if res.is_ok() {
                    spawned += 1;
                }
            }
            state.worker_count.store(spawned, Ordering::Release);
            state
        })
    }

    pub(super) fn worker_count() -> usize {
        pool().worker_count.load(Ordering::Acquire)
    }

    pub(super) fn run_with_helpers<F: Fn() + Sync>(
        helper_count: usize,
        work: &F,
    ) -> Result<(), lpm_common::LpmError> {
        let state = pool();
        let dispatch = helper_count.min(state.worker_count.load(Ordering::Acquire));
        if dispatch == 0 {
            work();
            return Ok(());
        }
        fn invoke<F: Fn() + Sync>(ptr: *const ()) {
            // SAFETY: `ptr` points to `work: &F` which outlives `ScopeGuard::drop`.
            let f = unsafe { &*(ptr as *const F) };
            f();
        }
        let scope_id = state.next_scope_id.fetch_add(1, Ordering::Relaxed);
        let completion = Arc::new(ScopeCompletion {
            state: Mutex::new(ScopeCompletionState {
                remaining: dispatch,
                panicked: false,
            }),
            cv: Condvar::new(),
        });
        struct ScopeGuard {
            state: &'static PoolState,
            scope_id: u64,
            completion: Arc<ScopeCompletion>,
        }
        impl Drop for ScopeGuard {
            fn drop(&mut self) {
                // Cancel any unclaimed jobs for this scope first so a finishing
                // package never blocks behind another package occupying workers.
                let cancelled = {
                    let mut q = self
                        .state
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let before = q.len();
                    q.retain(|job| job.scope_id != self.scope_id);
                    before - q.len()
                };
                let mut comp = self
                    .completion
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                comp.remaining -= cancelled;
                while comp.remaining != 0 {
                    comp = self
                        .completion
                        .cv
                        .wait(comp)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
        }
        {
            let mut q = state
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.reserve(dispatch);
            for _ in 0..dispatch {
                q.push_back(ScopedJob {
                    scope_id,
                    func: invoke::<F>,
                    data: (work as *const F).cast::<()>(),
                    completion: Arc::clone(&completion),
                });
            }
            if dispatch == 1 {
                state.cv.notify_one();
            } else {
                state.cv.notify_all();
            }
        }
        // Arm the guard only after all jobs are enqueued so an allocation panic
        // during `q.reserve` cannot deadlock waiting on unenqueued jobs.
        let guard = ScopeGuard {
            state,
            scope_id,
            completion: Arc::clone(&completion),
        };
        work();
        drop(guard);
        let panicked = completion
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .panicked;
        if panicked {
            return Err(lpm_common::LpmError::Store(
                "directory materialization worker panicked".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn materialize_project_package_dir_linux(
    src: &Path,
    dst: &Path,
    allow_hardlinks: bool,
    warm_source: bool,
    excluded_root_names: &[&str],
    hints: ProjectMaterializeHints,
) -> Result<MaterializedFileTally, LpmError> {
    use std::cell::RefCell;
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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

    fn open_dir_at_fd(base_fd: libc::c_int, rel: &CStr) -> Result<OwnedFd, LpmError> {
        // SAFETY: `base_fd` is a live open directory fd and `rel` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                base_fd,
                rel.as_ptr(),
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

    #[derive(Clone, Copy)]
    struct WalkCfg<'a> {
        dst_dev: u64,
        warm_source: bool,
        allow_reflink: bool,
        source_known_readonly: bool,
        use_hardlinks: &'a AtomicBool,
        observed_files: &'a AtomicU64,
        observed_bytes: &'a AtomicU64,
        all_sizes_observed: &'a AtomicBool,
    }

    thread_local! {
        // 8-byte aligned 32 KiB buffer matching `struct linux_dirent64` alignment.
        static GETDENTS_BUF: RefCell<Vec<u64>> = RefCell::new(vec![0u64; 4096]);
    }

    fn process_single_dir(
        src_fd: libc::c_int,
        dst_fd: libc::c_int,
        dst_prefix: Option<&CStr>,
        cfg: WalkCfg<'_>,
        excluded_root_names: &[&str],
    ) -> Result<Vec<CString>, LpmError> {
        let mut child_dirs: Vec<CString> = Vec::new();
        let mut lazy_copy_dst_fd: Option<OwnedFd> = None;
        let mut dst_rel_buf = [0u8; 384];
        let dst_prefix_base_len = match dst_prefix {
            Some(prefix) => {
                let bytes = prefix.to_bytes();
                if bytes.len() + 1 >= dst_rel_buf.len() {
                    return Err(LpmError::Store(
                        "relative destination prefix exceeds buffer capacity".to_owned(),
                    ));
                }
                dst_rel_buf[..bytes.len()].copy_from_slice(bytes);
                dst_rel_buf[bytes.len()] = b'/';
                bytes.len() + 1
            }
            None => 0,
        };
        GETDENTS_BUF.with(|cell| -> Result<(), LpmError> {
            let mut buf_words = cell.borrow_mut();
            let buf_bytes_len = buf_words.len() * std::mem::size_of::<u64>();
            loop {
                // SAFETY: `src_fd` is a live open directory fd and `buf_words`
                // provides `buf_bytes_len` writable 8-byte-aligned bytes.
                let nread = unsafe {
                    libc::syscall(
                        libc::SYS_getdents64,
                        src_fd,
                        buf_words.as_mut_ptr().cast::<u8>(),
                        buf_bytes_len,
                    )
                };
                if nread < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(LpmError::Io(err));
                }
                if nread == 0 {
                    break;
                }
                let nread = nread as usize;
                if nread > buf_bytes_len {
                    return Err(LpmError::Store(
                        "malformed getdents64 return size exceeding buffer".to_owned(),
                    ));
                }
                // SAFETY: `buf_words` is initialized (`u64`) for `buf_bytes_len` bytes.
                let buf =
                    unsafe { std::slice::from_raw_parts(buf_words.as_ptr().cast::<u8>(), nread) };
                let mut pos = 0usize;
                // `struct linux_dirent64`:
                //   0..8:  d_ino (u64)
                //   8..16: d_off (i64)
                //  16..18: d_reclen (u16)
                //  18:     d_type (u8)
                //  19..:   d_name (NUL-terminated)
                while pos + 19 <= nread {
                    let reclen = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
                    if reclen < 20 || pos + reclen > nread {
                        return Err(LpmError::Store(
                            "malformed getdents64 directory entry record length".to_owned(),
                        ));
                    }
                    let mut d_type = buf[pos + 18];
                    let name_slice = &buf[pos + 19..pos + reclen];
                    let c_name = CStr::from_bytes_until_nul(name_slice).map_err(|_| {
                        LpmError::Store(
                            "unterminated directory entry name from getdents64".to_owned(),
                        )
                    })?;
                    pos += reclen;

                    let name_bytes = c_name.to_bytes();
                    if name_bytes == b"." || name_bytes == b".." {
                        continue;
                    }
                    if name_bytes.is_empty() || name_bytes.contains(&b'/') {
                        return Err(LpmError::Store(
                            "malformed getdents64 directory entry name".to_owned(),
                        ));
                    }
                    if !excluded_root_names.is_empty()
                        && std::str::from_utf8(name_bytes)
                            .is_ok_and(|name| excluded_root_names.contains(&name))
                    {
                        continue;
                    }
                    let mut cached_stat: Option<libc::stat> = None;
                    if d_type == libc::DT_UNKNOWN {
                        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                        // SAFETY: `src_fd` is live, `c_name` is NUL-terminated, `st` is writable.
                        if unsafe {
                            libc::fstatat(
                                src_fd,
                                c_name.as_ptr(),
                                st.as_mut_ptr(),
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        } != 0
                        {
                            return Err(LpmError::Io(std::io::Error::last_os_error()));
                        }
                        // SAFETY: `fstatat` initialized `st`.
                        let st = unsafe { st.assume_init() };
                        d_type = match st.st_mode & libc::S_IFMT {
                            libc::S_IFDIR => libc::DT_DIR,
                            libc::S_IFREG => libc::DT_REG,
                            libc::S_IFLNK => libc::DT_LNK,
                            _ => libc::DT_UNKNOWN,
                        };
                        cached_stat = Some(st);
                    }

                    let mut dst_rel_overflow: Option<CString> = None;
                    let dst_entry_ptr = if dst_prefix_base_len > 0 {
                        let needed = dst_prefix_base_len + name_bytes.len() + 1;
                        if needed <= dst_rel_buf.len() {
                            dst_rel_buf[dst_prefix_base_len..dst_prefix_base_len + name_bytes.len()]
                                .copy_from_slice(name_bytes);
                            dst_rel_buf[dst_prefix_base_len + name_bytes.len()] = 0;
                            dst_rel_buf.as_ptr().cast::<libc::c_char>()
                        } else {
                            let mut v = Vec::with_capacity(needed);
                            v.extend_from_slice(&dst_rel_buf[..dst_prefix_base_len]);
                            v.extend_from_slice(name_bytes);
                            let cs = CString::new(v).map_err(|_| {
                                LpmError::Store(
                                    "invalid NUL byte in destination relative path".to_owned(),
                                )
                            })?;
                            dst_rel_overflow.insert(cs).as_ptr()
                        }
                    } else {
                        c_name.as_ptr()
                    };

                    if d_type == libc::DT_DIR {
                        // SAFETY: `dst_fd` is a live directory fd and `dst_entry_ptr` is NUL-terminated.
                        let rc = unsafe { libc::mkdirat(dst_fd, dst_entry_ptr, 0o755) };
                        if rc != 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() != std::io::ErrorKind::AlreadyExists {
                                return Err(err.into());
                            }
                            // SAFETY: `dst_fd` is a live directory fd and `dst_entry_ptr` is NUL-terminated.
                            let verify_fd = unsafe {
                                libc::openat(
                                    dst_fd,
                                    dst_entry_ptr,
                                    libc::O_RDONLY
                                        | libc::O_DIRECTORY
                                        | libc::O_NOFOLLOW
                                        | libc::O_CLOEXEC,
                                )
                            };
                            if verify_fd < 0 {
                                let open_err = std::io::Error::last_os_error();
                                return Err(LpmError::Store(format!(
                                    "refusing to follow symlink or non-directory at destination: {} ({open_err})",
                                    String::from_utf8_lossy(name_bytes)
                                )));
                            }
                            // SAFETY: `verify_fd` is a newly opened descriptor owned exclusively here.
                            unsafe {
                                libc::close(verify_fd);
                            }
                        }
                        child_dirs.push(c_name.to_owned());
                    } else if d_type == libc::DT_LNK {
                        return Err(LpmError::Store(format!(
                            "refusing to follow symlink while linking package store entry: {}",
                            String::from_utf8_lossy(name_bytes)
                        )));
                    } else if d_type == libc::DT_REG {
                        let is_root_os_junk = !excluded_root_names.is_empty()
                            && matches!(name_bytes, b".DS_Store" | b"Thumbs.db" | b"desktop.ini");
                        let mut observed_len: Option<u64> =
                            cached_stat.map(|st| st.st_size.max(0) as u64);
                        let mut linked = false;
                        if cfg.use_hardlinks.load(Ordering::Relaxed) {
                            let can_link = if cfg.source_known_readonly {
                                true
                            } else {
                                let st = match cached_stat {
                                    Some(st) => Some(st),
                                    None => {
                                        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                                        // SAFETY: `src_fd` is live, `c_name` is NUL-terminated, `st` is writable.
                                        (unsafe {
                                            libc::fstatat(
                                                src_fd,
                                                c_name.as_ptr(),
                                                st.as_mut_ptr(),
                                                libc::AT_SYMLINK_NOFOLLOW,
                                            )
                                        } == 0)
                                            .then(|| unsafe { st.assume_init() })
                                    }
                                };
                                if let Some(st) = st {
                                    observed_len = Some(st.st_size.max(0) as u64);
                                }
                                st.is_some_and(|st| {
                                    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                        && (st.st_mode & 0o222) == 0
                                })
                            };
                            if can_link {
                                // SAFETY: both directory fds are live and both names are NUL-terminated.
                                let rc = unsafe {
                                    libc::linkat(src_fd, c_name.as_ptr(), dst_fd, dst_entry_ptr, 0)
                                };
                                if rc == 0 {
                                    linked = true;
                                } else {
                                    let err = std::io::Error::last_os_error();
                                    if linkat_error_latches_hardlinks_off(err.raw_os_error()) {
                                        cfg.use_hardlinks.store(false, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        if !linked {
                            let copy_dst_fd = if let Some(prefix) = dst_prefix {
                                if lazy_copy_dst_fd.is_none() {
                                    lazy_copy_dst_fd = Some(open_dir_at_fd(dst_fd, prefix)?);
                                }
                                lazy_copy_dst_fd
                                    .as_ref()
                                    .expect("opened lazy dst fd")
                                    .as_raw_fd()
                            } else {
                                dst_fd
                            };
                            let copied_len =
                                lpm_store::v2::linux_copy_file_at_writable_io_with_reflink(
                                    src_fd,
                                    copy_dst_fd,
                                    c_name,
                                    cfg.warm_source,
                                    Some(cfg.dst_dev),
                                    cfg.allow_reflink,
                                )?;
                            observed_len = Some(copied_len);
                        }
                        if !is_root_os_junk {
                            cfg.observed_files.fetch_add(1, Ordering::Relaxed);
                            match observed_len {
                                Some(len) => {
                                    cfg.observed_bytes.fetch_add(len, Ordering::Relaxed);
                                }
                                None => {
                                    cfg.all_sizes_observed.store(false, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
                if pos != nread {
                    return Err(LpmError::Store(
                        "truncated trailing bytes in getdents64 buffer".to_owned(),
                    ));
                }
            }
            Ok(())
        })?;
        Ok(child_dirs)
    }

    let root_src_fd = open_dir_fd(src)?;
    let root_dst_owned = match hints.linux_dst_base_fd {
        Some(_) => None,
        None => {
            std::fs::create_dir_all(dst)?;
            Some(open_dir_fd(dst)?)
        }
    };
    let root_dst_raw_fd = hints
        .linux_dst_base_fd
        .unwrap_or_else(|| root_dst_owned.as_ref().expect("opened dst fd").as_raw_fd());
    let src_dev = match hints.linux_src_dev {
        Some(dev) => dev,
        None => stat_fd(root_src_fd.as_raw_fd())?.st_dev as u64,
    };
    let dst_dev = match hints.linux_dst_dev {
        Some(dev) => dev,
        None => stat_fd(root_dst_raw_fd)?.st_dev as u64,
    };
    let use_hardlinks = AtomicBool::new(should_use_linux_hardlinks(
        allow_hardlinks,
        src_dev,
        dst_dev,
    ));
    let observed_files = AtomicU64::new(0);
    let observed_bytes = AtomicU64::new(0);
    let all_sizes_observed = AtomicBool::new(true);
    let cfg = WalkCfg {
        dst_dev,
        warm_source,
        allow_reflink: hints.allow_reflink,
        source_known_readonly: hints.source_known_readonly,
        use_hardlinks: &use_hardlinks,
        observed_files: &observed_files,
        observed_bytes: &observed_bytes,
        all_sizes_observed: &all_sizes_observed,
    };

    let finish_tally = || {
        let sizes_ok = all_sizes_observed.load(Ordering::Relaxed);
        Some(MaterializedFileCounts {
            non_junk_files: observed_files.load(Ordering::Relaxed),
            non_junk_bytes: sizes_ok.then(|| observed_bytes.load(Ordering::Relaxed)),
        })
    };

    let depth1 = process_single_dir(
        root_src_fd.as_raw_fd(),
        root_dst_raw_fd,
        None,
        cfg,
        excluded_root_names,
    )?;
    if depth1.is_empty() {
        return Ok(finish_tally());
    }

    let root_src_raw_fd = root_src_fd.as_raw_fd();
    let process_rel_dir = |rel: &CString| -> Result<Vec<CString>, LpmError> {
        let sfd = open_dir_at_fd(root_src_raw_fd, rel)?;
        let rel_bytes = rel.as_bytes();
        let kids = if cfg.use_hardlinks.load(Ordering::Relaxed) && rel_bytes.len() <= 96 {
            process_single_dir(
                sfd.as_raw_fd(),
                root_dst_raw_fd,
                Some(rel.as_c_str()),
                cfg,
                &[],
            )?
        } else {
            let dfd = open_dir_at_fd(root_dst_raw_fd, rel)?;
            process_single_dir(sfd.as_raw_fd(), dfd.as_raw_fd(), None, cfg, &[])?
        };
        let mut kid_rels = Vec::with_capacity(kids.len());
        for kid in &kids {
            let kid_bytes = kid.as_bytes();
            let mut joined = Vec::with_capacity(rel_bytes.len() + 1 + kid_bytes.len());
            joined.extend_from_slice(rel_bytes);
            joined.push(b'/');
            joined.extend_from_slice(kid_bytes);
            let c_joined = CString::new(joined).map_err(|_| {
                LpmError::Store("invalid NUL byte in child relative path".to_owned())
            })?;
            kid_rels.push(c_joined);
        }
        Ok(kid_rels)
    };

    const INTRA_PKG_PARALLEL_MIN_QUEUED_DIRS: usize = 32;
    let mut stack = depth1;
    while stack.len() < INTRA_PKG_PARALLEL_MIN_QUEUED_DIRS {
        let Some(rel) = stack.pop() else {
            return Ok(finish_tally());
        };
        let kid_rels = process_rel_dir(&rel)?;
        stack.extend(kid_rels);
    }

    // Shared per-directory work queue using paths relative to `root_src_fd` /
    // `root_dst_raw_fd` so every subdir opens via `openat` without repeating
    // root-to-leaf path traversal and keeps open FDs bounded regardless of depth.
    struct DirQueue {
        items: Vec<CString>,
        pending: usize,
        err: Option<LpmError>,
    }
    let init_len = stack.len();
    let queue = std::sync::Mutex::new(DirQueue {
        items: stack,
        pending: init_len,
        err: None,
    });
    let cv = std::sync::Condvar::new();

    let drain = || {
        // Guard against panic while `g.pending` counts a popped item so
        // sibling workers and the submitting thread never deadlock in `cv.wait`.
        struct PendingPanicGuard<'a> {
            queue: &'a std::sync::Mutex<DirQueue>,
            cv: &'a std::sync::Condvar,
            armed: bool,
        }
        impl Drop for PendingPanicGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut g = self
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if g.err.is_none() {
                        g.err = Some(LpmError::Store(
                            "directory materialization worker panicked".to_owned(),
                        ));
                    }
                    g.pending = g.pending.saturating_sub(1);
                    self.cv.notify_all();
                }
            }
        }
        loop {
            let rel = {
                let mut g = queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    if g.err.is_some() || g.pending == 0 {
                        cv.notify_all();
                        return;
                    }
                    if let Some(item) = g.items.pop() {
                        break item;
                    }
                    g = cv
                        .wait(g)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            let mut panic_guard = PendingPanicGuard {
                queue: &queue,
                cv: &cv,
                armed: true,
            };
            let res = process_rel_dir(&rel);
            // Inner lock block so `g` always drops BEFORE `panic_guard` on unwind,
            // preventing self-deadlock on the non-reentrant `std::sync::Mutex`.
            {
                let mut g = queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match res {
                    Ok(kid_rels) => {
                        let added = kid_rels.len();
                        if added > 0 {
                            g.items.reserve(added);
                            g.items.extend(kid_rels);
                            g.pending += added;
                        }
                        g.pending -= 1;
                        if added > 0 || g.pending == 0 {
                            cv.notify_all();
                        }
                    }
                    Err(e) => {
                        if g.err.is_none() {
                            g.err = Some(e);
                        }
                        g.pending -= 1;
                        cv.notify_all();
                    }
                }
                panic_guard.armed = false;
            }
        }
    };

    let desired_helpers = lpm_common::resources::effective_cpu_count()
        .clamp(1, 4)
        .saturating_sub(1);
    let helper_slots = IntraPkgHelperSlots::acquire(desired_helpers);
    let helper_res = if helper_slots.count == 0 {
        drain();
        Ok(())
    } else {
        linux_helper_pool::run_with_helpers(helper_slots.count, &drain)
    };
    drop(helper_slots);
    if let Some(err) = queue
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .err
    {
        return Err(err);
    }
    helper_res?;
    Ok(finish_tally())
}

#[cfg(target_os = "linux")]
#[inline]
fn linkat_error_latches_hardlinks_off(raw_errno: Option<i32>) -> bool {
    matches!(
        raw_errno,
        Some(libc::EXDEV | libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM)
    )
}

#[cfg(target_os = "linux")]
#[inline]
fn should_use_linux_hardlinks(allow_hardlinks: bool, src_dev: u64, dst_dev: u64) -> bool {
    allow_hardlinks && src_dev == dst_dev
}

fn materialize_dir_recursive(
    src: &Path,
    dst: &Path,
    allow_hardlinks: bool,
    warm_source: bool,
    excluded_root_names: &[&str],
) -> Result<(), LpmError> {
    materialize_dir_recursive_with_hints(
        src,
        dst,
        allow_hardlinks,
        false,
        warm_source,
        excluded_root_names,
        false,
        true,
        #[cfg(target_os = "macos")]
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn materialize_dir_recursive_with_hints(
    src: &Path,
    dst: &Path,
    allow_hardlinks: bool,
    windows_verify_immutable: bool,
    warm_source: bool,
    excluded_root_names: &[&str],
    clean_root_0755: bool,
    allow_reflink: bool,
    #[cfg(target_os = "macos")] object_dir_owner_writable: bool,
) -> Result<(), LpmError> {
    let mut allow_hardlinks = allow_hardlinks;
    #[cfg(windows)]
    let refs_support = if !allow_reflink {
        None
    } else {
        std::fs::create_dir_all(dst)?;
        lpm_store::v2::windows_pair_refs_support(src, dst)
    };
    #[cfg(not(windows))]
    let refs_support: Option<Option<u64>> = None;
    // ReFS does not support hardlinks; route ReFS directly to block clone.
    if refs_support.is_some() {
        allow_hardlinks = false;
    }
    materialize_dir_recursive_inner(
        src,
        dst,
        &mut allow_hardlinks,
        windows_verify_immutable,
        warm_source,
        refs_support,
        allow_reflink,
        allow_reflink,
        true,
        excluded_root_names,
        clean_root_0755,
        #[cfg(target_os = "macos")]
        object_dir_owner_writable,
    )
}

#[cfg(target_os = "macos")]
fn restore_cloned_tree_owner_write_macos(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
            continue;
        }
        let mode = meta.permissions().mode() & 0o0777;
        if (mode & 0o700) != 0o700 {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode | 0o700));
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let Ok(child_meta) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if lpm_common::is_symlink_or_junction(&child_meta) {
                continue;
            }
            if child_meta.is_dir() {
                stack.push(child);
            } else if child_meta.is_file() {
                let child_mode = child_meta.permissions().mode() & 0o0777;
                if (child_mode & 0o200) == 0 {
                    let _ = std::fs::set_permissions(
                        &child,
                        std::fs::Permissions::from_mode(child_mode | 0o200),
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_dir_recursive_inner(
    src: &Path,
    dst: &Path,
    allow_hardlinks: &mut bool,
    windows_verify_immutable: bool,
    warm_source: bool,
    refs_support: Option<Option<u64>>,
    allow_clonefile: bool,
    allow_reflink: bool,
    create_parents: bool,
    excluded_root_names: &[&str],
    clean_root_0755: bool,
    #[cfg(target_os = "macos")] object_dir_owner_writable: bool,
) -> Result<(), LpmError> {
    #[cfg(target_os = "macos")]
    if allow_clonefile && try_clonefile(src, dst) {
        use std::os::unix::fs::PermissionsExt;

        let cloned_root_readonly = if object_dir_owner_writable {
            false
        } else {
            std::fs::symlink_metadata(dst)
                .is_ok_and(|meta| (meta.permissions().mode() & 0o200) == 0)
        };
        if cloned_root_readonly {
            restore_cloned_tree_owner_write_macos(dst);
        }

        if !clean_root_0755 {
            if !cloned_root_readonly {
                let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755));
            }
            for &marker in excluded_root_names {
                let path = dst.join(marker);
                if path.symlink_metadata().is_ok() {
                    let _ = std::fs::remove_file(&path);
                }
            }
        } else if excluded_root_names.contains(&".lpm-security.json") {
            let path = dst.join(".lpm-security.json");
            if path.symlink_metadata().is_ok() && std::fs::remove_file(&path).is_err() {
                let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755));
                let _ = std::fs::remove_file(&path);
            }
        }
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (allow_clonefile, clean_root_0755);
    #[cfg(not(windows))]
    let _ = windows_verify_immutable;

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

    let src_meta = std::fs::symlink_metadata(src)?;
    if !src_meta.is_dir() || lpm_common::is_symlink_or_junction(&src_meta) {
        return Err(LpmError::Store(format!(
            "refusing to follow symlink or non-directory while linking package store entry: {}",
            src.display()
        )));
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
        #[cfg(windows)]
        let entry_meta = entry.metadata()?;
        #[cfg(windows)]
        let is_junction = lpm_common::is_symlink_or_junction(&entry_meta);
        #[cfg(not(windows))]
        let is_junction = false;
        if file_type.is_symlink() || is_junction {
            return Err(LpmError::Store(format!(
                "refusing to follow symlink while linking package store entry: {}",
                src_path.display()
            )));
        } else if file_type.is_dir() {
            subdirs.push((src_path, dst_path));
        } else if file_type.is_file() {
            #[cfg(windows)]
            let known_len = Some(entry_meta.len());
            #[cfg(not(windows))]
            let known_len: Option<u64> = None;
            #[cfg(windows)]
            let file_can_hardlink = *allow_hardlinks
                && (!windows_verify_immutable
                    || (!entry_meta.permissions().readonly()
                        && !lpm_common::windows_file_is_writable_nofollow(&src_path)));
            #[cfg(not(windows))]
            let file_can_hardlink = *allow_hardlinks;
            if !file_can_hardlink {
                copy_regular_file(
                    &src_path,
                    &dst_path,
                    warm_source,
                    refs_support,
                    known_len,
                    allow_reflink,
                )?;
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
                    if is_cross_device { None } else { refs_support },
                    known_len,
                    allow_reflink,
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
            windows_verify_immutable,
            warm_source,
            refs_support,
            false,
            allow_reflink,
            false,
            &[],
            false,
            #[cfg(target_os = "macos")]
            false,
        )?;
    }

    Ok(())
}

fn copy_regular_file(
    src: &Path,
    dst: &Path,
    warm_source: bool,
    refs_support: Option<Option<u64>>,
    known_len: Option<u64>,
    allow_reflink: bool,
) -> Result<(), LpmError> {
    #[cfg(target_os = "linux")]
    {
        let _ = (refs_support, known_len, allow_reflink);
        if warm_source {
            lpm_store::v2::linux_copy_file_warm_io(src, dst)?;
        } else {
            lpm_store::v2::linux_copy_file_io(src, dst)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = allow_reflink;
        lpm_store::v2::windows_copy_file_io_with_refs(
            src,
            dst,
            warm_source,
            refs_support,
            known_len,
        )?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (warm_source, refs_support, known_len);
        if allow_reflink {
            std::fs::copy(src, dst)?;
        } else {
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
            let mut source = lpm_common::open_nofollow(src)?;
            let src_meta = source.metadata()?;
            if !src_meta.is_file() {
                return Err(LpmError::Store(format!(
                    "refusing to copy non-regular file while linking package store entry: {}",
                    src.display()
                )));
            }
            let mode = (src_meta.permissions().mode() & 0o777) | 0o200;
            let mut destination = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(dst)?;
            if let Err(err) = std::io::copy(&mut source, &mut destination) {
                drop(destination);
                let _ = std::fs::remove_file(dst);
                return Err(err.into());
            }
            if let Err(err) = destination.set_permissions(std::fs::Permissions::from_mode(mode)) {
                drop(destination);
                let _ = std::fs::remove_file(dst);
                return Err(err.into());
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (warm_source, refs_support, known_len, allow_reflink);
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
                None,
                false,
                true,
                false,
                &[],
                false,
                #[cfg(target_os = "macos")]
                false,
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
                    None,
                    false,
                    true,
                    false,
                    &[],
                    false,
                    #[cfg(target_os = "macos")]
                    false,
                )
                .is_err(),
                "materialization must not follow an existing directory symlink at destination"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_hardlinks_enable_uniformly_on_same_device_and_latch_on_fatal_errnos() {
        assert!(
            should_use_linux_hardlinks(true, 1, 1),
            "same-device Linux volumes must enable read-only hardlinks uniformly"
        );
        assert!(
            !should_use_linux_hardlinks(false, 1, 1),
            "allow_hardlinks=false must disable hardlinks"
        );
        assert!(
            !should_use_linux_hardlinks(true, 1, 2),
            "cross-device src/dst must disable hardlinks"
        );
        assert!(linkat_error_latches_hardlinks_off(Some(libc::EXDEV)));
        assert!(linkat_error_latches_hardlinks_off(Some(libc::EOPNOTSUPP)));
        assert!(linkat_error_latches_hardlinks_off(Some(libc::ENOSYS)));
        assert!(linkat_error_latches_hardlinks_off(Some(libc::EPERM)));
        assert!(
            !linkat_error_latches_hardlinks_off(Some(libc::EMLINK)),
            "EMLINK must stay per-file fallback without latching hardlinks off"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_materialize_project_package_dir_never_probes_readonly_source_and_writes_owner_writable_copies()
     {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        struct RestoreDirMode(std::path::PathBuf);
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
        materialize_project_package_dir(
            &src,
            &dst_copy,
            false,
            false,
            &[],
            ProjectMaterializeHints::default(),
        )
        .unwrap();
        let copy_file_meta = std::fs::symlink_metadata(dst_copy.join("index.js")).unwrap();
        let copy_bin_meta = std::fs::symlink_metadata(dst_copy.join("cli.js")).unwrap();
        assert_eq!(copy_file_meta.permissions().mode() & 0o777, 0o644);
        assert_eq!(copy_bin_meta.permissions().mode() & 0o777, 0o755);
        assert_ne!(
            copy_file_meta.ino(),
            std::fs::symlink_metadata(&src_file).unwrap().ino()
        );

        let dst_hl = dir.path().join("dst-hardlink");
        materialize_project_package_dir(
            &src,
            &dst_hl,
            true,
            false,
            &[],
            ProjectMaterializeHints::default(),
        )
        .unwrap();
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

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_materialize_fails_closed_when_destination_subdir_is_symlink_to_outside() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let outside = dir.path().join("outside");
        let dst = dir.path().join("dst");
        std::fs::create_dir_all(src.join("lib")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&dst).unwrap();

        let src_file = src.join("lib/index.js");
        std::fs::write(&src_file, b"module.exports = 'secret';\n").unwrap();
        std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o444)).unwrap();

        std::os::unix::fs::symlink(&outside, dst.join("lib")).unwrap();

        let err = materialize_project_package_dir(
            &src,
            &dst,
            true,
            false,
            &[],
            ProjectMaterializeHints {
                source_known_readonly: true,
                ..ProjectMaterializeHints::default()
            },
        );
        assert!(
            err.is_err(),
            "materialization must fail closed when dst/lib is a symlink to outside"
        );
        assert!(
            !outside.join("index.js").exists(),
            "materialization must never write or link files through a planted destination subdir symlink"
        );
    }
}
