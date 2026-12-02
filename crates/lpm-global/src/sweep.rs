//! Tombstone sweep — deferred deletion of old global-install roots.
//!
//! Commits (upgrade) and rollbacks (fresh-install abort, failed uninstall
//! cleanup) append relative paths like `"installs/eslint@9.24.0"` to
//! `manifest.tombstones` instead of deleting them inline. Two reasons:
//!
//! 1. **Windows file-locking.** A `tsc --watch` run (or any long-lived tool
//!    invoked via the old shim) keeps files in the old install root open.
//!    `remove_dir_all` returns `ERROR_SHARING_VIOLATION`. Inline failure
//!    there would either wedge the tx (can't commit without cleanup) or
//!    force us to half-commit (abandon the cleanup and lie about success).
//!    Tombstoning lets commit succeed; the next sweep retries cleanup.
//!
//! 2. **Keeping the critical section short.** The tx lock is held across
//!    manifest read → write → WAL commit append. Walking a 100MB node_modules
//!    tree inside that window blocks every other global command on the host.
//!    Tombstoning defers that I/O outside the lock.
//!
//! `sweep_tombstones` is the janitor. It's **opportunistic** — best-effort
//! deletion that never fails the caller. Three call sites:
//!
//! - After every successful `install -g` / `uninstall -g` / `update -g`
//!   (post-commit, best-effort; ignored errors because the tx already
//!   succeeded).
//! - Inside `lpm cache prune --apply` (the user-facing reachability-aware
//!   cleanup command — runs the sweep as one of its steps).
//! - Inside recovery if we ever add it there (currently recovery only
//!   *appends* to tombstones; sweeping in recovery would be an optimisation).
//!
//! The sweep holds the **global tx lock** across the manifest read → delete
//! loop → manifest write. That serialises it against concurrent global
//! commands (which mutate the tombstone list). It's otherwise idempotent:
//! running it 100 times in a row against an empty tombstone set is cheap
//! (one lock acquire, one manifest read, no mutations, no writes).

use crate::manifest::{InstallRootReferenceStatus, read_for, write_for};
use lpm_common::{
    GlobalInstallsDirectory, LpmError, LpmRoot, SingleFileExclusiveLockHandle,
    try_with_exclusive_lock,
};
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Outcome of one sweep pass. Values are `u64` for `freed_bytes` and
/// small `usize` for counts — suitable for a top-level `u64`/`u64` JSON
/// emit without further conversion in the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Tombstones whose cleanup is resolved. The root was deleted, was
    /// already absent, or is still referenced by a live manifest row and the
    /// stale tombstone was discarded without deleting it.
    pub swept: Vec<String>,
    /// Tombstones that remain because the on-disk delete failed or manifest
    /// state made reachability indeterminate. They stay in the manifest for
    /// the next sweep to retry.
    pub retained: Vec<SweepFailure>,
    /// Bytes freed across all successful deletes (zero for NotFound).
    pub freed_bytes: u64,
    /// `true` when the sweep could not acquire the global tx lock — the
    /// caller should treat this as "nothing to do right now, another
    /// process owns the lock." Only returned by `try_sweep_tombstones`.
    pub skipped_locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepFailure {
    pub relative_path: String,
    /// Human-readable description of why the delete failed — suitable for
    /// `output::warn` / JSON emission. Not structured further because the
    /// underlying errors span NotADirectory / PermissionDenied / WouldBlock /
    /// platform-specific (ERROR_SHARING_VIOLATION on Windows), and the
    /// caller doesn't branch on them.
    pub reason: String,
}

/// Try to sweep tombstones under the global tx lock. Returns `Ok(report)`
/// with `skipped_locked: true` when another process holds the lock — the
/// caller should treat that as "not now, try later" rather than an error.
/// All other outcomes (partial success, full success, empty tombstones)
/// return `skipped_locked: false`.
///
/// This is the version the **opportunistic** post-commit hooks call:
/// they don't want to block on another process's sweep, and they don't
/// want an error either. `lpm cache prune --apply` should use
/// [`sweep_tombstones`] instead, which blocks until it gets the lock.
const SWEEP_STAGING_PREFIX: &str = ".lpm-sweep-";
const SWEEP_LEGACY_LOCK_PREFIX: &str = ".lpm-sweep-legacy-";
const SWEEP_LOCK_SUFFIX: &str = ".lock";
const MAX_STAGING_LOCK_NAME_BYTES: usize = 255;
/// Bound per-pass staged directories so each pass holds at most this many
/// per-entry lock file descriptors even on macOS's 256-FD soft limit.
const MAX_STAGED_ENTRIES_PER_PASS: usize = 32;
static SWEEP_STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

struct StagedTombstone {
    /// Original manifest tombstone (`installs/<name>@<version>`) when staged
    /// during this pass, or `None` when recovered as an orphaned `.lpm-sweep-*`
    /// directory from a previously interrupted or failed sweep.
    relative_path: Option<String>,
    original_leaf: Option<String>,
    staging_name: String,
    lock_name: String,
    _lock: SingleFileExclusiveLockHandle,
}

struct LockedSweepPlan {
    installs: Option<GlobalInstallsDirectory>,
    swept: Vec<String>,
    retained: Vec<SweepFailure>,
    staged: Vec<StagedTombstone>,
    has_more: bool,
}

pub fn try_sweep_tombstones(root: &LpmRoot) -> Result<SweepReport, LpmError> {
    let lock_path = root.global_tx_lock();
    let plan = match try_with_exclusive_lock(&lock_path, || plan_sweep_under_lock(root))? {
        Some(plan) => plan,
        None => {
            return Ok(SweepReport {
                skipped_locked: true,
                ..SweepReport::default()
            });
        }
    };
    Ok(finish_staged_deletes(plan))
}

/// Blocking sweep under the global tx lock. Used by `lpm cache prune --apply`
/// and tests. Callers that may run during another user-facing global command
/// should prefer [`try_sweep_tombstones`].
pub fn sweep_tombstones(root: &LpmRoot) -> Result<SweepReport, LpmError> {
    let mut aggregate = SweepReport::default();
    loop {
        let plan =
            lpm_common::with_exclusive_lock(root.global_tx_lock(), || plan_sweep_under_lock(root))?;
        let has_more = plan.has_more;
        let batch = finish_staged_deletes(plan);
        let made_progress = !batch.swept.is_empty();
        aggregate.swept.extend(batch.swept);
        aggregate.retained.extend(batch.retained);
        aggregate.freed_bytes = aggregate.freed_bytes.saturating_add(batch.freed_bytes);
        if !has_more || !made_progress {
            break;
        }
    }
    Ok(aggregate)
}

/// Count pending tombstones without acquiring the tx lock. Used for
/// `lpm cache prune` dry-run preview — races are cosmetic (the actual
/// non-dry-run sweep takes the lock and is authoritative).
///
/// Collapses any read/parse failure to `0`, matching the historical
/// "best-effort dry-run preview" shape. Callers that need to
/// distinguish "manifest absent / no tombstones" from "manifest exists
/// but unreadable" should use [`try_count_pending_tombstones`].
pub fn count_pending_tombstones(root: &LpmRoot) -> usize {
    try_count_pending_tombstones(root).unwrap_or(0)
}

/// Count pending tombstones, surfacing read/parse failures as `Err`.
///
/// Returns `Ok(0)` when neither the global manifest nor any orphaned staged
/// sweep directories exist. Returns `Err` when the manifest exists but cannot
/// be read or parsed — e.g. corrupted TOML, future-schema variant, permission
/// denied.
pub fn try_count_pending_tombstones(root: &LpmRoot) -> Result<usize, LpmError> {
    let manifest = if root.global_manifest().exists() {
        Some(read_for(root)?)
    } else {
        None
    };
    let manifest_count = manifest.as_ref().map_or(0, |m| m.tombstones.len());
    let staged_count = count_staged_sweep_dirs(root, manifest.as_ref());
    Ok(manifest_count.saturating_add(staged_count))
}

/// Recognizes only sweep staging directories created by LPM:
/// - Current bounded shape: `.lpm-sweep-<pid>-<seq>`
/// - Legacy shape: `.lpm-sweep-<pid>-<seq>-<leaf>` where `<leaf>` contains `@`
fn is_sweep_staging_dir_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(SWEEP_STAGING_PREFIX) else {
        return false;
    };
    let Some((pid_part, after_pid)) = rest.split_once('-') else {
        return false;
    };
    if pid_part.is_empty() || !pid_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match after_pid.split_once('-') {
        None => !after_pid.is_empty() && after_pid.bytes().all(|b| b.is_ascii_digit()),
        Some((seq_part, legacy_leaf)) => {
            !seq_part.is_empty()
                && seq_part.bytes().all(|b| b.is_ascii_digit())
                && legacy_leaf.contains('@')
        }
    }
}

fn staging_lock_name_for(staging_name: &str) -> String {
    if staging_name.len() + SWEEP_LOCK_SUFFIX.len() <= MAX_STAGING_LOCK_NAME_BYTES {
        format!("{staging_name}{SWEEP_LOCK_SUFFIX}")
    } else {
        format!(
            "{SWEEP_LEGACY_LOCK_PREFIX}{:08x}{SWEEP_LOCK_SUFFIX}",
            crc32fast::hash(staging_name.as_bytes())
        )
    }
}

fn is_sweep_lock_file_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(SWEEP_LOCK_SUFFIX) else {
        return false;
    };
    if is_sweep_staging_dir_name(stem) {
        return true;
    }
    stem.strip_prefix(SWEEP_LEGACY_LOCK_PREFIX)
        .is_some_and(|hex| hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn count_staged_sweep_dirs(
    root: &LpmRoot,
    manifest: Option<&crate::manifest::GlobalManifest>,
) -> usize {
    let Ok(Some(installs)) = GlobalInstallsDirectory::open_if_exists(root) else {
        return 0;
    };
    let Ok(entries) = installs.list_entries_with_prefix(SWEEP_STAGING_PREFIX) else {
        return 0;
    };
    entries
        .into_iter()
        .filter(|(name, is_real_dir)| {
            *is_real_dir
                && is_sweep_staging_dir_name(name)
                && manifest.is_none_or(|m| {
                    m.installs_leaf_reference_status(name)
                        == InstallRootReferenceStatus::Unreferenced
                })
        })
        .count()
}

fn allocate_staging_names(pid: u32) -> (String, String) {
    let seq = SWEEP_STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_name = format!("{SWEEP_STAGING_PREFIX}{pid}-{seq}");
    let lock_name = staging_lock_name_for(&staging_name);
    (staging_name, lock_name)
}

fn claim_orphaned_staged_entries(
    installs: &GlobalInstallsDirectory,
    manifest: &crate::manifest::GlobalManifest,
    staged: &mut Vec<StagedTombstone>,
    max_entries: usize,
) -> bool {
    let Ok(entries) = installs.list_entries_with_prefix(SWEEP_STAGING_PREFIX) else {
        return false;
    };
    let mut existing_dirs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut lock_files: Vec<String> = Vec::new();
    for (name, is_real_dir) in entries {
        if is_real_dir {
            if is_sweep_staging_dir_name(&name)
                && manifest.installs_leaf_reference_status(&name)
                    == InstallRootReferenceStatus::Unreferenced
            {
                existing_dirs.insert(name);
            }
        } else if is_sweep_lock_file_name(&name) {
            lock_files.push(name);
        }
    }

    let active_lock_names: std::collections::HashSet<String> = existing_dirs
        .iter()
        .map(|dir_name| staging_lock_name_for(dir_name))
        .collect();

    let mut sorted_dirs: Vec<String> = existing_dirs.iter().cloned().collect();
    sorted_dirs.sort_unstable();
    let mut truncated = false;
    for staging_name in sorted_dirs {
        if staged.len() >= max_entries {
            truncated = true;
            break;
        }
        let lock_name = staging_lock_name_for(&staging_name);
        if let Ok(Some(lock)) = installs.try_lock_entry(OsStr::new(&lock_name)) {
            staged.push(StagedTombstone {
                relative_path: None,
                original_leaf: None,
                staging_name,
                lock_name,
                _lock: lock,
            });
        }
    }

    for lock_name in lock_files {
        if !active_lock_names.contains(&lock_name)
            && let Ok(Some(lock)) = installs.try_lock_entry(OsStr::new(&lock_name))
        {
            drop(lock);
            let _ = installs.remove_file_entry_if_exists(OsStr::new(&lock_name));
        }
    }

    truncated
}

fn plan_sweep_under_lock(root: &LpmRoot) -> Result<LockedSweepPlan, LpmError> {
    let installs = GlobalInstallsDirectory::open_if_exists(root)?;
    let mut manifest = read_for(root)?;
    let mut staged = Vec::new();
    let orphans_truncated = if let Some(ref installs_dir) = installs {
        claim_orphaned_staged_entries(
            installs_dir,
            &manifest,
            &mut staged,
            MAX_STAGED_ENTRIES_PER_PASS,
        )
    } else {
        false
    };

    if manifest.tombstones.is_empty() {
        return Ok(LockedSweepPlan {
            installs,
            swept: Vec::new(),
            retained: Vec::new(),
            staged,
            has_more: orphans_truncated,
        });
    }

    let global_root = root.global_root();
    let mut swept = Vec::new();
    let mut retained = Vec::new();
    let pending: Vec<String> = std::mem::take(&mut manifest.tombstones);
    let pid = std::process::id();
    let newly_staged_start = staged.len();
    let mut tombstones_truncated = false;
    let mut pending_iter = pending.into_iter();

    for relative_path in pending_iter.by_ref() {
        if staged.len() >= MAX_STAGED_ENTRIES_PER_PASS {
            manifest.tombstones.push(relative_path);
            manifest.tombstones.extend(pending_iter);
            tombstones_truncated = true;
            break;
        }
        let abs = match validated_tombstone_path(&global_root, &relative_path) {
            Ok(abs) => abs,
            Err(reason) => {
                retained.push(SweepFailure {
                    relative_path: relative_path.clone(),
                    reason,
                });
                manifest.tombstones.push(relative_path);
                continue;
            }
        };
        match manifest.install_root_reference_status(&relative_path) {
            InstallRootReferenceStatus::Referenced => {
                swept.push(relative_path);
                continue;
            }
            InstallRootReferenceStatus::Indeterminate => {
                retained.push(SweepFailure {
                    relative_path: relative_path.clone(),
                    reason: "refusing install-root cleanup because a non-local manifest row has \
                             an invalid or ambiguous root path"
                        .to_string(),
                });
                manifest.tombstones.push(relative_path);
                continue;
            }
            InstallRootReferenceStatus::Unreferenced => {}
        }

        let Some(ref installs_dir) = installs else {
            swept.push(relative_path);
            continue;
        };
        let Some(leaf) = abs.file_name().and_then(|n| n.to_str()) else {
            retained.push(SweepFailure {
                relative_path: relative_path.clone(),
                reason: "invalid install-root leaf".to_string(),
            });
            manifest.tombstones.push(relative_path);
            continue;
        };

        match installs_dir.is_real_dir_entry(OsStr::new(leaf)) {
            Ok(None) => {
                swept.push(relative_path);
                continue;
            }
            Ok(Some(false)) => {
                retained.push(SweepFailure {
                    relative_path: relative_path.clone(),
                    reason: "remove_dir_all failed: tombstone path is not a directory".to_string(),
                });
                manifest.tombstones.push(relative_path);
                continue;
            }
            Err(e) => {
                retained.push(SweepFailure {
                    relative_path: relative_path.clone(),
                    reason: format!("stat failed: {e}"),
                });
                manifest.tombstones.push(relative_path);
                continue;
            }
            Ok(Some(true)) => {}
        }

        // Rename the unreferenced directory under a bounded `.lpm-sweep-<pid>-<seq>`
        // name while holding `.tx.lock` and a per-entry lockfile so deletion runs
        // outside `.tx.lock` and remains discoverable after a crash or failure.
        let (staging_name, lock_name) = allocate_staging_names(pid);
        let lock = match installs_dir.try_lock_entry(OsStr::new(&lock_name)) {
            Ok(Some(lock)) => lock,
            Ok(None) => {
                retained.push(SweepFailure {
                    relative_path: relative_path.clone(),
                    reason: "sweep staging lock contended".to_string(),
                });
                manifest.tombstones.push(relative_path);
                continue;
            }
            Err(e) => {
                retained.push(SweepFailure {
                    relative_path: relative_path.clone(),
                    reason: format!("failed to acquire sweep staging lock: {e}"),
                });
                manifest.tombstones.push(relative_path);
                continue;
            }
        };

        match installs_dir.rename_entry(OsStr::new(leaf), OsStr::new(&staging_name)) {
            Ok(()) => {
                staged.push(StagedTombstone {
                    relative_path: Some(relative_path),
                    original_leaf: Some(leaf.to_owned()),
                    staging_name,
                    lock_name,
                    _lock: lock,
                });
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                drop(lock);
                let _ = installs_dir.remove_file_entry_if_exists(OsStr::new(&lock_name));
                swept.push(relative_path);
            }
            Err(e) => {
                drop(lock);
                let _ = installs_dir.remove_file_entry_if_exists(OsStr::new(&lock_name));
                retained.push(SweepFailure {
                    relative_path: relative_path.clone(),
                    reason: format!("rename for sweep failed: {e}"),
                });
                manifest.tombstones.push(relative_path);
            }
        }
    }

    let staged_from_manifest = staged.len() > newly_staged_start;
    if !swept.is_empty() || staged_from_manifest {
        let persist_result: Result<(), LpmError> = (|| {
            // Persist staging renames in `installs/` before removing their
            // tombstones from `manifest.toml` so power loss cannot leave an
            // unreferenced directory at its original name with no tombstone.
            if staged_from_manifest && let Some(ref installs_dir) = installs {
                installs_dir.sync_dir()?;
            }
            write_for(root, &manifest)
        })();
        if let Err(error) = persist_result {
            // Best-effort rollback of directories staged in this pass so disk matches
            // the uncommitted manifest; any directory whose restore fails still stays
            // discoverable under `.lpm-sweep-*` on the next sweep once its lock drops.
            if let Some(ref installs_dir) = installs {
                for entry in staged.drain(newly_staged_start..) {
                    if let Some(original_leaf) = entry.original_leaf
                        && installs_dir
                            .rename_entry(
                                OsStr::new(&entry.staging_name),
                                OsStr::new(&original_leaf),
                            )
                            .is_ok()
                    {
                        drop(entry._lock);
                        let _ =
                            installs_dir.remove_file_entry_if_exists(OsStr::new(&entry.lock_name));
                    }
                }
            }
            return Err(error);
        }
    }

    Ok(LockedSweepPlan {
        installs,
        swept,
        retained,
        staged,
        has_more: orphans_truncated || tombstones_truncated,
    })
}

fn finish_staged_deletes(mut plan: LockedSweepPlan) -> SweepReport {
    let mut freed_bytes: u64 = 0;

    if let Some(ref installs_dir) = plan.installs {
        for entry in plan.staged {
            let label = entry
                .relative_path
                .unwrap_or_else(|| format!("installs/{}", entry.staging_name));
            match installs_dir
                .remove_dir_entry_counting_freed_bytes(OsStr::new(&entry.staging_name))
            {
                Ok(bytes) => {
                    freed_bytes = freed_bytes.saturating_add(bytes);
                    drop(entry._lock);
                    let _ = installs_dir.remove_file_entry_if_exists(OsStr::new(&entry.lock_name));
                    plan.swept.push(label);
                }
                Err(error) => {
                    // Leave the unreferenced directory staged under `.lpm-sweep-*`
                    // and release its per-entry lock so subsequent sweeps and
                    // `try_count_pending_tombstones` discover and retry it without
                    // needing to re-acquire `.tx.lock`.
                    drop(entry._lock);
                    plan.retained.push(SweepFailure {
                        relative_path: label,
                        reason: format!("remove_dir_all failed: {error}"),
                    });
                }
            }
        }
    }

    SweepReport {
        swept: plan.swept,
        retained: plan.retained,
        freed_bytes,
        skipped_locked: false,
    }
}

/// Resolve a tombstone's relative path against `global_root`, refusing
/// anything that doesn't match the exact `installs/<name>@<version>`
/// shape produced by `LpmRoot::install_root_for`.
///
/// **Why such a strict shape and not "any relative path under the
/// global root"?** Blocking only `..` and absolute paths, with a final
/// `starts_with(global_root)` guard, closes the `../../etc` escape but still admits poisoned
/// entries like `"."` (resolves to `global_root` itself) or `"installs"`
/// (resolves to `global_root/installs`) — both of which `remove_dir_all`
/// would happily wipe, taking the entire global state or every live
/// install root with them.
///
/// The legitimate writers (`relative_install_root` in recover.rs, the
/// `install_root_relative` field in install/update commits, and the
/// `active.root` field in uninstall commits) ALL produce paths matching
/// `installs/<safe_name>@<version>`, where `safe_name` is the package
/// name with `/` replaced by `+`. Anything else is suspect.
///
/// Refusal cases (return `Err(reason)`):
///
/// 1. Empty path.
/// 2. Anything other than exactly two non-empty portable path segments
///    (rejects `"."`, `"installs"`, `"installs/"`, `"installs/foo/extra"`,
///    `"./installs/foo@1"`, `"../escape"`, `"/etc/passwd"`). Both `/` and
///    `\` are recognized so manifests remain readable across operating systems.
/// 3. First segment != `"installs"`.
/// 4. Second segment without an `@` separator.
/// 5. Defense in depth: even though steps 2-4 are textual, the joined
///    absolute path must `starts_with(global_root)`.
///
/// Accepting CurDir / extra path-prefix components was an explicit
/// regression — see the second-pass audit. Real writers never produce
/// them, so the validator does not either.
pub fn validated_install_root_relative(
    global_root: &Path,
    relative_path: &str,
) -> Result<PathBuf, String> {
    validated_tombstone_path(global_root, relative_path)
}

/// Validate a local-link root stored in the global manifest.
///
/// Local links use real directories under `links/<safe-package-name>`.
/// They are not tombstones and must never be swept by the install-root
/// janitor, but they need the same path-poisoning bar before any caller
/// joins a manifest string and deletes or walks it.
pub fn validated_local_link_root_relative(
    global_root: &Path,
    relative_path: &str,
) -> Result<PathBuf, String> {
    if relative_path.is_empty() {
        return Err("empty local-link root path (manifest corrupt?)".to_string());
    }
    let candidate = Path::new(relative_path);
    let mut segments: Vec<&std::ffi::OsStr> = Vec::with_capacity(2);
    for component in candidate.components() {
        match component {
            Component::Normal(s) => segments.push(s),
            Component::ParentDir => {
                return Err(format!(
                    "refusing local-link root {relative_path:?}: contains parent-directory \
                     traversal — manifest may be poisoned"
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "refusing local-link root {relative_path:?}: not a relative path under \
                     the global root — manifest may be poisoned"
                ));
            }
            Component::CurDir => {
                return Err(format!(
                    "refusing local-link root {relative_path:?}: contains current-directory \
                     reference — real local-link roots never include `./`"
                ));
            }
        }
    }
    if segments.len() != 2 {
        return Err(format!(
            "refusing local-link root {relative_path:?}: expected exactly \
             `links/<name>` (got {} segment(s))",
            segments.len()
        ));
    }
    if segments[0] != std::ffi::OsStr::new("links") {
        return Err(format!(
            "refusing local-link root {relative_path:?}: first segment must be `links/`"
        ));
    }
    if segments[1].is_empty() {
        return Err(format!(
            "refusing local-link root {relative_path:?}: leaf must not be empty"
        ));
    }

    let joined = global_root.join(candidate);
    if !joined.starts_with(global_root) {
        return Err(format!(
            "refusing local-link root {relative_path:?}: joined path escapes the global root"
        ));
    }
    Ok(joined)
}

/// Same shape check, but takes an absolute path. Used by recovery
/// when the path source is a WAL Intent's `new_root_path` field —
/// recovery doesn't know the relative form a priori. Refuses absolute
/// paths whose `strip_prefix(global_root)` fails OR whose relative
/// form doesn't pass `validated_install_root_relative`.
///
/// **L47 fix**: every `remove_dir_all` site fed by manifest- or
/// WAL-controlled paths gates through this helper first. A poisoned
/// `root = "../../victim"` joins under `global_root` to something
/// outside the tree; this helper refuses before the unlink.
pub fn validated_install_root_absolute(
    global_root: &Path,
    abs_path: &Path,
) -> Result<PathBuf, String> {
    let rel = abs_path.strip_prefix(global_root).map_err(|_| {
        format!(
            "refusing to act on {abs_path:?}: not under the global root \
             (manifest / WAL may be poisoned)"
        )
    })?;
    let rel_str = rel.to_str().ok_or_else(|| {
        format!("refusing to act on {abs_path:?}: install-root path is not valid UTF-8")
    })?;
    let validated = validated_tombstone_path(global_root, rel_str)?;
    let native_path = global_root.join(rel);
    if validated != native_path {
        return Err(format!(
            "refusing to act on {abs_path:?}: absolute install-root path uses a non-native \
             separator representation"
        ));
    }
    Ok(validated)
}

fn validated_tombstone_path(global_root: &Path, relative_path: &str) -> Result<PathBuf, String> {
    if relative_path.is_empty() {
        return Err("empty tombstone path (manifest corrupt?)".to_string());
    }
    let bytes = relative_path.as_bytes();
    let has_windows_drive_root = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\');
    if relative_path.starts_with('/') || relative_path.starts_with('\\') || has_windows_drive_root {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: not a relative path under \
             the global root — manifest may be poisoned"
        ));
    }

    let segments: Vec<&str> = relative_path.split(['/', '\\']).collect();
    if segments.contains(&"..") {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: contains parent-directory \
             traversal — manifest may be poisoned"
        ));
    }
    if segments.contains(&".") {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: contains current-directory \
             reference — real install-root tombstones never include `./`"
        ));
    }
    if segments
        .iter()
        .any(|segment| segment.is_empty() || segment.contains([':', '\0']))
    {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: contains an invalid path segment"
        ));
    }

    // Tombstones are exactly `installs/<name>@<version>`.
    // Two segments. First is literally "installs". Second has an `@`.
    // ANYTHING else (single segment like "." or "installs", three+
    // segments like "installs/foo/extra", different prefix) is suspect.
    if segments.len() != 2 {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: expected exactly \
             `installs/<name>@<version>` (got {} segment(s))",
            segments.len()
        ));
    }
    if segments[0] != "installs" {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: first segment must be `installs/`"
        ));
    }
    let leaf = segments[1];
    if !leaf.contains('@') {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: leaf must match `<name>@<version>` \
             (no `@` found)"
        ));
    }
    if leaf
        .as_bytes()
        .last()
        .is_some_and(|last| matches!(*last, b'.' | b' '))
    {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: leaf must not end in a dot or space"
        ));
    }

    let joined = global_root.join("installs").join(leaf);
    // Defense in depth: the textual checks above should make this
    // unreachable, but a future refactor that admits a new component
    // variant would land here instead of escaping.
    if !joined.starts_with(global_root) {
        return Err(format!(
            "refusing to sweep tombstone {relative_path:?}: joined path escapes the global root"
        ));
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{GlobalManifest, PackageEntry, PackageSource, PendingEntry, write_for};
    use lpm_common::Timestamp;
    use std::fs;

    fn seed_manifest_with_tombstones(root: &LpmRoot, tombstones: &[&str]) {
        let m = GlobalManifest {
            tombstones: tombstones.iter().map(|s| (*s).to_string()).collect(),
            ..GlobalManifest::default()
        };
        write_for(root, &m).unwrap();
    }

    fn seed_install_root(root: &LpmRoot, relative: &str) -> u64 {
        let abs = root.global_root().join(relative);
        fs::create_dir_all(&abs).unwrap();
        // A known payload so `freed_bytes` is predictable.
        let payload = b"x".repeat(1024);
        fs::write(abs.join("marker.bin"), &payload).unwrap();
        fs::create_dir_all(abs.join("nested/deeper")).unwrap();
        fs::write(abs.join("nested/a.txt"), b"hello").unwrap();
        fs::write(abs.join("nested/deeper/b.txt"), b"world").unwrap();
        // 1024 + 5 + 5 = 1034 bytes
        1034
    }

    fn active_entry(root: &str) -> PackageEntry {
        PackageEntry {
            saved_spec: "^1".into(),
            resolved: "1.0.0".into(),
            integrity: "sha512-active".into(),
            source: PackageSource::LpmDev,
            installed_at: Timestamp::now(),
            root: root.into(),
            commands: vec!["pkg".into()],
        }
    }

    fn pending_entry(root: &str) -> PendingEntry {
        PendingEntry {
            saved_spec: "^1".into(),
            resolved: "1.0.0".into(),
            integrity: "sha512-pending".into(),
            source: PackageSource::LpmDev,
            started_at: Timestamp::now(),
            root: root.into(),
            commands: vec!["pkg".into()],
            replaces_version: None,
        }
    }

    #[test]
    fn count_pending_tombstones_returns_len_when_manifest_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed_manifest_with_tombstones(
            &root,
            &["installs/a@1.0.0", "installs/b@2.0.0", "installs/c@3.0.0"],
        );
        assert_eq!(count_pending_tombstones(&root), 3);
    }

    #[test]
    fn count_pending_tombstones_returns_zero_when_no_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        assert_eq!(count_pending_tombstones(&root), 0);
    }

    #[test]
    fn try_count_pending_tombstones_returns_ok_zero_when_no_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 0);
    }

    #[test]
    fn try_count_pending_tombstones_returns_err_when_manifest_is_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        std::fs::create_dir_all(root.global_root()).unwrap();
        std::fs::write(root.global_manifest(), b"@@@ not toml @@@").unwrap();
        let err = try_count_pending_tombstones(&root)
            .expect_err("corrupt TOML must propagate as Err so cache prune can surface it");
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("manifest") || msg.contains("toml"),
            "error must describe the parse failure, got: {err}"
        );
    }

    #[test]
    fn sweep_empty_tombstones_is_a_noop() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        write_for(&root, &GlobalManifest::default()).unwrap();

        let report = sweep_tombstones(&root).unwrap();
        assert!(report.swept.is_empty());
        assert!(report.retained.is_empty());
        assert_eq!(report.freed_bytes, 0);
        assert!(!report.skipped_locked);
    }

    #[test]
    fn sweep_deletes_existing_install_roots_and_clears_tombstones() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        let expected_bytes = seed_install_root(&root, "installs/eslint@9.24.0")
            + seed_install_root(&root, "installs/prettier@3.8.3");
        seed_manifest_with_tombstones(
            &root,
            &["installs/eslint@9.24.0", "installs/prettier@3.8.3"],
        );

        let report = sweep_tombstones(&root).unwrap();
        assert_eq!(report.swept.len(), 2);
        assert!(report.retained.is_empty());
        assert_eq!(report.freed_bytes, expected_bytes);

        // Manifest tombstones cleared.
        let m = read_for(&root).unwrap();
        assert!(m.tombstones.is_empty());

        // Install roots physically gone.
        assert!(!root.global_root().join("installs/eslint@9.24.0").exists());
        assert!(!root.global_root().join("installs/prettier@3.8.3").exists());
        let remaining: Vec<_> = fs::read_dir(root.global_root().join("installs"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .collect();
        assert!(
            remaining.is_empty(),
            "sweep must not leave staging directories behind: {remaining:?}"
        );
    }

    #[test]
    fn sweep_treats_already_missing_path_as_success() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        // Tombstone references a path that doesn't exist on disk —
        // maybe we crashed after delete but before manifest rewrite.
        seed_manifest_with_tombstones(&root, &["installs/ghost@1.0.0"]);

        let report = sweep_tombstones(&root).unwrap();
        assert_eq!(report.swept, vec!["installs/ghost@1.0.0".to_string()]);
        assert!(report.retained.is_empty());
        assert_eq!(report.freed_bytes, 0);

        let m = read_for(&root).unwrap();
        assert!(m.tombstones.is_empty());
    }

    #[test]
    fn sweep_discards_stale_tombstone_without_deleting_active_install_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let relative = "installs/pkg@1.0.0";
        let install_root = root.global_root().join(relative);
        seed_install_root(&root, relative);

        let mut manifest = GlobalManifest::default();
        manifest
            .packages
            .insert("pkg".into(), active_entry(relative));
        manifest.tombstones.push(relative.into());
        write_for(&root, &manifest).unwrap();

        let report = sweep_tombstones(&root).unwrap();

        assert_eq!(report.swept, vec![relative.to_string()]);
        assert_eq!(report.freed_bytes, 0);
        assert!(
            install_root.exists(),
            "a stale tombstone must not delete an active install root; report: {report:?}"
        );
        assert!(read_for(&root).unwrap().tombstones.is_empty());
    }

    #[test]
    fn sweep_discards_stale_tombstone_without_deleting_pending_install_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let relative = "installs/pkg@1.0.0";
        let install_root = root.global_root().join(relative);
        seed_install_root(&root, relative);

        let mut manifest = GlobalManifest::default();
        manifest
            .pending
            .insert("pkg".into(), pending_entry(relative));
        manifest.tombstones.push(relative.into());
        write_for(&root, &manifest).unwrap();

        let report = sweep_tombstones(&root).unwrap();

        assert_eq!(report.swept, vec![relative.to_string()]);
        assert_eq!(report.freed_bytes, 0);
        assert!(
            install_root.exists(),
            "a stale tombstone must not delete a pending install root; report: {report:?}"
        );
        assert!(read_for(&root).unwrap().tombstones.is_empty());
    }

    #[test]
    fn sweep_retains_tombstone_when_non_local_manifest_root_is_malformed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let relative = "installs/pkg@1.0.0";
        let install_root = root.global_root().join(relative);
        seed_install_root(&root, relative);

        let mut manifest = GlobalManifest::default();
        manifest
            .packages
            .insert("pkg".into(), active_entry("installs/./pkg@1.0.0"));
        manifest.tombstones.push(relative.into());
        write_for(&root, &manifest).unwrap();

        let report = sweep_tombstones(&root).unwrap();

        assert!(report.swept.is_empty());
        assert_eq!(report.retained.len(), 1);
        assert!(install_root.exists());
        assert_eq!(read_for(&root).unwrap().tombstones, vec![relative]);
    }

    /// Mixed outcome: one tombstone sweeps cleanly, another fails.
    /// The failing one must stay in the manifest so the next sweep
    /// retries it; the succeeding one must be removed.
    ///
    /// We simulate the failure by pointing a tombstone at a regular
    /// FILE instead of a directory — `remove_dir_all` on a file returns
    /// an error on all platforms (NotADirectory / similar).
    #[test]
    fn sweep_retains_failing_tombstones_and_clears_successful_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        seed_install_root(&root, "installs/good@1.0.0");
        // "bad" is a regular file, not a directory — remove_dir_all errors.
        let bad_abs = root.global_root().join("installs/bad@1.0.0");
        fs::create_dir_all(bad_abs.parent().unwrap()).unwrap();
        fs::write(&bad_abs, b"not a directory").unwrap();

        seed_manifest_with_tombstones(&root, &["installs/good@1.0.0", "installs/bad@1.0.0"]);

        let report = sweep_tombstones(&root).unwrap();
        // Exactly one swept, one retained — order preserved so the retry
        // output has a stable shape.
        assert_eq!(report.swept, vec!["installs/good@1.0.0".to_string()]);
        assert_eq!(report.retained.len(), 1);
        assert_eq!(report.retained[0].relative_path, "installs/bad@1.0.0");
        assert!(!report.retained[0].reason.is_empty());

        let m = read_for(&root).unwrap();
        assert_eq!(m.tombstones, vec!["installs/bad@1.0.0".to_string()]);
    }

    #[test]
    fn sweep_is_idempotent_on_repeated_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed_install_root(&root, "installs/once@1.0.0");
        seed_manifest_with_tombstones(&root, &["installs/once@1.0.0"]);

        let first = sweep_tombstones(&root).unwrap();
        assert_eq!(first.swept.len(), 1);

        // Second call should be a no-op.
        let second = sweep_tombstones(&root).unwrap();
        assert!(second.swept.is_empty());
        assert!(second.retained.is_empty());
        assert_eq!(second.freed_bytes, 0);
    }

    #[test]
    fn try_sweep_returns_skipped_locked_when_tx_lock_held() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed_install_root(&root, "installs/locked@1.0.0");
        seed_manifest_with_tombstones(&root, &["installs/locked@1.0.0"]);

        // Hold the tx lock in a nested scope so the .lock file exists
        // and is exclusively locked while we call try_sweep.
        let result = lpm_common::with_exclusive_lock(root.global_tx_lock(), || {
            let report = try_sweep_tombstones(&root)?;
            Ok::<_, LpmError>(report)
        })
        .unwrap();

        assert!(
            result.skipped_locked,
            "try_sweep must surface lock contention as skipped_locked, not error out"
        );
        assert!(result.swept.is_empty());

        // Tombstone should still be there since we held the lock.
        let m = read_for(&root).unwrap();
        assert_eq!(m.tombstones, vec!["installs/locked@1.0.0".to_string()]);
    }

    #[test]
    fn try_sweep_succeeds_when_uncontended() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed_install_root(&root, "installs/free@1.0.0");
        seed_manifest_with_tombstones(&root, &["installs/free@1.0.0"]);

        let report = try_sweep_tombstones(&root).unwrap();
        assert!(!report.skipped_locked);
        assert_eq!(report.swept.len(), 1);
    }

    // ─── Poisoned-tombstone validation ─────────────────────────
    //
    // Recovery's `relative_install_root` only writes tombstones that
    // strip cleanly under `global_root`. The sweep, however, reads
    // tombstones back from a TOML file on disk that's editable by anyone
    // with $LPM_HOME write access (or by a corrupt downgrade / a future
    // bug). Without consume-side validation, a poisoned manifest could
    // make `lpm cache prune --apply` recursively delete arbitrary directories
    // outside the global tree — `Path::join` doesn't normalize `..`,
    // and joining an absolute path replaces the base.
    //
    // The tests below seed a "victim" file or directory OUTSIDE the
    // synthesized $LPM_HOME and assert it survives a sweep that
    // includes a hostile tombstone targeting it.

    /// Setup helper for traversal tests. Creates a tempdir layout:
    ///   <tmp>/lpm-home/         — synthesized $LPM_HOME
    ///   <tmp>/victim.txt        — file that MUST NOT be touched
    ///   <tmp>/victim-dir/       — directory that MUST NOT be touched
    /// Returns (LpmRoot anchored at lpm-home, victim file, victim dir).
    fn poisoned_setup() -> (tempfile::TempDir, LpmRoot, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("lpm-home");
        std::fs::create_dir_all(&home).unwrap();
        let root = LpmRoot::from_dir(&home);

        let victim_file = tmp.path().join("victim.txt");
        std::fs::write(&victim_file, b"DO NOT DELETE").unwrap();
        let victim_dir = tmp.path().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("nested.txt"), b"DO NOT DELETE EITHER").unwrap();

        (tmp, root, victim_file, victim_dir)
    }

    #[test]
    fn sweep_refuses_parent_traversal_tombstone_and_keeps_it_in_manifest() {
        let (_tmp, root, victim_file, victim_dir) = poisoned_setup();

        // The hostile tombstone tries to escape global_root via `..`.
        // From `<tmp>/lpm-home/global/`, going up four levels lands at
        // `/`, then we descend by name back to the victim. The exact
        // depth doesn't matter — any `..` must be refused regardless of
        // whether it would reach a real victim.
        let traversal = "../../victim-dir";
        seed_manifest_with_tombstones(&root, &[traversal]);

        let report = sweep_tombstones(&root).unwrap();

        // Sweep must refuse: nothing swept, one retained with a clear
        // poison-suspecting message.
        assert!(
            report.swept.is_empty(),
            "sweep must NOT consume parent-traversal tombstone"
        );
        assert_eq!(report.retained.len(), 1);
        assert_eq!(report.retained[0].relative_path, traversal);
        assert!(
            report.retained[0]
                .reason
                .contains("parent-directory traversal"),
            "retain reason must name the traversal hazard, got: {}",
            report.retained[0].reason
        );

        // Hostile tombstone must remain in the manifest so an operator
        // sees it (and so we don't silently launder a poisoned manifest
        // into a clean one).
        let m = read_for(&root).unwrap();
        assert_eq!(m.tombstones, vec![traversal.to_string()]);

        // Victims survive untouched.
        assert!(victim_file.exists());
        assert!(victim_dir.exists());
        assert!(victim_dir.join("nested.txt").exists());
    }

    #[test]
    fn sweep_refuses_absolute_path_tombstone() {
        let (_tmp, root, victim_file, _victim_dir) = poisoned_setup();

        // Absolute path tombstone — `Path::join` would replace the base
        // entirely, so the victim_file's absolute path lands directly
        // at remove_dir_all without ever touching global_root.
        let hostile = victim_file.to_string_lossy().into_owned();
        seed_manifest_with_tombstones(&root, &[&hostile]);

        let report = sweep_tombstones(&root).unwrap();
        assert!(report.swept.is_empty());
        assert_eq!(report.retained.len(), 1);
        assert!(
            report.retained[0]
                .reason
                .contains("not a relative path under the global root"),
            "retain reason must explain the absolute-path refusal, got: {}",
            report.retained[0].reason
        );

        // Manifest preserves the hostile entry for operator visibility.
        let m = read_for(&root).unwrap();
        assert_eq!(m.tombstones, vec![hostile]);

        // Victim survives.
        assert!(victim_file.exists());
        assert_eq!(std::fs::read(&victim_file).unwrap(), b"DO NOT DELETE");
    }

    #[test]
    fn sweep_refuses_empty_tombstone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed_manifest_with_tombstones(&root, &[""]);

        let report = sweep_tombstones(&root).unwrap();
        assert!(report.swept.is_empty());
        assert_eq!(report.retained.len(), 1);
        assert!(report.retained[0].reason.contains("empty tombstone"));
    }

    /// Mixed-batch behaviour: a hostile tombstone next to a legitimate
    /// one must NOT prevent the legitimate one from being swept. The
    /// hostile entry stays for the operator; the safe entry goes.
    #[test]
    fn sweep_processes_safe_tombstones_around_a_poisoned_one() {
        let (_tmp, root, _victim_file, victim_dir) = poisoned_setup();
        seed_install_root(&root, "installs/legit@1.0.0");
        seed_manifest_with_tombstones(&root, &["installs/legit@1.0.0", "../../victim-dir"]);

        let report = sweep_tombstones(&root).unwrap();

        assert_eq!(
            report.swept,
            vec!["installs/legit@1.0.0".to_string()],
            "the safe tombstone must still be swept"
        );
        assert_eq!(report.retained.len(), 1);
        assert_eq!(report.retained[0].relative_path, "../../victim-dir");

        let m = read_for(&root).unwrap();
        assert_eq!(m.tombstones, vec!["../../victim-dir".to_string()]);

        assert!(
            !root.global_root().join("installs/legit@1.0.0").exists(),
            "safe target should be gone"
        );
        assert!(victim_dir.exists(), "victim dir must remain");
    }

    /// Direct test of the validator helper. Faster signal during future
    /// refactors than going through the full sweep.
    #[test]
    fn validated_tombstone_path_unit_cases() {
        let global_root = Path::new("/home/user/.lpm/global");

        // Happy paths — the exact `installs/<name>@<version>` shape.
        assert!(validated_tombstone_path(global_root, "installs/eslint@9.24.0").is_ok());
        assert!(validated_tombstone_path(global_root, "installs/@scope+pkg@1.0.0").is_ok());
        assert!(validated_tombstone_path(global_root, r"installs\eslint@9.24.0").is_ok());

        // Pre-existing first-pass refusals.
        assert!(validated_tombstone_path(global_root, "").is_err());
        assert!(validated_tombstone_path(global_root, "../escape").is_err());
        assert!(validated_tombstone_path(global_root, "installs/../escape").is_err());
        assert!(validated_tombstone_path(global_root, "/etc/passwd").is_err());

        // These used to slip through the "stays under global_root" check and let
        // remove_dir_all wipe the whole global state or every install root.
        // Either of two refusal axes (shape OR component-kind) is
        // acceptable; both block the dangerous primitive.
        assert!(
            validated_tombstone_path(global_root, ".").is_err(),
            "`.` must be refused"
        );
        let installs_only = validated_tombstone_path(global_root, "installs").unwrap_err();
        assert!(
            installs_only.contains("expected exactly `installs/<name>@<version>`"),
            "`installs` must be refused with shape error: {installs_only}"
        );

        // CurDir is now an explicit refusal (real writers never emit `./`).
        let cur = validated_tombstone_path(global_root, "./installs/x@1.0.0").unwrap_err();
        assert!(cur.contains("current-directory"));

        // Three-segment / "extra" shapes.
        assert!(validated_tombstone_path(global_root, "installs/foo@1.0/extra").is_err());

        // First segment must be exactly `installs/`.
        let wrong_root =
            validated_tombstone_path(global_root, "scripts/eslint@9.24.0").unwrap_err();
        assert!(wrong_root.contains("first segment must be `installs/`"));

        // Leaf must contain `@`.
        let no_at = validated_tombstone_path(global_root, "installs/eslint").unwrap_err();
        assert!(no_at.contains("`<name>@<version>`"));

        assert!(validated_tombstone_path(global_root, "installs/pkg@1.0.0.").is_err());
        assert!(validated_tombstone_path(global_root, "installs/pkg@1.0.0 ").is_err());
    }

    #[test]
    #[cfg(unix)]
    fn absolute_install_root_validator_rejects_non_native_separator_alias() {
        let global_root = Path::new("/home/user/.lpm/global");
        let non_native = global_root.join(r"installs\pkg@1.0.0");

        assert!(validated_install_root_absolute(global_root, &non_native).is_err());
    }

    /// End-to-end poisoning scenario. A tombstone of `"."` would (pre-fix)
    /// have made the sweep
    /// `remove_dir_all(global_root)`, wiping the whole global tree —
    /// manifest, installs, WAL, the lot. Assert the tree survives.
    #[test]
    fn sweep_refuses_dot_tombstone_and_does_not_wipe_global_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        // Seed a sibling install root + a marker file directly under
        // global_root so we can detect a wipe (the marker would vanish
        // along with everything else under global_root).
        let canary = root.global_root().join(".canary");
        std::fs::create_dir_all(canary.parent().unwrap()).unwrap();
        std::fs::write(&canary, b"DO NOT DELETE").unwrap();
        seed_install_root(&root, "installs/legit@1.0.0");
        seed_manifest_with_tombstones(&root, &["."]);

        let report = sweep_tombstones(&root).unwrap();

        assert!(report.swept.is_empty(), "`.` must NOT be swept");
        assert_eq!(report.retained.len(), 1);
        assert_eq!(report.retained[0].relative_path, ".");

        // Global tree intact.
        assert!(
            canary.exists(),
            "canary file under global_root must survive"
        );
        assert!(
            root.global_root().join("installs/legit@1.0.0").exists(),
            "legit install root must survive"
        );
    }

    /// `"installs"` (just the bare prefix) used to pass the
    /// `starts_with(global_root)` check too. `remove_dir_all` on it
    /// would remove every globally-installed package's root in one
    /// shot. Assert the prefix is refused and existing installs survive.
    #[test]
    fn sweep_refuses_bare_installs_prefix_and_does_not_wipe_installs_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        seed_install_root(&root, "installs/a@1.0.0");
        seed_install_root(&root, "installs/b@2.0.0");
        seed_manifest_with_tombstones(&root, &["installs"]);

        let report = sweep_tombstones(&root).unwrap();

        assert!(report.swept.is_empty(), "`installs` must NOT be swept");
        assert_eq!(report.retained.len(), 1);
        assert_eq!(report.retained[0].relative_path, "installs");

        // Both real install roots survive.
        assert!(root.global_root().join("installs/a@1.0.0").exists());
        assert!(root.global_root().join("installs/b@2.0.0").exists());
    }

    #[test]
    fn sweep_removes_directory_links_inside_tombstone_without_touching_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path().join("lpm-home"));
        let outside = tmp.path().join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("keep.txt");
        fs::write(&outside_file, b"must survive").unwrap();

        let expected_bytes = seed_install_root(&root, "installs/linked@1.0.0");
        let link_inside = root
            .global_root()
            .join("installs/linked@1.0.0/nested/outside-link");
        lpm_common::create_dir_symlink_or_junction(&outside, &link_inside).unwrap();
        seed_manifest_with_tombstones(&root, &["installs/linked@1.0.0"]);

        let report = sweep_tombstones(&root).unwrap();
        assert_eq!(report.swept, vec!["installs/linked@1.0.0".to_string()]);
        assert!(
            report.retained.is_empty(),
            "retained: {:?}",
            report.retained
        );
        assert_eq!(report.freed_bytes, expected_bytes);
        assert!(!root.global_root().join("installs/linked@1.0.0").exists());
        assert_eq!(fs::read(&outside_file).unwrap(), b"must survive");
    }

    #[test]
    fn sweep_refuses_directory_link_at_tombstone_root_without_touching_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path().join("lpm-home"));
        let outside = tmp.path().join("outside-root-target");
        fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("keep.txt");
        fs::write(&outside_file, b"must survive").unwrap();

        let installs_dir = root.global_installs();
        fs::create_dir_all(&installs_dir).unwrap();
        let link_root = installs_dir.join("linked-root@1.0.0");
        lpm_common::create_dir_symlink_or_junction(&outside, &link_root).unwrap();
        seed_manifest_with_tombstones(&root, &["installs/linked-root@1.0.0"]);

        let report = sweep_tombstones(&root).unwrap();
        assert!(report.swept.is_empty());
        assert_eq!(report.retained.len(), 1);
        assert_eq!(fs::read(&outside_file).unwrap(), b"must survive");
    }

    #[test]
    fn sweep_handles_250_byte_install_leaf_under_bounded_staging_name() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let long_name = "a".repeat(244);
        let relative = format!("installs/{long_name}@1.0.0");
        assert_eq!(relative.strip_prefix("installs/").unwrap().len(), 250);

        let expected_bytes = seed_install_root(&root, &relative);
        seed_manifest_with_tombstones(&root, &[&relative]);

        let report = sweep_tombstones(&root).unwrap();
        assert_eq!(report.swept, vec![relative.clone()]);
        assert!(
            report.retained.is_empty(),
            "retained: {:?}",
            report.retained
        );
        assert_eq!(report.freed_bytes, expected_bytes);
        assert!(!root.global_root().join(&relative).exists());
        assert!(read_for(&root).unwrap().tombstones.is_empty());
    }

    #[test]
    fn sweep_recovers_orphaned_staged_directory_after_interrupted_sweep() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        write_for(&root, &GlobalManifest::default()).unwrap();

        // Simulate a process that renamed a tombstone to `.lpm-sweep-*` and
        // committed the manifest before crashing prior to Phase 2 deletion.
        let expected_bytes = seed_install_root(&root, "installs/.lpm-sweep-99999-0");
        fs::write(root.global_installs().join(".lpm-sweep-99999-0.lock"), b"").unwrap();

        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 1);

        let report = sweep_tombstones(&root).unwrap();
        assert_eq!(
            report.swept,
            vec!["installs/.lpm-sweep-99999-0".to_string()]
        );
        assert!(report.retained.is_empty());
        assert_eq!(report.freed_bytes, expected_bytes);
        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 0);
        let remaining: Vec<_> = fs::read_dir(root.global_installs())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .collect();
        assert!(
            remaining.is_empty(),
            "orphan dir and lockfile should both be cleaned up: {remaining:?}"
        );
    }

    #[test]
    fn sweep_recovers_staged_directory_when_interrupted_before_manifest_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed_manifest_with_tombstones(&root, &["installs/crashed@1.0.0"]);

        // Simulate rename completing while manifest still holds the old entry.
        let expected_bytes = seed_install_root(&root, "installs/.lpm-sweep-99999-1");

        let report = sweep_tombstones(&root).unwrap();
        assert_eq!(report.freed_bytes, expected_bytes);
        assert!(report.retained.is_empty());
        assert!(read_for(&root).unwrap().tombstones.is_empty());
        assert!(!root.global_installs().join(".lpm-sweep-99999-1").exists());
        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 0);
    }

    #[test]
    fn sweep_skips_actively_locked_staged_directory_owned_by_another_worker() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        write_for(&root, &GlobalManifest::default()).unwrap();

        let expected_bytes = seed_install_root(&root, "installs/.lpm-sweep-88888-0");
        let installs = GlobalInstallsDirectory::open_if_exists(&root)
            .unwrap()
            .unwrap();
        let active_lock = installs
            .try_lock_entry(OsStr::new(".lpm-sweep-88888-0.lock"))
            .unwrap()
            .expect("test owns the staged dir lock");

        // While held, a concurrent sweep must not touch the live staged dir.
        let while_locked = sweep_tombstones(&root).unwrap();
        assert!(while_locked.swept.is_empty());
        assert!(root.global_installs().join(".lpm-sweep-88888-0").exists());

        // Once the other worker exits and drops its lock, the next sweep cleans it.
        drop(active_lock);
        let after_unlock = sweep_tombstones(&root).unwrap();
        assert_eq!(after_unlock.freed_bytes, expected_bytes);
        assert!(!root.global_installs().join(".lpm-sweep-88888-0").exists());
    }

    #[cfg(unix)]
    #[test]
    fn sweep_retains_discoverable_staged_directory_when_delete_fails_under_lock_contention() {
        use std::os::unix::fs::PermissionsExt as _;

        // Root ignores mode 0500 directory permissions, so skip if running as root.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let expected_bytes = seed_install_root(&root, "installs/locked-tree@1.0.0");
        seed_manifest_with_tombstones(&root, &["installs/locked-tree@1.0.0"]);

        // Make both nested directories read-only so Phase 2 fails after Phase 1 stages the root,
        // regardless of filesystem readdir order between `nested/a.txt` and `nested/deeper`.
        let nested_dir = root.global_root().join("installs/locked-tree@1.0.0/nested");
        let deeper_dir = nested_dir.join("deeper");
        fs::set_permissions(&deeper_dir, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&nested_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let first = try_sweep_tombstones(&root).unwrap();
        assert!(first.swept.is_empty());
        assert_eq!(first.retained.len(), 1);
        assert_eq!(
            first.retained[0].relative_path,
            "installs/locked-tree@1.0.0"
        );
        assert_eq!(
            try_count_pending_tombstones(&root).unwrap(),
            1,
            "failed staged directory must remain discoverable to prune dry-run"
        );

        // Locate the staged directory, restore permissions, and confirm a subsequent sweep clears it.
        let staged_path = fs::read_dir(root.global_installs())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .find(|path| {
                path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(SWEEP_STAGING_PREFIX) && !n.ends_with(SWEEP_LOCK_SUFFIX)
                })
            })
            .expect("staged directory must stay on disk");
        fs::set_permissions(
            staged_path.join("nested"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::set_permissions(
            staged_path.join("nested/deeper"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let second = sweep_tombstones(&root).unwrap();
        assert_eq!(second.swept.len(), 1);
        assert!(second.retained.is_empty());
        assert!(
            second.freed_bytes >= 10 && second.freed_bytes <= expected_bytes,
            "second sweep should free at least the blocked nested files, got {}",
            second.freed_bytes
        );
        assert!(!staged_path.exists());
        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 0);
    }

    #[test]
    fn sweep_ignores_unrelated_and_referenced_prefix_colliding_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        // An arbitrary directory starting with `.lpm-sweep-` (missing `<pid>-<seq>`)
        // AND a manifest-referenced directory that even matches `.lpm-sweep-<pid>-<seq>-<leaf>`
        // must both be ignored by count and sweep.
        let unreferenced_non_staging = "installs/.lpm-sweep-evil@1.0.0";
        let referenced_staging_shape = "installs/.lpm-sweep-1234-0-active@1.0.0";
        seed_install_root(&root, unreferenced_non_staging);
        seed_install_root(&root, referenced_staging_shape);

        let mut manifest = GlobalManifest::default();
        manifest
            .packages
            .insert("active".to_string(), active_entry(referenced_staging_shape));
        write_for(&root, &manifest).unwrap();

        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 0);
        let report = sweep_tombstones(&root).unwrap();
        assert!(report.swept.is_empty());
        assert!(report.retained.is_empty());
        assert!(root.global_root().join(unreferenced_non_staging).is_dir());
        assert!(root.global_root().join(referenced_staging_shape).is_dir());
    }

    #[test]
    fn sweep_reclaims_legacy_staging_dirs_with_lock_suffix_and_long_names() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        write_for(&root, &GlobalManifest::default()).unwrap();

        let lock_suffixed_legacy = ".lpm-sweep-4242-0-pkg@1.0.0-alpha.lock";
        let long_legacy_leaf = format!("{}@1.0.0", "a".repeat(228));
        let long_legacy = format!(".lpm-sweep-4242-1-{long_legacy_leaf}");
        assert!(
            long_legacy.len() + SWEEP_LOCK_SUFFIX.len() > MAX_STAGING_LOCK_NAME_BYTES,
            "test fixture must exceed 255 bytes when .lock is appended directly"
        );

        let bytes_a = seed_install_root(&root, &format!("installs/{lock_suffixed_legacy}"));
        let bytes_b = seed_install_root(&root, &format!("installs/{long_legacy}"));

        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 2);
        let report = sweep_tombstones(&root).unwrap();
        assert_eq!(report.swept.len(), 2);
        assert!(report.retained.is_empty());
        assert_eq!(report.freed_bytes, bytes_a + bytes_b);
        assert!(!root.global_installs().join(lock_suffixed_legacy).exists());
        assert!(!root.global_installs().join(&long_legacy).exists());
        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 0);
    }

    #[test]
    fn blocking_sweep_drains_backlog_larger_than_per_pass_fd_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        let total = MAX_STAGED_ENTRIES_PER_PASS + 12;
        let mut tombstones = Vec::with_capacity(total);
        let mut expected_bytes = 0u64;
        for idx in 0..total {
            let rel = format!("installs/backlog-{idx}@1.0.0");
            expected_bytes += seed_install_root(&root, &rel);
            tombstones.push(rel);
        }
        let refs: Vec<&str> = tombstones.iter().map(String::as_str).collect();
        seed_manifest_with_tombstones(&root, &refs);

        // Opportunistic sweep processes one bounded batch per call.
        let opportunistic = try_sweep_tombstones(&root).unwrap();
        assert_eq!(opportunistic.swept.len(), MAX_STAGED_ENTRIES_PER_PASS);
        assert_eq!(
            try_count_pending_tombstones(&root).unwrap(),
            total - MAX_STAGED_ENTRIES_PER_PASS
        );

        // Blocking sweep drains the remainder cleanly across bounded batches.
        let blocking = sweep_tombstones(&root).unwrap();
        assert_eq!(blocking.swept.len(), total - MAX_STAGED_ENTRIES_PER_PASS);
        assert!(blocking.retained.is_empty());
        assert_eq!(
            opportunistic.freed_bytes + blocking.freed_bytes,
            expected_bytes
        );
        assert_eq!(try_count_pending_tombstones(&root).unwrap(), 0);
    }
}
