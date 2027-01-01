//! `lpm cache prune` — implementation.
//!
//! Walks the default v2 and experimental-v3 virtual stores and
//! removes entries no longer reachable from any registered project's
//! `node_modules/` symlink graph. Per-mode behavior:
//!
//! - **Default (registry-backed):** read
//!   `~/.lpm/known-projects.json`, drop entries pointing at deleted
//!   project paths, walk every surviving project's `node_modules/` to
//!   collect root graph-keys, BFS through `LinkMeta.deps[].target_graph_key`
//!   to mark all reachable graph-keys, and treat every other
//!   `links/<*>/` entry as an orphan. Object orphans are computed
//!   separately by joining each surviving link's `LinkMeta.object_path`
//!   tail with the names under `objects/`.
//!
//! - **`--project <path>` (manual repair):** skip the registry, walk
//!   only the supplied project. Useful after a corrupted registry or
//!   a machine restore where the registry doesn't reflect actual
//!   project state.
//!
//! - **`--max-age <duration>`:** further restrict pruning to entries
//!   whose `last_referenced_at` is older than the supplied duration.
//!   Treat fresh entries as live even when unreachable from any
//!   registered project — the registry might be stale and the entry
//!   might be in-use by an unrecorded project.
//!
//! - **`--apply`:** actually delete orphan entries AND sweep any
//!   pending global-install tombstones (deferred deletion roots from
//!   prior `lpm uninstall -g` runs that couldn't delete inline).
//!   Default is dry-run.
//!
//! ## Safety rails (preplan)
//!
//! - Canonicalized paths in the registry — symlink-cwd quirks don't
//!   accumulate aliased entries.
//! - Atomic registry rewrites via `<path>.tmp.<pid>` → rename in
//!   [`lpm_common::known_projects::write`].
//! - `last_seen` tracking on every install registration so future
//!   registry-GC workflows have a basis to filter on.
//! - Silent drop on missing project paths during the registry walk.
//! - Tombstone-only degraded mode when the registry is unusable
//!   (missing, malformed JSON, schema mismatch, or unreadable) AND no
//!   `--project` is supplied. Orphan detection is skipped; the
//!   tombstone sweep still runs under `--apply`. Treating an unusable
//!   registry as "no recorded projects" instead of refusing to walk
//!   would mark every link entry as orphaned and wipe the live store
//!   on the next apply — the degraded path is the safety contract.

use lpm_cli_ui::install_ui;
use lpm_common::Timestamp;
use lpm_common::timestamp::Duration as Age;
use lpm_common::{
    LpmError, LpmRoot, known_projects, sanitize_for_terminal,
    try_with_shared_lock_readonly_fallback, with_exclusive_lock,
    with_shared_lock_readonly_fallback,
};
use lpm_store::v2::Store as V2Store;
use serde::Serialize;
use serde::ser::SerializeSeq;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::cache::PruneFlags;

mod inventory;

/// How long a package in the global store stays after it was last installed or
/// linked, although no known project uses it.
pub const RECENT_LINKS: Age = Age::seconds(30 * 86_400);

/// Outcome of a prune walk. Used by the human + JSON emitters; tests
/// also assert against this shape directly so the algorithm can be
/// unit-tested without spawning the CLI.
#[derive(Debug, Clone, Default)]
pub struct PruneSummary {
    /// `true` iff the walk ran in `--apply` mode and orphans were
    /// actually deleted; `false` for dry-run.
    pub applied: bool,
    /// Number of registered projects whose `node_modules/` was walked.
    /// Always `1` in `--project` mode.
    pub projects_walked: usize,
    /// Number of stale registry entries dropped during the walk.
    /// `0` in `--project` mode (registry untouched).
    pub registry_entries_dropped: usize,
    /// `links/<key>/` entries on disk before the walk.
    pub link_entries_total: usize,
    /// Graph-keys marked as reachable from some project's roots.
    pub link_entries_reachable: usize,
    /// Link entries that no project uses, kept because they were installed or
    /// linked within [`RECENT_LINKS`].
    pub link_entries_kept_recent: usize,
    /// Orphan link entries — pruneable per the algorithm.
    pub link_entries_orphaned: Vec<PathBuf>,
    /// `objects/<sri>/` entries on disk before the walk.
    pub object_entries_total: usize,
    /// Object SRIs referenced by some surviving link entry's sidecar.
    pub object_entries_reachable: usize,
    /// Orphan objects — pruneable per the algorithm.
    pub object_entries_orphaned: Vec<PathBuf>,
    pub cas_trees_total: usize,
    pub cas_tree_files_orphaned: Vec<PathBuf>,
    pub cas_blobs_total: usize,
    pub cas_blob_files_orphaned: Vec<PathBuf>,
    pub cas_source_record_files_orphaned: Vec<PathBuf>,
    pub cas_source_validation_files_orphaned: Vec<PathBuf>,
    pub cas_materialized_total: usize,
    pub cas_materialized_entries_orphaned: Vec<PathBuf>,
    /// `compat/<key>/` cached framework-compatibility islands on disk.
    pub compat_islands_total: usize,
    /// Orphan compat islands — pruneable. An island is orphaned when it is
    /// incomplete (no completion sentinel — crashed mid-build) or, under
    /// `--max-age`, its sentinel mtime (last-used stamp) predates the
    /// cutoff. Without reachability we evict islands by LRU, never by the
    /// project walk, so a complete recently-used island is always kept.
    pub compat_islands_orphaned: Vec<PathBuf>,
    /// Content-addressed lifecycle-build artifacts on disk.
    pub build_artifacts_total: usize,
    /// Incomplete or age-expired lifecycle-build artifacts.
    pub build_artifacts_orphaned: Vec<PathBuf>,
    /// Total bytes that would be / were freed by deleting orphans.
    /// This is the logical sum of eligible file lengths. Hardlinks and
    /// copy-on-write extents can make the physical result smaller.
    pub bytes_freed_or_eligible: u64,
    /// Adopted object segments whose owning `links/<key1>` is being pruned
    /// while another surviving `links/<key2>` still references the same object.
    /// Promoted back to `objects/<segment>` before deleting `link_entries_orphaned`.
    pub(crate) adopted_objects_to_promote: Vec<String>,
    /// Increase in filesystem free space observed across an applied prune.
    /// `None` for dry-runs, unsupported platforms, or when unrelated writes
    /// make the before/after delta indeterminate.
    pub observed_physical_bytes_freed: Option<u64>,
    /// Number of pending global-install tombstones (deferred-uninstall
    /// roots from `lpm uninstall -g`) counted at preview time. Both
    /// dry-run and `--apply` populate this — it represents the count
    /// the sweep WILL operate on.
    pub tombstones_pending: usize,
    /// Tombstones successfully swept under `--apply`. Zero in dry-run.
    pub tombstones_swept: usize,
    /// Tombstones whose on-disk delete failed under `--apply` (e.g.
    /// Windows sharing violation, perms). Stays in the global manifest
    /// for the next sweep to retry.
    pub tombstones_retained: Vec<lpm_global::SweepFailure>,
    /// Bytes freed across successful tombstone deletes under `--apply`.
    pub tombstone_bytes_freed: u64,
    /// `true` when the project registry is missing AND no explicit
    /// `--project` was passed. In this state we have no roots, so
    /// orphan detection is unsafe (every link entry would look
    /// unreachable). The orphan walk is skipped, but `--apply` still
    /// runs the tombstone sweep — `lpm uninstall -g`'s deferred
    /// cleanup must remain reachable without a populated registry.
    pub registry_missing: bool,
    /// `true` when the project registry exists but is corrupt
    /// (malformed JSON, schema mismatch, or unreadable). Same
    /// orphan-walk-skipped behavior as [`Self::registry_missing`] —
    /// treating a corrupt registry as an empty root set would wipe
    /// the live store on `--apply`. Surfaced as a distinct field
    /// (vs. folding into `registry_missing`) so the human + JSON
    /// emitters can produce an actionable corruption warning instead
    /// of "no registry yet" which would mislead the user.
    pub registry_corrupt: bool,
    /// Human-readable description of why the registry was rejected,
    /// populated alongside [`Self::registry_corrupt`]. Empty on the
    /// healthy and missing-but-not-corrupt paths.
    pub registry_corrupt_reason: String,
    /// Human-readable failure from counting pending tombstones in
    /// dry-run preview. `Some(_)` indicates the global manifest exists
    /// but `try_count_pending_tombstones` could not read or parse it —
    /// the dry-run preview cannot distinguish "no tombstones" from
    /// "tombstone state unknown" without this field. JSON consumers
    /// rely on it to avoid treating a corrupted manifest as healthy.
    pub tombstone_count_error: Option<String>,
    /// Human-readable failure from `sweep_tombstones` under `--apply`.
    /// `Some(_)` indicates the sweep returned `Err` — e.g. manifest
    /// unreadable, future schema, permission denied. The retained list
    /// stays empty in this case and `tombstones_swept` stays zero, so
    /// without this field the JSON envelope would look identical to a
    /// successful no-op sweep.
    pub tombstone_sweep_error: Option<String>,
    /// `--project` mode: the other registered projects that link to a package
    /// this prune removes.
    pub other_projects_affected: Vec<PathBuf>,
    /// As [`Self::other_projects_affected`], for the folders of global tools.
    pub global_tools_affected: Vec<PathBuf>,
    /// `--project` mode: why a project or tool may be missing from these lists.
    pub other_projects_unknown: Option<String>,
    live_graph_keys: HashSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub link_entries_orphaned: usize,
    pub object_entries_orphaned: usize,
    pub analysis: PruneAnalysis,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PruneAnalysis {
    #[default]
    Available,
    RegistryMissing,
    RegistryCorrupt(String),
}

struct PruneLinkEntry {
    raw_dir: PathBuf,
    graph_key_digest_hex: String,
    dependency_graph_keys: Vec<String>,
    /// `None` for a linked directory's entry, which no object backs.
    object_segment: Option<String>,
    last_referenced_at: Option<lpm_common::Timestamp>,
}

struct PruneDiscovery {
    projects: Arc<[PathBuf]>,
    root_link_dirs: Vec<HashSet<PathBuf>>,
    registry_entries_dropped: usize,
    missing_projects: Vec<PathBuf>,
    sweep_copy_owners: bool,
    analysis: PruneAnalysis,
    tombstones_pending: usize,
    tombstone_count_error: Option<String>,
    #[cfg(all(test, unix))]
    project_scans: usize,
}

struct StoreDiscovery {
    projects: Arc<[PathBuf]>,
    root_link_dirs: HashSet<PathBuf>,
    registry_entries_dropped: usize,
    analysis: PruneAnalysis,
    tombstones_pending: usize,
    tombstone_count_error: Option<String>,
}

/// Entry point for the CLI dispatcher. Resolves both virtual stores + flags,
/// runs the algorithm under the store reader/writer lock, and emits
/// human or JSON output.
///
/// Locking. Coordinate with concurrent installs / audits / queries
/// through the store reader/writer lock at `~/.lpm/store/.gc.lock`.
/// Dry-run only reads the store + sidecars + project registry, so it
/// takes the **shared** half. `--apply` mutates the store (rm orphans,
/// sweep tombstones) and takes the **exclusive** half — it queues
/// behind in-flight readers and blocks new readers until the apply
/// finishes. The locking model is documented at
/// [`lpm store` — Locking model](https://cli.lpm.dev/docs/infra/store#locking-model).
pub fn run<'fut>(
    root: &'fut LpmRoot,
    json_output: bool,
    flags: PruneFlags<'fut>,
    clear_cached_profile: fn(&LpmRoot),
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        let start = Instant::now();
        if !flags.apply {
            lpm_global::recover::require_settled(root)?;
            if root
                .global_root()
                .join("local-link-transaction.json")
                .try_exists()?
            {
                return Err(LpmError::Store(
                "global state needs recovery before a preview; run `lpm global list`, then retry"
                    .into(),
            ));
            }
        }
        let prune_result = execute_prune(root, &flags);
        if flags.apply {
            // Clear even on partial failure because earlier deletions may already have landed.
            clear_cached_profile(root);
        }
        let summary = prune_result?;

        if json_output {
            emit_json(&summary)?;
        } else {
            emit_human(&summary, flags.apply, start.elapsed())?;
        }

        if prune_had_errors(&summary) {
            if json_output {
                return Err(LpmError::ExitCode(1));
            }
            return Err(LpmError::Store(
                "cache prune could not complete every requested cleanup step".into(),
            ));
        }

        Ok(())
    })
}

/// Apply the same locked, safety-checked prune used by
/// `lpm cache prune --apply` without emitting a nested command response.
pub fn apply_for_doctor(
    root: &LpmRoot,
    clear_cached_profile: fn(&LpmRoot),
) -> Result<PruneSummary, LpmError> {
    let flags = PruneFlags {
        apply: true,
        keep_recent_links: Some(RECENT_LINKS),
        ..PruneFlags::default()
    };
    let prune_result = execute_prune(root, &flags);
    clear_cached_profile(root);
    let summary = prune_result?;
    if prune_had_errors(&summary) {
        return Err(LpmError::Store(
            "cache prune could not complete every requested cleanup step".into(),
        ));
    }
    Ok(summary)
}

/// Non-blocking read-only dry-run prune summary for the menubar Profile tab.
/// Runs the same recovery preflight as `lpm cache prune`, refuses symlinked
/// store roots, and returns `Ok(None)` immediately if another process holds the
/// exclusive store lock.
pub fn preview_for_profile(root: &LpmRoot) -> Result<Option<PruneSummary>, LpmError> {
    if let Ok(meta) = std::fs::symlink_metadata(root.store_root())
        && lpm_common::is_symlink_or_junction(&meta)
    {
        return Err(LpmError::Store(
            "local store root is a symbolic link; inspect it in your terminal".into(),
        ));
    }
    lpm_global::recover::require_settled(root)?;
    if root
        .global_root()
        .join("local-link-transaction.json")
        .try_exists()?
    {
        return Err(LpmError::Store(
            "global state needs recovery before a preview; run `lpm global list`, then retry"
                .into(),
        ));
    }
    let flags = PruneFlags {
        keep_recent_links: Some(RECENT_LINKS),
        ..PruneFlags::default()
    };
    let v2_store = V2Store::from_lpm_root_for_version(root, lpm_store::StoreVersion::V2);
    let v3_store = V2Store::from_lpm_root_for_version(root, lpm_store::StoreVersion::V3);
    try_with_shared_lock_readonly_fallback(root.store_lock(), || {
        run_all_virtual_stores_locked(root, &v2_store, &v3_store, &flags, flags.max_age)
    })
}

fn execute_prune(root: &LpmRoot, flags: &PruneFlags<'_>) -> Result<PruneSummary, LpmError> {
    let v2_store = V2Store::from_lpm_root_for_version(root, lpm_store::StoreVersion::V2);
    let v3_store = V2Store::from_lpm_root_for_version(root, lpm_store::StoreVersion::V3);
    let max_age = flags.max_age;

    if flags.apply {
        // A script of the install may be what runs this, so the wait has an end.
        const WAIT: std::time::Duration = std::time::Duration::from_secs(60);
        std::fs::create_dir_all(root.store_root())?;
        let _no_undoable_install = lpm_common::acquire_single_file_exclusive_lock_within(
            root.undoable_installs_lock(),
            WAIT,
        )?
        .ok_or_else(|| {
            LpmError::Store(
                "cache prune: a workspace install is still running; try again when it finishes"
                    .into(),
            )
        })?;
        with_exclusive_lock(root.store_lock(), || {
            run_all_virtual_stores_locked(root, &v2_store, &v3_store, flags, max_age)
        })
    } else {
        with_shared_lock_readonly_fallback(root.store_lock(), || {
            run_all_virtual_stores_locked(root, &v2_store, &v3_store, flags, max_age)
        })
    }
}

fn run_all_virtual_stores_locked(
    root: &LpmRoot,
    v2_store: &V2Store,
    v3_store: &V2Store,
    flags: &PruneFlags<'_>,
    max_age: Option<Age>,
) -> Result<PruneSummary, LpmError> {
    let free_before = flags
        .apply
        .then(|| lpm_common::filesystem_available_bytes(v3_store.paths().root()))
        .flatten();
    let stores = [v2_store, v3_store];
    // Open existing store directories without creating missing generations
    // (such as `v3/`) up front so `--apply` on a 100%-full disk never fails
    // with ENOSPC before freeing orphaned objects.
    let directories = [
        inventory::open_store(root, v2_store, false)?,
        inventory::open_store(root, v3_store, false)?,
    ];
    for (store, directory) in stores.into_iter().zip(&directories) {
        if let Some(directory) = directory {
            inventory::validate_layout(store, directory)?;
        }
    }
    let discovery = discover_prune_inputs(root, &stores, flags, true)?;
    let missing_projects = discovery.missing_projects;
    let sweep_copy_owners = discovery.sweep_copy_owners;
    let mut roots = discovery.root_link_dirs.into_iter();
    let v2_roots = roots.next().expect("v2 store must have a root set");
    let v3_roots = roots.next().expect("v3 store must have a root set");
    debug_assert!(roots.next().is_none());
    let common = |root_link_dirs| StoreDiscovery {
        projects: Arc::clone(&discovery.projects),
        root_link_dirs,
        registry_entries_dropped: discovery.registry_entries_dropped,
        analysis: discovery.analysis.clone(),
        tombstones_pending: discovery.tombstones_pending,
        tombstone_count_error: discovery.tombstone_count_error.clone(),
    };
    let mut v2 = plan_locked(root, v2_store, flags, max_age, Some(common(v2_roots)))?;
    let mut v3 = plan_locked(root, v3_store, flags, max_age, Some(common(v3_roots)))?;
    for ((store, directory), plan) in stores.into_iter().zip(&directories).zip([&v2, &v3]) {
        if let Some(directory) = directory {
            inventory::validate_deletion_parents(directory, store, plan)?;
        }
    }
    let others = flags
        .project
        .is_some()
        .then(|| other_projects_losing_packages(root, &stores, &discovery.projects, [&v2, &v3]));
    if let Some(project) = missing_projects.iter().find(|project| project.exists()) {
        return Err(LpmError::Store(format!(
            "cache prune: {} was missing and is back; nothing was removed, run the command again",
            project.display()
        )));
    }
    let mut extra_freed_bytes = 0u64;
    if flags.apply {
        let mut tombstones_handled = false;
        if let Some(v2_dir) = directories[0].as_ref() {
            apply_plan(root, v2_store, &mut v2, false, v2_dir)?;
        } else {
            v2.applied = true;
        }
        if let Some(v3_dir) = directories[1].as_ref() {
            apply_plan(root, v3_store, &mut v3, true, v3_dir)?;
            tombstones_handled = true;
        } else {
            v3.applied = true;
        }
        if !tombstones_handled {
            sweep_global_tombstones_into_summary(root, &mut v3);
        }
        for store in stores {
            if let Err(error) = store.sweep_checked_pins() {
                tracing::debug!("left the records of checked pins as they are: {error}");
            }
            if let Err(error) = store.sweep_link_staging() {
                tracing::debug!("left some abandoned link staging as it is: {error}");
            }
            match store.sweep_abandoned_object_staging() {
                Ok((_, freed)) => add_removed_bytes(&mut extra_freed_bytes, freed),
                Err(error) => {
                    tracing::debug!("left some abandoned object staging as it is: {error}");
                }
            }
        }
        if let Ok(freed) = sweep_abandoned_store_clean_retirements(&root.store_root()) {
            add_removed_bytes(&mut extra_freed_bytes, freed);
        }
        // Rewrite `known-projects.json` and sweep copy owners AFTER freeing
        // orphaned store objects so a 100%-full disk reclaims space first.
        if !missing_projects.is_empty() {
            known_projects::forget_missing(&root.known_projects(), &missing_projects)?;
        }
        if sweep_copy_owners {
            lpm_store::CopyOwners::of(root).sweep()?;
        }
    }
    let mut summary = merge_prune_summaries(v2, v3);
    add_removed_bytes(&mut summary.bytes_freed_or_eligible, extra_freed_bytes);
    if let Some((affected, unknown)) = others {
        // The registry holds real paths.
        let tools = root.global_root();
        let tools = tools.canonicalize().unwrap_or(tools);
        (
            summary.global_tools_affected,
            summary.other_projects_affected,
        ) = affected
            .into_iter()
            .partition(|project| project.starts_with(&tools));
        summary.other_projects_unknown = unknown;
    }
    summary.observed_physical_bytes_freed = free_before.and_then(|before| {
        lpm_common::filesystem_available_bytes(v3_store.paths().root())?.checked_sub(before)
    });
    Ok(summary)
}

fn merge_prune_summaries(mut left: PruneSummary, right: PruneSummary) -> PruneSummary {
    left.applied |= right.applied;
    left.projects_walked = left.projects_walked.max(right.projects_walked);
    left.registry_entries_dropped = left
        .registry_entries_dropped
        .max(right.registry_entries_dropped);
    left.link_entries_total = left
        .link_entries_total
        .saturating_add(right.link_entries_total);
    left.link_entries_reachable = left
        .link_entries_reachable
        .saturating_add(right.link_entries_reachable);
    left.link_entries_kept_recent = left
        .link_entries_kept_recent
        .saturating_add(right.link_entries_kept_recent);
    left.link_entries_orphaned
        .extend(right.link_entries_orphaned);
    left.object_entries_total = left
        .object_entries_total
        .saturating_add(right.object_entries_total);
    left.object_entries_reachable = left
        .object_entries_reachable
        .saturating_add(right.object_entries_reachable);
    left.object_entries_orphaned
        .extend(right.object_entries_orphaned);
    left.adopted_objects_to_promote
        .extend(right.adopted_objects_to_promote);
    left.cas_trees_total = left.cas_trees_total.saturating_add(right.cas_trees_total);
    left.cas_tree_files_orphaned
        .extend(right.cas_tree_files_orphaned);
    left.cas_blobs_total = left.cas_blobs_total.saturating_add(right.cas_blobs_total);
    left.cas_blob_files_orphaned
        .extend(right.cas_blob_files_orphaned);
    left.cas_source_record_files_orphaned
        .extend(right.cas_source_record_files_orphaned);
    left.cas_source_validation_files_orphaned
        .extend(right.cas_source_validation_files_orphaned);
    left.cas_materialized_total = left
        .cas_materialized_total
        .saturating_add(right.cas_materialized_total);
    left.cas_materialized_entries_orphaned
        .extend(right.cas_materialized_entries_orphaned);
    left.compat_islands_total = left
        .compat_islands_total
        .saturating_add(right.compat_islands_total);
    left.compat_islands_orphaned
        .extend(right.compat_islands_orphaned);
    left.build_artifacts_total = left
        .build_artifacts_total
        .saturating_add(right.build_artifacts_total);
    left.build_artifacts_orphaned
        .extend(right.build_artifacts_orphaned);
    left.bytes_freed_or_eligible = left
        .bytes_freed_or_eligible
        .saturating_add(right.bytes_freed_or_eligible);
    left.observed_physical_bytes_freed = left
        .observed_physical_bytes_freed
        .or(right.observed_physical_bytes_freed);
    left.tombstones_pending = left.tombstones_pending.max(right.tombstones_pending);
    left.tombstones_swept = left.tombstones_swept.max(right.tombstones_swept);
    if !right.tombstones_retained.is_empty() {
        left.tombstones_retained = right.tombstones_retained;
    }
    left.tombstone_bytes_freed = left
        .tombstone_bytes_freed
        .saturating_add(right.tombstone_bytes_freed);
    left.registry_missing |= right.registry_missing;
    left.registry_corrupt |= right.registry_corrupt;
    if left.registry_corrupt_reason.is_empty() {
        left.registry_corrupt_reason = right.registry_corrupt_reason;
    }
    left.tombstone_count_error = left.tombstone_count_error.or(right.tombstone_count_error);
    left.tombstone_sweep_error = left.tombstone_sweep_error.or(right.tombstone_sweep_error);
    left.live_graph_keys.extend(right.live_graph_keys);
    left
}

fn prune_had_errors(summary: &PruneSummary) -> bool {
    summary.tombstone_count_error.is_some()
        || summary.tombstone_sweep_error.is_some()
        || !summary.tombstones_retained.is_empty()
}

/// Inner body executed under the store lock. Pulled out so the lock
/// closure has a single sync entry point.
#[cfg(test)]
fn run_locked(
    root: &LpmRoot,
    v2_store: &V2Store,
    flags: &PruneFlags<'_>,
    max_age: Option<Age>,
    handle_tombstones: bool,
    discovery: Option<StoreDiscovery>,
) -> Result<PruneSummary, LpmError> {
    let (store_discovery, missing_projects, sweep_copy_owners) = match discovery {
        Some(d) => (Some(d), Vec::new(), false),
        None => {
            let stores = [v2_store];
            let d = discover_prune_inputs(root, &stores, flags, true)?;
            let mut roots = d.root_link_dirs.into_iter();
            let root_link_dirs = roots.next().expect("store must have a root set");
            (
                Some(StoreDiscovery {
                    projects: d.projects,
                    root_link_dirs,
                    registry_entries_dropped: d.registry_entries_dropped,
                    analysis: d.analysis,
                    tombstones_pending: d.tombstones_pending,
                    tombstone_count_error: d.tombstone_count_error,
                }),
                d.missing_projects,
                d.sweep_copy_owners,
            )
        }
    };
    let mut summary = plan_locked(root, v2_store, flags, max_age, store_discovery)?;
    if flags.apply {
        if let Some(directory) = inventory::open_store(root, v2_store, false)? {
            apply_plan(root, v2_store, &mut summary, handle_tombstones, &directory)?;
        } else {
            if handle_tombstones {
                sweep_global_tombstones_into_summary(root, &mut summary);
            }
            summary.applied = true;
        }
        if let Ok((_, freed)) = v2_store.sweep_abandoned_object_staging() {
            add_removed_bytes(&mut summary.bytes_freed_or_eligible, freed);
        }
        if let Ok(freed) = sweep_abandoned_store_clean_retirements(&root.store_root()) {
            add_removed_bytes(&mut summary.bytes_freed_or_eligible, freed);
        }
        if !missing_projects.is_empty() {
            known_projects::forget_missing(&root.known_projects(), &missing_projects)?;
        }
        if sweep_copy_owners {
            lpm_store::CopyOwners::of(root).sweep()?;
        }
    }
    Ok(summary)
}

fn plan_locked(
    root: &LpmRoot,
    v2_store: &V2Store,
    flags: &PruneFlags<'_>,
    max_age: Option<Age>,
    discovery: Option<StoreDiscovery>,
) -> Result<PruneSummary, LpmError> {
    let mut summary = compute_prune(root, v2_store, flags, max_age, true, discovery)
        .map(|(summary, _)| summary)?;

    if !summary.registry_missing
        && !summary.registry_corrupt
        && let Some(cas_plan) = v2_store.file_cas_prune_plan(&summary.object_entries_orphaned)?
    {
        summary.cas_trees_total = cas_plan.trees_total;
        summary.cas_blobs_total = cas_plan.blobs_total;
        summary.cas_tree_files_orphaned = cas_plan.tree_files_orphaned;
        summary.cas_blob_files_orphaned = cas_plan.blob_files_orphaned;
        summary.cas_source_record_files_orphaned = cas_plan.source_record_files_orphaned;
        summary.cas_source_validation_files_orphaned = cas_plan.source_validation_files_orphaned;
        summary.cas_materialized_total = cas_plan.materialized_total;
        summary.cas_materialized_entries_orphaned = cas_plan.materialized_entries_orphaned;
        if !flags.apply {
            for path in summary
                .cas_tree_files_orphaned
                .iter()
                .chain(&summary.cas_blob_files_orphaned)
                .chain(&summary.cas_source_record_files_orphaned)
                .chain(&summary.cas_source_validation_files_orphaned)
            {
                summary.bytes_freed_or_eligible = summary
                    .bytes_freed_or_eligible
                    .saturating_add(path.metadata().map_or(0, |metadata| metadata.len()));
            }
            for entry in &summary.cas_materialized_entries_orphaned {
                summary.bytes_freed_or_eligible = summary
                    .bytes_freed_or_eligible
                    .saturating_add(dir_size(entry).unwrap_or(0));
            }
        }
    }

    Ok(summary)
}

fn is_enospc_error(error: &LpmError) -> bool {
    let LpmError::Io(io_err) = error else {
        return false;
    };
    is_enospc_io(io_err)
}

fn is_enospc_io(io_err: &std::io::Error) -> bool {
    matches!(
        io_err.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    )
}

fn sweep_global_tombstones_into_summary(root: &LpmRoot, summary: &mut PruneSummary) {
    match lpm_global::sweep_tombstones(root) {
        Ok(sweep) => {
            summary.tombstones_swept = sweep.swept.len();
            summary.tombstones_retained = sweep.retained;
            summary.tombstone_bytes_freed = sweep.freed_bytes;
        }
        Err(e) => {
            let msg = e.to_string();
            tracing::warn!("cache prune: global tombstone sweep failed: {msg}");
            summary.tombstone_sweep_error = Some(msg);
        }
    }
}

/// Sweep any `.tmp.clean.*` directories left inside `store_root` by an
/// interrupted `lpm store clean`. Safe under the exclusive store lock.
fn sweep_abandoned_store_clean_retirements(store_root: &Path) -> Result<u64, LpmError> {
    const CLEAN_RETIRE_PREFIX: &str = ".tmp.clean.";
    let entries = match std::fs::read_dir(store_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let mut freed = 0u64;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|s| s.starts_with(CLEAN_RETIRE_PREFIX))
        {
            continue;
        }
        match lpm_common::remove_path_entry_counting_freed_bytes(&entry.path()) {
            Ok(bytes) => add_removed_bytes(&mut freed, bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(freed)
}

fn apply_plan(
    root: &LpmRoot,
    v2_store: &V2Store,
    summary: &mut PruneSummary,
    handle_tombstones: bool,
    directory: &cap_std::fs::Dir,
) -> Result<(), LpmError> {
    {
        summary.bytes_freed_or_eligible = 0;
        let prune_tombstone_path = v2_store.paths().root().join(".prune-tombstones");
        let mut prune_tombstones = match PruneTombstones::open_in(
            directory.try_clone()?,
            &prune_tombstone_path,
            true,
            v2_store.uses_serialized_volume_metadata(),
        ) {
            Ok(Some(tombstones)) => tombstones,
            Ok(None) => unreachable!("creating the prune tombstone root must return Some"),
            Err(err) if is_enospc_error(&err) => {
                // On a 0-bytes-free filesystem where even creating
                // `.prune-tombstones` returns ENOSPC, operate in direct-delete
                // mode under the exclusive store lock so orphaned entries can
                // be unlinked first to reclaim space.
                PruneTombstones::direct_only(
                    directory.try_clone()?,
                    &prune_tombstone_path,
                    v2_store.uses_serialized_volume_metadata(),
                )
            }
            Err(err) => return Err(err),
        };
        prune_tombstones.sweep()?;
        // When the registry is missing OR corrupt AND no explicit
        // `--project` was given, `compute_prune_plan` skipped the
        // reachability walk and `link_entries_orphaned` /
        // `object_entries_orphaned` are empty — orphan deletion must
        // be skipped to avoid erroneously wiping the store. The
        // tombstone sweep below still runs because it's independent
        // of project reachability.
        if !summary.registry_missing && !summary.registry_corrupt {
            // Promote any adopted object back to `objects/<segment>` before
            // deleting an orphaned `links/<key1>` that still backs another
            // retained link entry (`links/<key2>`). If a modified adopted
            // package cannot be verified for promotion, keep its owning link
            // directory rather than aborting the entire prune.
            for segment in &summary.adopted_objects_to_promote {
                if let Err(err) = v2_store.promote_adopted_object_segment_for_prune(segment) {
                    tracing::warn!(
                        "cache prune: skipping orphan removal for unverifiable adopted object {segment}: {err}"
                    );
                    if let Some(owning_link) = v2_store.adopted_link_dir_for_segment(segment) {
                        summary
                            .link_entries_orphaned
                            .retain(|dir| dir != &owning_link);
                    }
                }
            }
            add_removed_bytes(
                &mut summary.bytes_freed_or_eligible,
                prune_tombstones.remove_directories(&summary.link_entries_orphaned)?,
            );
            add_removed_bytes(
                &mut summary.bytes_freed_or_eligible,
                prune_tombstones.remove_directories(&summary.object_entries_orphaned)?,
            );
            if !summary.object_entries_orphaned.is_empty()
                || !summary.adopted_objects_to_promote.is_empty()
                || !summary.link_entries_orphaned.is_empty()
            {
                v2_store.invalidate_object_meta_index();
            }
            for source_record in &summary.cas_source_record_files_orphaned {
                add_removed_bytes(
                    &mut summary.bytes_freed_or_eligible,
                    prune_tombstones.remove_file_direct(source_record, false)?,
                );
            }
            for validation in &summary.cas_source_validation_files_orphaned {
                add_removed_bytes(
                    &mut summary.bytes_freed_or_eligible,
                    prune_tombstones.remove_file_direct(validation, false)?,
                );
            }
            add_removed_bytes(
                &mut summary.bytes_freed_or_eligible,
                prune_tombstones.remove_directories(&summary.cas_materialized_entries_orphaned)?,
            );
            for manifest in &summary.cas_tree_files_orphaned {
                add_removed_bytes(
                    &mut summary.bytes_freed_or_eligible,
                    prune_tombstones.remove_file_direct(manifest, false)?,
                );
            }
            for blob in &summary.cas_blob_files_orphaned {
                add_removed_bytes(
                    &mut summary.bytes_freed_or_eligible,
                    prune_tombstones.remove_file_direct(blob, true)?,
                );
            }
        }

        // Compat-island eviction runs unconditionally under `--apply` —
        // unlike link/object orphan deletion it's LRU + crash-recovery
        // (never reachability), so a missing/corrupt registry can't make it
        // wrongly wipe a live island.
        add_removed_bytes(
            &mut summary.bytes_freed_or_eligible,
            prune_tombstones.remove_directories(&summary.compat_islands_orphaned)?,
        );
        add_removed_bytes(
            &mut summary.bytes_freed_or_eligible,
            prune_tombstones.remove_directories(&summary.build_artifacts_orphaned)?,
        );
        remove_orphaned_build_locks_in(v2_store, directory)?;
        remove_orphaned_build_entry_locks_in(v2_store, directory, &summary.live_graph_keys)?;
        // Only ever removes what sits beside an object that is gone, so it
        // runs whatever the project registry says.
        let swept_object_meta_bytes = v2_store.sweep_orphan_object_metadata()?;
        if swept_object_meta_bytes > 0 {
            v2_store.invalidate_object_meta_index();
        }
        add_removed_bytes(
            &mut summary.bytes_freed_or_eligible,
            swept_object_meta_bytes,
        );

        // Sweep deferred global-uninstall tombstones. Errors are
        // surfaced via `summary.tombstone_sweep_error` (and a
        // `tracing::warn`) instead of being collapsed into an empty
        // report — that's the L53 contract: the JSON envelope and the
        // human output must let consumers tell "no tombstones" apart
        // from "could not inspect tombstones." Runs unconditionally
        // under `--apply`, including the registry-missing degraded
        // path so `lpm uninstall -g`'s deferred-cleanup retry remains
        // reachable when `~/.lpm/known-projects.json` hasn't been
        // populated yet (registry writes are best-effort during
        // install per `crates/lpm-common/src/known_projects.rs:102`).
        if handle_tombstones {
            sweep_global_tombstones_into_summary(root, summary);
        }
        summary.applied = true;
    }

    Ok(())
}

fn add_removed_bytes(total: &mut u64, removed: u64) {
    *total = total.saturating_add(removed);
}

#[cfg(test)]
fn sweep_prune_tombstones(tombstone_root: &Path) -> Result<(), LpmError> {
    if let Some(tombstones) = PruneTombstones::open(tombstone_root, false)? {
        tombstones.sweep()?;
    }
    Ok(())
}

const MAX_CACHED_PRUNE_PARENT_DIRS: usize = 32;
const PARALLEL_TOMBSTONE_SWEEP_THRESHOLD: usize = 8;
const PARALLEL_DRY_RUN_DIR_SIZE_THRESHOLD: usize = 32;

fn directory_sweep_workers(serialized_volume: bool) -> usize {
    let cpus = lpm_common::resources::effective_cpu_count();
    if serialized_volume {
        cpus.min(2)
    } else {
        cpus.min(8)
    }
}

struct PruneTombstones {
    store_directory: cap_std::fs::Dir,
    directory: Option<cap_std::fs::Dir>,
    path: PathBuf,
    parent_dirs: HashMap<PathBuf, Option<cap_std::fs::Dir>>,
    sweep_workers: usize,
}

impl PruneTombstones {
    fn direct_only(
        store_directory: cap_std::fs::Dir,
        path: &Path,
        serialized_volume: bool,
    ) -> Self {
        Self {
            store_directory,
            directory: None,
            path: path.to_path_buf(),
            parent_dirs: HashMap::new(),
            sweep_workers: directory_sweep_workers(serialized_volume),
        }
    }
    #[cfg(test)]
    fn open(path: &Path, create: bool) -> Result<Option<Self>, LpmError> {
        let parent_path = path.parent().ok_or_else(|| {
            LpmError::Store(format!(
                "cache prune tombstone root has no parent: {}",
                path.display()
            ))
        })?;
        if create {
            std::fs::create_dir_all(parent_path)?;
        }
        let parent =
            match cap_std::fs::Dir::open_ambient_dir(parent_path, cap_std::ambient_authority()) {
                Ok(parent) => parent,
                Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            };
        Self::open_in(
            parent,
            path,
            create,
            V2Store::at(parent_path).uses_serialized_volume_metadata(),
        )
    }

    fn open_in(
        parent: cap_std::fs::Dir,
        path: &Path,
        create: bool,
        serialized_volume: bool,
    ) -> Result<Option<Self>, LpmError> {
        let name = path.file_name().ok_or_else(|| {
            LpmError::Store(format!(
                "cache prune tombstone root has no name: {}",
                path.display()
            ))
        })?;
        let directory = if create {
            super::cache::open_or_create_directory(
                &parent,
                name,
                path,
                "cache prune tombstone root",
            )?
        } else {
            use cap_fs_ext::DirExt as _;

            match parent.open_dir_nofollow(name) {
                Ok(directory) => directory,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(LpmError::Store(format!(
                        "refusing cache prune tombstone root at {}: {error}",
                        path.display()
                    )));
                }
            }
        };
        restrict_prune_tombstone_directory(&directory)?;
        Ok(Some(Self {
            store_directory: parent,
            directory: Some(directory),
            path: path.to_path_buf(),
            parent_dirs: HashMap::new(),
            sweep_workers: directory_sweep_workers(serialized_volume),
        }))
    }

    fn sweep(&self) -> Result<(), LpmError> {
        let Some(directory) = self.directory.as_ref() else {
            return Ok(());
        };
        let mut names = Vec::new();
        for entry in directory.entries()? {
            names.push(entry?.file_name());
        }
        self.sweep_entries(&names)?;
        Ok(())
    }

    fn resolve_target<'a>(&self, path: &'a Path) -> Result<(&'a Path, &'a OsStr), LpmError> {
        let parent_path = path.parent().ok_or_else(|| {
            LpmError::Store(format!(
                "cache prune target has no parent: {}",
                path.display()
            ))
        })?;
        let source_name = path.file_name().ok_or_else(|| {
            LpmError::Store(format!(
                "cache prune target has no name: {}",
                path.display()
            ))
        })?;
        let store_path = self
            .path
            .parent()
            .ok_or_else(|| LpmError::Store("cache prune: invalid store boundary".into()))?;
        let relative = parent_path
            .strip_prefix(store_path)
            .map_err(|_| LpmError::Store("cache prune: deletion target escapes store".into()))?;
        Ok((relative, source_name))
    }

    fn open_parent_dir(&mut self, relative: &Path) -> Result<Option<&cap_std::fs::Dir>, LpmError> {
        if !self.parent_dirs.contains_key(relative) {
            if self.parent_dirs.len() >= MAX_CACHED_PRUNE_PARENT_DIRS {
                self.parent_dirs.clear();
            }
            let opened = inventory::open_directory(&self.store_directory, relative)?;
            self.parent_dirs.insert(relative.to_path_buf(), opened);
        }
        Ok(self.parent_dirs.get(relative).and_then(Option::as_ref))
    }

    /// Unlink a single regular CAS orphan directly inside its validated open
    /// shard directory. Single-file `unlink` is already atomic, avoiding the
    /// rename-to-tombstone round-trip on thousands of CAS files; unexpected
    /// non-file entries fall back to the tombstone path.
    fn remove_file_direct(
        &mut self,
        path: &Path,
        may_have_hardlinks: bool,
    ) -> Result<u64, LpmError> {
        let (relative, source_name) = self.resolve_target(path)?;
        let Some(source_parent) = self.open_parent_dir(relative)? else {
            return Ok(0);
        };
        let metadata = match source_parent.symlink_metadata(source_name) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => {
                return Err(LpmError::Store(format!(
                    "cache prune: failed to inspect {}: {error}",
                    path.display()
                )));
            }
        };
        if metadata.is_file() && !super::cache::cap_metadata_is_link_or_reparse(&metadata) {
            return match lpm_common::cap_remove_file_counting_freed_bytes(
                source_parent,
                source_name,
                &metadata,
                may_have_hardlinks,
            ) {
                Ok(freed) => Ok(freed),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
                Err(error) => Err(LpmError::Store(format!(
                    "cache prune: failed to remove {}: {error}",
                    path.display()
                ))),
            };
        }
        self.remove(path)
    }

    fn stage_for_removal(&mut self, path: &Path) -> Result<Option<OsString>, LpmError> {
        use rand::Rng;

        let (relative, source_name) = self.resolve_target(path)?;
        let suffix = rand::rng().next_u64();
        let label = source_name.to_string_lossy();
        let tombstone_name = format!("{label}.{suffix:016x}");
        let Some(tombstone_dir) = self.directory.as_ref() else {
            return Ok(None);
        };
        if !self.parent_dirs.contains_key(relative) {
            if self.parent_dirs.len() >= MAX_CACHED_PRUNE_PARENT_DIRS {
                self.parent_dirs.clear();
            }
            let opened = inventory::open_directory(&self.store_directory, relative)?;
            self.parent_dirs.insert(relative.to_path_buf(), opened);
        }
        let Some(source_parent) = self.parent_dirs.get(relative).and_then(Option::as_ref) else {
            return Ok(None);
        };
        match source_parent.rename(source_name, tombstone_dir, OsStr::new(&tombstone_name)) {
            Ok(()) => Ok(Some(OsString::from(tombstone_name))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) if is_enospc_io(&error) => Ok(None),
            Err(error) => Err(LpmError::Store(format!(
                "cache prune: failed to tombstone {} under {}: {error}",
                path.display(),
                self.path.display()
            ))),
        }
    }

    fn remove_in_place_direct(&mut self, path: &Path) -> Result<u64, LpmError> {
        let (relative, source_name) = self.resolve_target(path)?;
        let Some(source_parent) = self.open_parent_dir(relative)? else {
            return Ok(0);
        };
        Ok(super::cache::remove_open_entry_with_size(source_parent, source_name)?.unwrap_or(0))
    }

    fn remove(&mut self, path: &Path) -> Result<u64, LpmError> {
        if self.directory.is_none() {
            return self.remove_in_place_direct(path);
        }
        let Some(tombstone_name) = self.stage_for_removal(path)? else {
            // Either already absent or ENOSPC prevented tombstoning; try
            // direct in-place removal (no-op if already absent).
            return self.remove_in_place_direct(path);
        };
        let directory = self.directory.as_ref().expect("tombstone directory open");
        Ok(super::cache::remove_open_entry_with_size(directory, &tombstone_name)?.unwrap_or(0))
    }

    fn remove_directories(&mut self, paths: &[PathBuf]) -> Result<u64, LpmError> {
        if paths.is_empty() {
            return Ok(0);
        }
        if self.directory.is_none()
            || paths.len() < PARALLEL_TOMBSTONE_SWEEP_THRESHOLD
            || self.sweep_workers <= 1
        {
            let mut total = 0u64;
            for path in paths {
                add_removed_bytes(&mut total, self.remove(path)?);
            }
            return Ok(total);
        }
        let mut total = 0u64;
        let mut staged = Vec::with_capacity(paths.len());
        for path in paths {
            if let Some(name) = self.stage_for_removal(path)? {
                staged.push(name);
            } else {
                add_removed_bytes(&mut total, self.remove_in_place_direct(path)?);
            }
        }
        add_removed_bytes(&mut total, self.sweep_entries(&staged)?);
        Ok(total)
    }

    fn sweep_entries(&self, names: &[OsString]) -> Result<u64, LpmError> {
        if names.is_empty() {
            return Ok(0);
        }
        let Some(directory) = self.directory.as_ref() else {
            return Ok(0);
        };
        if names.len() < PARALLEL_TOMBSTONE_SWEEP_THRESHOLD || self.sweep_workers <= 1 {
            let mut total = 0u64;
            for name in names {
                if let Some(removed) = super::cache::remove_open_entry_with_size(directory, name)? {
                    add_removed_bytes(&mut total, removed);
                }
            }
            return Ok(total);
        }

        let desired_helpers = self.sweep_workers.min(names.len()).saturating_sub(1);
        let next_index = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);

        let run_worker = || -> Result<u64, LpmError> {
            let mut local_bytes = 0u64;
            while !failed.load(Ordering::Relaxed) {
                let idx = next_index.fetch_add(1, Ordering::Relaxed);
                let Some(name) = names.get(idx) else {
                    break;
                };
                match super::cache::remove_open_entry_with_size(directory, name) {
                    Ok(Some(bytes)) => add_removed_bytes(&mut local_bytes, bytes),
                    Ok(None) => {}
                    Err(error) => {
                        failed.store(true, Ordering::Relaxed);
                        return Err(error);
                    }
                }
            }
            Ok(local_bytes)
        };

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(desired_helpers);
            for _ in 0..desired_helpers {
                match spawn_prune_worker(scope, run_worker) {
                    Ok(handle) => handles.push(handle),
                    Err(_) => break,
                }
            }

            let mut total = 0u64;
            let mut first_error: Option<LpmError> = None;
            match run_worker() {
                Ok(bytes) => add_removed_bytes(&mut total, bytes),
                Err(error) => first_error = Some(error),
            }
            for handle in handles {
                match handle.join() {
                    Ok(Ok(bytes)) => add_removed_bytes(&mut total, bytes),
                    Ok(Err(error)) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                    Err(_) => {
                        if first_error.is_none() {
                            first_error = Some(LpmError::Store(
                                "cache prune: tombstone sweep worker panicked".into(),
                            ));
                        }
                    }
                }
            }
            match first_error {
                Some(error) => Err(error),
                None => Ok(total),
            }
        })
    }
}

#[cfg(test)]
thread_local! {
    static FORCE_PRUNE_SPAWN_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn spawn_prune_worker<'scope, 'env, T, F>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    f: F,
) -> std::io::Result<std::thread::ScopedJoinHandle<'scope, T>>
where
    T: Send + 'scope,
    F: FnOnce() -> T + Send + 'scope,
{
    #[cfg(test)]
    if FORCE_PRUNE_SPAWN_FAILURE.with(std::cell::Cell::get) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "injected prune worker spawn failure",
        ));
    }
    std::thread::Builder::new().spawn_scoped(scope, f)
}

#[cfg(unix)]
fn restrict_prune_tombstone_directory(directory: &cap_std::fs::Dir) -> Result<(), LpmError> {
    use cap_std::fs::PermissionsExt as _;

    directory.set_permissions(".", cap_std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix implementation, which sets the directory mode"
)]
fn restrict_prune_tombstone_directory(_directory: &cap_std::fs::Dir) -> Result<(), LpmError> {
    Ok(())
}

#[cfg(test)]
fn remove_orphaned_build_entry_locks(
    store: &V2Store,
    live_graph_keys: &HashSet<String>,
) -> Result<(), LpmError> {
    let directory =
        cap_std::fs::Dir::open_ambient_dir(store.paths().root(), cap_std::ambient_authority())?;
    remove_orphaned_build_entry_locks_in(store, &directory, live_graph_keys)
}

fn remove_orphaned_build_locks_in(
    store: &V2Store,
    directory: &cap_std::fs::Dir,
) -> Result<(), LpmError> {
    let path = store.paths().build_locks_root();
    let relative = path
        .strip_prefix(store.paths().root())
        .map_err(|_| LpmError::Store("cache prune: invalid lock path".into()))?;
    let Some(locks) = inventory::open_directory(directory, relative)? else {
        return Ok(());
    };
    let builds_relative = store
        .paths()
        .builds_root()
        .strip_prefix(store.paths().root())
        .map_err(|_| LpmError::Store("cache prune: invalid build path".into()))?;
    let builds = inventory::open_directory(directory, builds_relative)?;
    for entry in locks.entries()? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && name_str.starts_with("adopt-")
            && name_str.ends_with(".lock")
        {
            locks.remove_file(name)?;
            continue;
        }
        let Some(key) = advisory_lock_key(Path::new(&name)) else {
            continue;
        };
        let exists = if let Some(builds) = &builds {
            match builds.symlink_metadata(key) {
                Ok(_) => true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => return Err(error.into()),
            }
        } else {
            false
        };
        if !exists {
            locks.remove_file(name)?;
        }
    }
    Ok(())
}

fn remove_orphaned_build_entry_locks_in(
    store: &V2Store,
    directory: &cap_std::fs::Dir,
    live_graph_keys: &HashSet<String>,
) -> Result<(), LpmError> {
    let path = store.paths().build_entry_locks_root();
    let relative = path
        .strip_prefix(store.paths().root())
        .map_err(|_| LpmError::Store("cache prune: invalid lock path".into()))?;
    let Some(locks) = inventory::open_directory(directory, relative)? else {
        return Ok(());
    };
    for entry in locks.entries()? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && name_str.starts_with("adopt-")
            && name_str.ends_with(".lock")
        {
            locks.remove_file(name)?;
            continue;
        }
        let Some(key) = advisory_lock_key(Path::new(&name)) else {
            continue;
        };
        if !live_graph_keys.contains(key) {
            locks.remove_file(name)?;
        }
    }
    Ok(())
}

fn advisory_lock_key(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    let key = [".lock.writer-intent", ".lock.writer-queue", ".lock"]
        .into_iter()
        .find_map(|suffix| name.strip_suffix(suffix))?;
    (key.len() == 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')))
    .then_some(key)
}

/// Compute (but don't apply) the prune plan. Pulled out so unit tests
/// exercise the algorithm against synthetic stores without touching
/// the filesystem outside of a tempdir.
#[cfg(all(test, unix))]
pub fn compute_prune_plan(
    root: &LpmRoot,
    v2_store: &V2Store,
    flags: &PruneFlags<'_>,
    max_age: Option<Age>,
) -> Result<PruneSummary, LpmError> {
    compute_prune(root, v2_store, flags, max_age, true, None).map(|(summary, _)| summary)
}

#[cfg(all(test, unix))]
pub fn compute_prune_stats(
    root: &LpmRoot,
    v2_store: &V2Store,
    flags: &PruneFlags<'_>,
    max_age: Option<Age>,
) -> Result<PruneStats, LpmError> {
    compute_prune(root, v2_store, flags, max_age, false, None).map(|(_, stats)| stats)
}

pub fn compute_prune_stats_for_stores(
    root: &LpmRoot,
    stores: &[V2Store],
) -> Result<Vec<PruneStats>, LpmError> {
    let flags = PruneFlags {
        keep_recent_links: Some(RECENT_LINKS),
        ..PruneFlags::default()
    };
    let store_refs = stores.iter().collect::<Vec<_>>();
    let discovery = discover_prune_inputs(root, &store_refs, &flags, false)?;
    stores
        .iter()
        .zip(discovery.root_link_dirs)
        .map(|(store, roots)| {
            compute_prune(
                root,
                store,
                &flags,
                None,
                false,
                Some(StoreDiscovery {
                    projects: Arc::clone(&discovery.projects),
                    root_link_dirs: roots,
                    registry_entries_dropped: discovery.registry_entries_dropped,
                    analysis: discovery.analysis.clone(),
                    tombstones_pending: discovery.tombstones_pending,
                    tombstone_count_error: discovery.tombstone_count_error.clone(),
                }),
            )
            .map(|(_, stats)| stats)
        })
        .collect()
}

/// The `links` folder of each store, with the store's version.
struct LinkRoots {
    paths: Vec<PathBuf>,
    versions: Vec<lpm_store::StoreVersion>,
}

impl LinkRoots {
    fn of(stores: &[&V2Store]) -> Self {
        Self {
            paths: stores
                .iter()
                .map(|store| {
                    std::fs::canonicalize(store.paths().links_root())
                        .unwrap_or_else(|_| store.paths().links_root())
                })
                .collect(),
            versions: stores
                .iter()
                .map(|store| store.paths().store_version())
                .collect(),
        }
    }

    /// Adds the entries `project` links to, to the set of the store that holds
    /// each.
    fn collect_linked_from(
        &self,
        project: &Path,
        linked: &mut [HashSet<PathBuf>],
    ) -> Result<(), LpmError> {
        collect_project_link_roots_for_stores(project, &self.paths, linked)?;
        if let Some(manifest) = read_project_manifest(project)?
            && let Some(version) = manifest.global_store
        {
            // The manifest also names the packages only the project's hidden
            // fallback links to.
            for ((links_root, linked), store_version) in
                self.paths.iter().zip(linked).zip(&self.versions)
            {
                if *store_version == version {
                    linked.extend(
                        manifest
                            .store_keys
                            .iter()
                            .map(|key| links_root.join(key))
                            .filter(|entry| entry.is_dir()),
                    );
                }
            }
        }
        Ok(())
    }
}

/// The folders whose packages the installed global tools run from. Each is in the
/// project registry too, unless that was lost, or a linked checkout moved.
fn installed_global_tools(root: &LpmRoot) -> Vec<PathBuf> {
    let Ok(manifest) = lpm_global::read_for(root) else {
        return Vec::new();
    };
    manifest
        .packages
        .values()
        .filter_map(|tool| match tool.source {
            lpm_global::PackageSource::LocalLink => {
                tool.saved_spec.strip_prefix("link:").map(PathBuf::from)
            }
            _ => Some(root.global_root().join(&tool.root)),
        })
        .filter_map(|dir| dir.canonicalize().ok())
        .collect()
}

/// The importers that link into the global store and that the store's own records
/// lead to, whether the project registry has them or not: it may have been lost.
fn recorded_global_importers(root: &LpmRoot) -> Vec<PathBuf> {
    let tools = installed_global_tools(root);
    let mut importers = Vec::new();
    for folder in lpm_store::CopyOwners::of(root)
        .owners()
        .into_iter()
        .chain(tools.iter().cloned())
    {
        if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(&folder) {
            importers.push(workspace.root);
            importers.extend(workspace.members.into_iter().map(|member| member.path));
        }
        importers.push(folder);
    }
    importers.retain(|dir| lpm_common::modules_yaml::may_link_into_global_store(dir));
    importers.extend(tools);
    importers
        .into_iter()
        .filter_map(|dir| dir.canonicalize().ok())
        .filter(|dir| dir.is_dir())
        .collect()
}

/// The registered projects outside `named` that link to an entry the `plans`
/// remove, and why the list may be incomplete. A plan keeps everything that a
/// kept entry depends on, so the entries a project links to directly are enough
/// to tell.
fn other_projects_losing_packages(
    root: &LpmRoot,
    stores: &[&V2Store; 2],
    named: &[PathBuf],
    plans: [&PruneSummary; 2],
) -> (Vec<PathBuf>, Option<String>) {
    let link_roots = LinkRoots::of(stores);
    let removed: HashSet<PathBuf> = link_roots
        .paths
        .iter()
        .zip(plans)
        .flat_map(|(links_root, plan)| {
            plan.link_entries_orphaned
                .iter()
                .filter_map(|entry| entry.file_name())
                .map(|name| links_root.join(name))
        })
        .collect();
    if removed.is_empty() {
        return (Vec::new(), None);
    }
    let registry = match known_projects::try_load(&root.known_projects()) {
        Ok(registry) => registry,
        Err(known_projects::LoadError::NotFound) => {
            return (Vec::new(), Some("no project registry".into()));
        }
        Err(error) => return (Vec::new(), Some(error.to_string())),
    };
    let mut affected = Vec::new();
    let mut unknown = None;
    let registered = registry.projects.into_iter().map(|entry| entry.path);
    let projects: std::collections::BTreeSet<PathBuf> =
        registered.chain(recorded_global_importers(root)).collect();
    for project in projects {
        match std::fs::metadata(&project) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                unknown = Some(prune_inspection_error(&project, error).to_string());
                continue;
            }
            Ok(_) => {}
        }
        if named
            .iter()
            .any(|known| lpm_workspace::is_same_directory(known, &project))
        {
            continue;
        }
        let mut linked = vec![HashSet::new(); stores.len()];
        match link_roots.collect_linked_from(&project, &mut linked) {
            Ok(()) => {
                if linked.iter().flatten().any(|entry| removed.contains(entry)) {
                    affected.push(project);
                }
            }
            Err(error) => unknown = Some(error.to_string()),
        }
    }
    (affected, unknown)
}

fn discover_prune_inputs(
    root: &LpmRoot,
    stores: &[&V2Store],
    flags: &PruneFlags<'_>,
    count_tombstones: bool,
) -> Result<PruneDiscovery, LpmError> {
    let registry_path = root.known_projects();
    let mut projects = Vec::new();
    let mut registry_entries_dropped = 0usize;
    let mut missing_projects = Vec::new();
    let mut sweep_copy_owners = false;
    let mut analysis = PruneAnalysis::Available;

    if let Some(explicit) = flags.project {
        let project = std::fs::canonicalize(explicit).map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("cache prune: --project {explicit} unreadable: {error}"),
            ))
        })?;
        if !std::fs::metadata(&project)?.is_dir() {
            return Err(LpmError::Store(format!(
                "cache prune: --project {explicit} must be a directory"
            )));
        }
        // A workspace's members may link into the store while its root doesn't.
        if let Some(workspace) = lpm_workspace::discover_workspace(&project)
            .map_err(|error| LpmError::Workspace(error.to_string()))?
        {
            projects.push(workspace.root);
            projects.extend(workspace.members.into_iter().map(|member| member.path));
        }
        if !projects
            .iter()
            .any(|known| lpm_workspace::is_same_directory(known, &project))
        {
            projects.push(project);
        }
    } else {
        match known_projects::try_load(&registry_path) {
            Ok(registry) => {
                projects.reserve(registry.projects.len());
                for entry in registry.projects {
                    match std::fs::metadata(&entry.path) {
                        Ok(meta) if meta.is_dir() => projects.push(entry.path),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            missing_projects.push(entry.path);
                        }
                        Ok(_) => {
                            return Err(LpmError::Store(format!(
                                "cache prune: registered project is not a directory: {}",
                                entry.path.display()
                            )));
                        }
                        Err(error) => return Err(prune_inspection_error(&entry.path, error)),
                    }
                }
                for importer in recorded_global_importers(root) {
                    if !projects.contains(&importer) {
                        projects.push(importer);
                    }
                }
                registry_entries_dropped = missing_projects.len();
                sweep_copy_owners = flags.apply;
            }
            Err(known_projects::LoadError::NotFound) => {
                analysis = PruneAnalysis::RegistryMissing;
            }
            Err(error) => {
                analysis = PruneAnalysis::RegistryCorrupt(error.to_string());
            }
        }
    }

    let link_roots = LinkRoots::of(stores);
    let mut root_link_dirs = vec![HashSet::new(); stores.len()];
    #[cfg(all(test, unix))]
    let mut project_scans = 0usize;
    if analysis == PruneAnalysis::Available {
        for project in projects.iter() {
            link_roots.collect_linked_from(project, &mut root_link_dirs)?;
            #[cfg(all(test, unix))]
            {
                project_scans = project_scans.saturating_add(1);
            }
        }
    }

    let (tombstones_pending, tombstone_count_error) = if count_tombstones {
        count_tombstones_with_error_capture(root)
    } else {
        (0, None)
    };

    Ok(PruneDiscovery {
        projects: projects.into(),
        root_link_dirs,
        registry_entries_dropped,
        missing_projects,
        sweep_copy_owners,
        analysis,
        tombstones_pending,
        tombstone_count_error,
        #[cfg(all(test, unix))]
        project_scans,
    })
}

fn compute_prune(
    root: &LpmRoot,
    v2_store: &V2Store,
    flags: &PruneFlags<'_>,
    max_age: Option<Age>,
    build_full_plan: bool,
    discovery: Option<StoreDiscovery>,
) -> Result<(PruneSummary, PruneStats), LpmError> {
    let discovery = match discovery {
        Some(discovery) => discovery,
        None => {
            let stores = [v2_store];
            let discovery = discover_prune_inputs(root, &stores, flags, build_full_plan)?;
            let mut roots = discovery.root_link_dirs.into_iter();
            let root_link_dirs = roots.next().expect("store must have a root set");
            debug_assert!(roots.next().is_none());
            StoreDiscovery {
                projects: discovery.projects,
                root_link_dirs,
                registry_entries_dropped: discovery.registry_entries_dropped,
                analysis: discovery.analysis,
                tombstones_pending: discovery.tombstones_pending,
                tombstone_count_error: discovery.tombstone_count_error,
            }
        }
    };
    let registry_missing = discovery.analysis == PruneAnalysis::RegistryMissing;
    let registry_corrupt_reason = match &discovery.analysis {
        PruneAnalysis::RegistryCorrupt(reason) => reason.clone(),
        _ => String::new(),
    };
    let registry_corrupt = !registry_corrupt_reason.is_empty();
    let registry_entries_dropped = discovery.registry_entries_dropped;
    let tombstones_pending = discovery.tombstones_pending;
    let tombstone_count_error = discovery.tombstone_count_error;
    let projects = discovery.projects;
    let root_link_dirs = discovery.root_link_dirs;
    let analysis = discovery.analysis;

    if registry_missing || registry_corrupt {
        // No usable roots — return an empty plan that
        // [`run_locked`] will treat as tombstone-only. The
        // tombstone count is populated so dry-run still surfaces
        // the work `--apply` will do.
        let (compat_islands_total, compat_islands_orphaned) = if build_full_plan {
            compute_compat_island_orphans(v2_store.paths().compat_root(), max_age)?
        } else {
            (0, Vec::new())
        };
        let (build_artifacts_total, build_artifacts_orphaned) = if build_full_plan {
            compute_build_artifact_orphans(v2_store.paths().builds_root(), max_age)?
        } else {
            (0, Vec::new())
        };
        let bytes_freed_or_eligible = if build_full_plan && !flags.apply {
            compat_islands_orphaned
                .iter()
                .chain(&build_artifacts_orphaned)
                .map(|dir| dir_size(dir).unwrap_or(0))
                .fold(0u64, u64::saturating_add)
        } else {
            0
        };
        return Ok((
            PruneSummary {
                applied: false,
                projects_walked: 0,
                registry_entries_dropped,
                link_entries_total: 0,
                link_entries_reachable: 0,
                link_entries_kept_recent: 0,
                link_entries_orphaned: Vec::new(),
                object_entries_total: 0,
                object_entries_reachable: 0,
                object_entries_orphaned: Vec::new(),
                cas_trees_total: 0,
                cas_tree_files_orphaned: Vec::new(),
                cas_blobs_total: 0,
                cas_blob_files_orphaned: Vec::new(),
                cas_source_record_files_orphaned: Vec::new(),
                cas_source_validation_files_orphaned: Vec::new(),
                cas_materialized_total: 0,
                cas_materialized_entries_orphaned: Vec::new(),
                compat_islands_total,
                compat_islands_orphaned,
                build_artifacts_total,
                build_artifacts_orphaned,
                bytes_freed_or_eligible,
                adopted_objects_to_promote: Vec::new(),
                observed_physical_bytes_freed: None,
                tombstones_pending,
                tombstones_swept: 0,
                tombstones_retained: Vec::new(),
                tombstone_bytes_freed: 0,
                registry_missing,
                registry_corrupt,
                registry_corrupt_reason,
                tombstone_count_error,
                tombstone_sweep_error: None,
                other_projects_affected: Vec::new(),
                global_tools_affected: Vec::new(),
                other_projects_unknown: None,
                live_graph_keys: HashSet::new(),
            },
            PruneStats {
                analysis,
                ..PruneStats::default()
            },
        ));
    }

    // ── Step 2: Use the root graph-keys discovered for all stores in
    //         one shared project walk.
    let links_root_canonical = std::fs::canonicalize(v2_store.paths().links_root())
        .unwrap_or_else(|_| v2_store.paths().links_root());

    // ── Step 3: BFS through link-meta sidecar `deps[].target_graph_key`
    //         to mark every reachable link entry.
    //
    // Each entry carries both its raw store-child path (used for
    // deletion under `--apply`) and its canonical path (used for BFS
    // comparison against `add_if_link_descendant`'s canonical frontier).
    // macOS's `/private/var/folders/...` canonical form vs.
    // `/var/folders/...` symlink-shape requires the canonical compare;
    // The strict inventory rejects redirected entries. Deletion uses the
    // raw child path relative to the retained store directory.
    // No age is less than zero, but that of a record from the future would be.
    let age_to_keep = max_age.filter(|age| *age > Age::ZERO);
    let link_max_age = match max_age {
        Some(_) => age_to_keep,
        None => flags.keep_recent_links,
    };
    let mut all_link_entries = Vec::new();
    let mut root_link_indices = Vec::with_capacity(root_link_dirs.len());
    inventory::walk_link_entries(v2_store, |raw_dir, canonical_dir, meta| {
        if !canonical_dir.starts_with(&links_root_canonical) {
            return Err(LpmError::Store(
                "cache prune: link entry escapes its store".into(),
            ));
        }
        let index = all_link_entries.len();
        if root_link_dirs.contains(&canonical_dir) {
            root_link_indices.push(index);
        }
        let sidecar_path = raw_dir.join(lpm_store::v2::LINK_META_FILENAME);
        let last_referenced_at =
            link_max_age.map(|_| meta.effective_last_referenced_at(&sidecar_path));
        let object_segment = (!meta.linked_directory).then(|| {
            meta.object_path
                .strip_prefix("objects/")
                .unwrap_or(&meta.object_path)
                .trim_end_matches('/')
                .to_owned()
        });
        all_link_entries.push(PruneLinkEntry {
            raw_dir,
            graph_key_digest_hex: meta.graph_key_digest_hex,
            dependency_graph_keys: meta
                .deps
                .into_iter()
                .map(|dependency| dependency.target_graph_key)
                .collect(),
            object_segment,
            last_referenced_at,
        });
        Ok(())
    })?;

    let mut by_digest: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::with_capacity(all_link_entries.len());
    for (index, entry) in all_link_entries.iter().enumerate() {
        if by_digest
            .insert(&entry.graph_key_digest_hex, index)
            .is_some()
        {
            return Err(LpmError::Store(
                "cache prune: duplicate link graph identity".into(),
            ));
        }
    }

    let link_entries_total = all_link_entries.len();

    let mut reachable = vec![false; all_link_entries.len()];
    let mut reachable_count = 0usize;
    let mut frontier = root_link_indices;
    let objects = v2_store.object_dirs_for_prune()?;
    let complete_objects = objects
        .iter()
        .map(|(_, segment)| segment.as_str())
        .collect::<HashSet<_>>();
    while let Some(index) = frontier.pop() {
        if reachable[index] {
            continue;
        }
        reachable[index] = true;
        reachable_count += 1;
        for dependency in &all_link_entries[index].dependency_graph_keys {
            let target_index = by_digest.get(dependency.as_str()).ok_or_else(||
                LpmError::Store(format!("cache prune: retained package has a missing dependency {dependency}; repair the installation before pruning")))?;
            frontier.push(*target_index);
        }
    }
    let mut link_entries_kept_recent = 0usize;
    if let Some(link_max_age) = link_max_age {
        let now = Timestamp::now();
        let usable = usable_link_entries(&all_link_entries, &by_digest, |segment| {
            complete_objects.contains(segment)
                || v2_store.adopted_link_dir_for_segment(segment).is_some()
        });
        frontier.extend(
            all_link_entries
                .iter()
                .enumerate()
                .filter(|(index, entry)| {
                    usable[*index]
                        && entry
                            .last_referenced_at
                            .is_some_and(|last_seen| now - last_seen < link_max_age)
                })
                .map(|(index, _)| index),
        );
        while let Some(index) = frontier.pop() {
            if !std::mem::replace(&mut reachable[index], true) {
                link_entries_kept_recent += 1;
                frontier.extend(
                    all_link_entries[index]
                        .dependency_graph_keys
                        .iter()
                        .filter_map(|key| by_digest.get(key.as_str()).copied()),
                );
            }
        }
    }
    reachable_count += link_entries_kept_recent;

    let orphan_link_indices = reachable
        .iter()
        .enumerate()
        .filter_map(|(index, reachable)| (!reachable).then_some(index))
        .collect::<Vec<_>>();

    let link_entries_orphaned = if build_full_plan {
        orphan_link_indices
            .iter()
            .map(|index| all_link_entries[*index].raw_dir.clone())
            .collect()
    } else {
        Vec::new()
    };

    // ── Step 5: Object orphan detection (preplan). An object is
    //         reachable iff a SURVIVING (non-orphan) link entry's
    //         sidecar lists it as `object_path`. Iterating ALL link
    //         entries — including orphans — would mark every object
    //         reachable as a side effect of the orphan link entries
    //         that haven't been deleted yet, defeating prune
    //         entirely.
    let mut orphan_link_set = vec![false; all_link_entries.len()];
    for &index in &orphan_link_indices {
        orphan_link_set[index] = true;
    }
    let mut object_referenced_segments: HashSet<String> = HashSet::with_capacity(
        all_link_entries
            .len()
            .saturating_sub(orphan_link_indices.len()),
    );
    for (index, entry) in all_link_entries.iter().enumerate() {
        if orphan_link_set[index] {
            continue;
        }
        if let Some(segment) = &entry.object_segment {
            object_referenced_segments.insert(segment.clone());
        }
    }
    let mut live_graph_keys: HashSet<String> = if build_full_plan {
        all_link_entries
            .iter()
            .enumerate()
            .filter(|(index, _)| !orphan_link_set[*index])
            .map(|(_, entry)| entry.graph_key_digest_hex.clone())
            .collect()
    } else {
        HashSet::new()
    };

    // Retain store objects referenced by project-local virtual stores
    // (`<project>/node_modules/.lpm/`). Pass 1 collects and unions owned
    // `store_keys` from every importer's `.manifest.json` keyed by canonical
    // store root (so shared workspace virtual stores validate ownership across
    // all members, not only the first discovered importer); Pass 2 scans each
    // unique virtual store once.
    let mut local_stores_with_keys: std::collections::BTreeMap<PathBuf, HashSet<String>> =
        std::collections::BTreeMap::new();
    for project in projects.iter() {
        collect_project_local_store_manifest(project, &mut local_stores_with_keys)?;
        collect_project_hoisted_v2_references(
            project,
            v2_store,
            &complete_objects,
            &mut object_referenced_segments,
        )?;
    }
    for (canonical_store, manifest_store_keys) in &local_stores_with_keys {
        scan_project_local_store_references(
            canonical_store,
            manifest_store_keys,
            v2_store,
            &complete_objects,
            &mut object_referenced_segments,
            build_full_plan.then_some(&mut live_graph_keys),
        )?;
    }

    let mut object_entries_total = 0usize;
    let mut object_entries_orphaned_count = 0usize;
    let mut object_entries_orphaned = Vec::new();
    let orphaned_link_paths: HashSet<&Path> =
        link_entries_orphaned.iter().map(PathBuf::as_path).collect();
    let mut adopted_objects_to_promote = Vec::new();
    for segment in &object_referenced_segments {
        if complete_objects.contains(segment.as_str()) {
            continue;
        }
        let Some(adopted_link_dir) = v2_store.adopted_link_dir_for_segment(segment.as_str()) else {
            return Err(LpmError::Store("cache prune: a retained package references a missing or incomplete source object; repair the store before pruning".into()));
        };
        object_entries_total += 1;
        if build_full_plan && orphaned_link_paths.contains(adopted_link_dir.as_path()) {
            adopted_objects_to_promote.push(segment.clone());
        }
    }
    let max_age_std = age_to_keep.and_then(|age| Duration::try_from(age).ok());
    for (object_dir, segment) in objects {
        object_entries_total += 1;
        if !object_referenced_segments.contains(segment.as_str()) {
            if let Some(max_age_std) = max_age_std
                && object_is_within_max_age(&object_dir, &segment, max_age_std)
            {
                object_referenced_segments.insert(segment);
            } else {
                object_entries_orphaned_count += 1;
                if build_full_plan {
                    object_entries_orphaned.push(object_dir);
                }
            }
        }
    }

    // ── Step 6: Compat-island LRU prune. The island cache (`compat/<key>/`)
    //         is content-keyed and reachability-agnostic, so it is evicted by
    //         LRU — never by the project walk: incomplete islands (crash
    //         recovery) always, complete islands only when `--max-age` finds
    //         their last-used sentinel stale. Absent on non-macOS (islands
    //         are a macOS clonefile feature) → the dir is missing → no-op.
    let (compat_islands_total, compat_islands_orphaned) = if build_full_plan {
        compute_compat_island_orphans(v2_store.paths().compat_root(), max_age)?
    } else {
        (0, Vec::new())
    };
    let (build_artifacts_total, build_artifacts_orphaned) = if build_full_plan {
        compute_build_artifact_orphans(v2_store.paths().builds_root(), max_age)?
    } else {
        (0, Vec::new())
    };

    let mut bytes_freed_or_eligible = 0u64;
    if build_full_plan && !flags.apply {
        bytes_freed_or_eligible = sum_orphan_dir_sizes(
            &[
                &link_entries_orphaned,
                &object_entries_orphaned,
                &compat_islands_orphaned,
                &build_artifacts_orphaned,
            ],
            v2_store.uses_serialized_volume_metadata(),
        );
    }

    let stats = PruneStats {
        link_entries_orphaned: orphan_link_indices.len(),
        object_entries_orphaned: object_entries_orphaned_count,
        analysis,
    };

    Ok((
        PruneSummary {
            applied: false,
            projects_walked: projects.len(),
            registry_entries_dropped,
            link_entries_total,
            link_entries_reachable: reachable_count,
            link_entries_kept_recent: if max_age.is_none() {
                link_entries_kept_recent
            } else {
                0
            },
            link_entries_orphaned,
            object_entries_total,
            object_entries_reachable: object_referenced_segments.len(),
            object_entries_orphaned,
            cas_trees_total: 0,
            cas_tree_files_orphaned: Vec::new(),
            cas_blobs_total: 0,
            cas_blob_files_orphaned: Vec::new(),
            cas_source_record_files_orphaned: Vec::new(),
            cas_source_validation_files_orphaned: Vec::new(),
            cas_materialized_total: 0,
            cas_materialized_entries_orphaned: Vec::new(),
            compat_islands_total,
            compat_islands_orphaned,
            build_artifacts_total,
            build_artifacts_orphaned,
            bytes_freed_or_eligible,
            adopted_objects_to_promote,
            observed_physical_bytes_freed: None,
            tombstones_pending,
            tombstones_swept: 0,
            tombstones_retained: Vec::new(),
            tombstone_bytes_freed: 0,
            registry_missing,
            registry_corrupt,
            registry_corrupt_reason,
            tombstone_count_error,
            tombstone_sweep_error: None,
            other_projects_affected: Vec::new(),
            global_tools_affected: Vec::new(),
            other_projects_unknown: None,
            live_graph_keys,
        },
        stats,
    ))
}

/// Which entries a project could still link to: an interrupted install may have
/// left one without its source object, or without a package it depends on.
fn usable_link_entries(
    entries: &[PruneLinkEntry],
    by_digest: &HashMap<&str, usize>,
    has_object: impl Fn(&str) -> bool,
) -> Vec<bool> {
    let mut usable = vec![true; entries.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); entries.len()];
    let mut broken = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let mut is_whole = entry.object_segment.as_deref().is_none_or(&has_object);
        for dependency in &entry.dependency_graph_keys {
            match by_digest.get(dependency.as_str()) {
                Some(target) => dependents[*target].push(index),
                None => is_whole = false,
            }
        }
        if !is_whole {
            broken.push(index);
        }
    }
    while let Some(index) = broken.pop() {
        if std::mem::replace(&mut usable[index], false) {
            broken.extend(&dependents[index]);
        }
    }
    usable
}

/// Count pending global-uninstall tombstones, capturing any
/// read/parse failure as a human-readable error string. Splits "no
/// tombstones" (returns `(0, None)`) from "could not inspect"
/// (returns `(0, Some(reason))`) so the cache-prune emitters can
/// surface a corruption warning instead of silently reporting zero.
fn count_tombstones_with_error_capture(root: &LpmRoot) -> (usize, Option<String>) {
    match lpm_global::try_count_pending_tombstones(root) {
        Ok(n) => (n, None),
        Err(e) => {
            let msg = e.to_string();
            tracing::warn!(
                "cache prune: tombstone count unavailable (manifest unreadable?): {msg}"
            );
            (0, Some(msg))
        }
    }
}

fn prune_inspection_error(path: &Path, error: std::io::Error) -> LpmError {
    LpmError::Store(format!(
        "cache prune: cannot inspect {}: {error}; no pruning plan is safe with unreadable state",
        path.display()
    ))
}

fn collect_project_hoisted_v2_references(
    project: &Path,
    v2_store: &V2Store,
    complete_objects: &HashSet<&str>,
    referenced_segments: &mut HashSet<String>,
) -> Result<(), LpmError> {
    #[derive(serde::Deserialize)]
    struct HoistedV2ManifestSummary {
        schema_version: u32,
        entries: Vec<HoistedV2EntrySummary>,
    }
    #[derive(serde::Deserialize)]
    struct HoistedV2EntrySummary {
        rel_path: String,
        source_sri: String,
        kind: String,
    }

    let manifest_path = project.join(".lpm").join("hoisted-v2.json");
    let raw = match lpm_common::read_text_file_capped_nofollow(&manifest_path, 32 * 1024 * 1024) {
        Ok(text) => text,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(()),
        Err(err) => {
            return Err(LpmError::Store(format!(
                "cache prune: cannot inspect {}: {err}; no pruning plan is safe with unreadable state",
                manifest_path.display()
            )));
        }
    };
    let parsed: HoistedV2ManifestSummary = serde_json::from_str(&raw).map_err(|err| {
        LpmError::Store(format!(
            "cache prune: cannot inspect {}: invalid hoisted-v2 manifest ({err}); no pruning plan is safe with unreadable state",
            manifest_path.display()
        ))
    })?;
    if parsed.schema_version != 1 {
        return Err(LpmError::Store(format!(
            "cache prune: cannot inspect {}: unsupported hoisted-v2 schema {}; no pruning plan is safe with unreadable state",
            manifest_path.display(),
            parsed.schema_version
        )));
    }
    for entry in parsed.entries {
        if !lpm_common::is_valid_hoisted_rel_path(&entry.rel_path) {
            return Err(LpmError::Store(format!(
                "cache prune: cannot inspect {}: unsafe hoisted-v2 path {:?}; no pruning plan is safe with unreadable state",
                manifest_path.display(),
                entry.rel_path
            )));
        }
        if entry.kind != "cas" {
            continue;
        }
        if entry.source_sri.is_empty() {
            return Err(LpmError::Store(format!(
                "cache prune: cannot inspect {}: cas entry {:?} has empty source_sri; no pruning plan is safe with unreadable state",
                manifest_path.display(),
                entry.rel_path
            )));
        }
        let object_dir = v2_store.paths().object_dir(&entry.source_sri).map_err(|err| {
            LpmError::Store(format!(
                "cache prune: cannot inspect {}: invalid source_sri {:?} ({err}); no pruning plan is safe with unreadable state",
                manifest_path.display(),
                entry.source_sri
            ))
        })?;
        if let Some(segment) = object_dir.file_name().and_then(|n| n.to_str())
            && (complete_objects.contains(segment)
                || v2_store.adopted_link_dir_for_segment(segment).is_some())
        {
            referenced_segments.insert(segment.to_string());
        }
    }
    Ok(())
}

/// What a project's ownership manifest says about the packages it links to.
struct ProjectManifest {
    virtual_store_rel: Option<String>,
    /// The global store the project links into, if it uses one.
    global_store: Option<lpm_store::StoreVersion>,
    store_keys: HashSet<String>,
}

/// Read `<project>/node_modules/.lpm/.manifest.json`. `None` when the project
/// has no store folder or no manifest; an unreadable manifest is an error,
/// because pruning without it could delete packages the project uses.
fn read_project_manifest(project: &Path) -> Result<Option<ProjectManifest>, LpmError> {
    #[derive(serde::Deserialize)]
    struct ManifestSummary {
        schema_version: u32,
        #[serde(default)]
        virtual_store_rel: Option<String>,
        store_keys: Vec<String>,
    }

    let local_nm = project.join("node_modules");
    let local_lpm = local_nm.join(".lpm");
    let is_real_dir = |path: &Path| {
        path.symlink_metadata()
            .is_ok_and(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(&m))
    };
    if !is_real_dir(&local_nm) || !is_real_dir(&local_lpm) {
        return Ok(None);
    }
    let manifest_path = local_lpm.join(".manifest.json");
    let text = match lpm_common::read_text_file_capped_nofollow(&manifest_path, 16 * 1024 * 1024) {
        Ok(text) => text,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(err) => {
            return Err(LpmError::Store(format!(
                "cache prune: cannot inspect {}: {err}; no pruning plan is safe with unreadable state",
                manifest_path.display()
            )));
        }
    };
    let parsed: ManifestSummary = serde_json::from_str(&text).map_err(|err| {
        LpmError::Store(format!(
            "cache prune: cannot inspect {}: invalid manifest ({err}); no pruning plan is safe with unreadable state",
            manifest_path.display()
        ))
    })?;
    if parsed.schema_version != 1 {
        return Err(LpmError::Store(format!(
            "cache prune: cannot inspect {}: unsupported manifest schema {}; no pruning plan is safe with unreadable state",
            manifest_path.display(),
            parsed.schema_version
        )));
    }
    let mut store_keys = HashSet::with_capacity(parsed.store_keys.len());
    for key in parsed.store_keys {
        let mut comps = Path::new(&key).components();
        let single_normal =
            matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none();
        if key.is_empty()
            || key.starts_with('.')
            || key.contains('/')
            || key.contains('\\')
            || key.contains(':')
            || !single_normal
        {
            return Err(LpmError::Store(format!(
                "cache prune: cannot inspect {}: invalid store key {:?}; no pruning plan is safe with unreadable state",
                manifest_path.display(),
                key
            )));
        }
        store_keys.insert(key);
    }
    Ok(Some(ProjectManifest {
        global_store: parsed
            .virtual_store_rel
            .as_deref()
            .and_then(lpm_store::v2::parse_global_virtual_store_rel_tag),
        virtual_store_rel: parsed.virtual_store_rel,
        store_keys,
    }))
}

fn collect_project_local_store_manifest(
    project: &Path,
    stores_with_keys: &mut std::collections::BTreeMap<PathBuf, HashSet<String>>,
) -> Result<(), LpmError> {
    let local_lpm = project.join("node_modules").join(".lpm");
    let (rel, manifest_store_keys) = match read_project_manifest(project)? {
        Some(manifest) if manifest.global_store.is_some() => return Ok(()),
        Some(manifest) => (manifest.virtual_store_rel, manifest.store_keys),
        None => (None, HashSet::new()),
    };
    let resolved_store = match rel.as_deref() {
        None | Some("") | Some(".") => local_lpm,
        Some(rel) => {
            let rel_path = Path::new(rel);
            let valid_rel = !rel_path.is_absolute()
                && !rel_path
                    .components()
                    .any(|c| matches!(c, std::path::Component::Prefix(_)));
            let resolved = valid_rel
                .then(|| local_lpm.join(rel_path))
                .and_then(|candidate| {
                    let canonical_project = project.canonicalize().ok()?;
                    let canonical_candidate = candidate.canonicalize().ok()?;
                    if canonical_candidate.file_name().and_then(|n| n.to_str()) != Some(".lpm") {
                        return None;
                    }
                    let candidate_nm = canonical_candidate.parent()?;
                    if candidate_nm.file_name().and_then(|n| n.to_str()) != Some("node_modules") {
                        return None;
                    }
                    let ancestor = candidate_nm.parent()?;
                    if !canonical_project.starts_with(ancestor) {
                        return None;
                    }
                    let nm_meta = candidate_nm.symlink_metadata().ok()?;
                    let lpm_meta = canonical_candidate.symlink_metadata().ok()?;
                    (nm_meta.is_dir()
                        && !lpm_common::is_symlink_or_junction(&nm_meta)
                        && lpm_meta.is_dir()
                        && !lpm_common::is_symlink_or_junction(&lpm_meta))
                    .then_some(canonical_candidate)
                });
            match resolved {
                Some(path) => path,
                None if !manifest_store_keys.is_empty() => {
                    return Err(LpmError::Store(format!(
                        "cache prune: cannot resolve virtual_store_rel {:?} in {}; no pruning plan is safe with unreadable state",
                        rel,
                        local_lpm.join(".manifest.json").display()
                    )));
                }
                None => local_lpm,
            }
        }
    };
    let meta = match resolved_store.symlink_metadata() {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(prune_inspection_error(&resolved_store, err)),
    };
    if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
        return Ok(());
    }
    let canonical_store = match resolved_store.canonicalize() {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(prune_inspection_error(&resolved_store, err)),
    };
    if canonical_store.file_name().and_then(|n| n.to_str()) != Some(".lpm")
        || canonical_store
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            != Some("node_modules")
    {
        return Ok(());
    }
    stores_with_keys
        .entry(canonical_store)
        .or_default()
        .extend(manifest_store_keys);
    Ok(())
}

fn scan_project_local_store_references(
    canonical_store: &Path,
    manifest_store_keys: &HashSet<String>,
    v2_store: &V2Store,
    complete_objects: &HashSet<&str>,
    referenced_segments: &mut HashSet<String>,
    mut live_graph_keys: Option<&mut HashSet<String>>,
) -> Result<(), LpmError> {
    // Read the consolidated `.store-index` once up front and fail closed if it
    // is unreadable, malformed, or uses an unsupported schema: swallowing a
    // corrupt index would drop every object reference for this project and risk
    // deleting live CAS objects.
    let store_index = lpm_store::v2::ProjectStoreIndex::read_from(canonical_store).map_err(
        |err| {
            LpmError::Store(format!(
                "cache prune: cannot inspect {}: {err}; no pruning plan is safe with unreadable state",
                canonical_store
                    .join(lpm_store::v2::PROJECT_STORE_INDEX_FILENAME)
                    .display()
            ))
        },
    )?;
    let entries = match std::fs::read_dir(canonical_store) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(prune_inspection_error(canonical_store, err)),
    };
    for entry in entries {
        let entry = entry.map_err(|err| prune_inspection_error(canonical_store, err))?;
        let entry_path = entry.path();
        let entry_meta = match entry_path.symlink_metadata() {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(prune_inspection_error(&entry_path, err)),
        };
        if !entry_meta.is_dir() || lpm_common::is_symlink_or_junction(&entry_meta) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || name_str == "node_modules" {
            continue;
        }
        // Match `LinkMeta::read_from` precedence: a per-entry
        // `.lpm-link-meta.json` sidecar overrides `.store-index`, and a
        // corrupt/unreadable sidecar fails closed rather than dropping a live
        // CAS object reference.
        let meta = match lpm_store::v2::LinkMeta::read_sidecar_if_present(&entry_path).map_err(
            |err| {
                LpmError::Store(format!(
                    "cache prune: cannot inspect {}: {err}; no pruning plan is safe with unreadable state",
                    entry_path
                        .join(lpm_store::v2::LINK_META_FILENAME)
                        .display()
                ))
            },
        )? {
            Some(sidecar) => std::borrow::Cow::Owned(sidecar),
            None => match store_index
                .as_ref()
                .and_then(|index| index.get(name_str.as_ref()))
            {
                Some(indexed) => std::borrow::Cow::Borrowed(indexed),
                None if manifest_store_keys.contains(name_str.as_ref()) => {
                    return Err(LpmError::Store(format!(
                        "cache prune: missing link metadata for active store entry {}; repair the installation before pruning",
                        entry_path.display()
                    )));
                }
                None => continue,
            },
        };
        // Validate the selected metadata matches this directory's canonical
        // graph identity and its `source_sri` object path (matching
        // `inventory.rs`), failing closed on forged/mismatched sidecars rather
        // than silently dropping live CAS references.
        if name != std::ffi::OsStr::new(&meta.graph_key)
            || !lpm_store::v2::GraphKey::matches_canonical_dir_name_from_hex(
                &meta.graph_key,
                &meta.name,
                &meta.version,
                &meta.graph_key_digest_hex,
            )
        {
            if lpm_store::v2::GraphKey::canonical_dir_name_from_hex(
                &meta.name,
                &meta.version,
                &meta.graph_key_digest_hex,
            )
            .is_none()
            {
                return Err(LpmError::Store(format!(
                    "cache prune: invalid graph identity at {}; repair the installation before pruning",
                    entry_path.display()
                )));
            }
            return Err(LpmError::Store(format!(
                "cache prune: inconsistent link identity at {}; repair the installation before pruning",
                entry_path.display()
            )));
        }
        if meta.linked_directory {
            // Mirror `inventory.rs`: never trust `linked_directory: true`
            // without verifying its parent chain is real and the package
            // directory itself is actually a symlink or junction (otherwise a
            // forged `ld=true` entry could bypass object retention).
            let nm_dir = entry_path.join("node_modules");
            let nm_meta = std::fs::symlink_metadata(&nm_dir)
                .map_err(|err| prune_inspection_error(&nm_dir, err))?;
            let mut parent_is_real =
                nm_meta.is_dir() && !lpm_common::is_symlink_or_junction(&nm_meta);
            if parent_is_real && let Some((scope, _)) = meta.name.split_once('/') {
                let scope_dir = nm_dir.join(scope);
                let scope_meta = std::fs::symlink_metadata(&scope_dir)
                    .map_err(|err| prune_inspection_error(&scope_dir, err))?;
                parent_is_real =
                    scope_meta.is_dir() && !lpm_common::is_symlink_or_junction(&scope_meta);
            }
            let package_dir = nm_dir.join(&meta.name);
            let package_dir_is_link = std::fs::symlink_metadata(&package_dir)
                .map_err(|err| prune_inspection_error(&package_dir, err))
                .map(|m| lpm_common::is_symlink_or_junction(&m))?;
            if !parent_is_real || !package_dir_is_link {
                return Err(LpmError::Store(format!(
                    "cache prune: linked entry holds files at {}; repair the installation before pruning",
                    entry_path.display()
                )));
            }
        } else {
            let object = v2_store.paths().object_dir(&meta.source_sri).map_err(|err| {
                LpmError::Store(format!(
                    "cache prune: invalid object identity at {}: {err}; repair the installation before pruning",
                    entry_path.display()
                ))
            })?;
            let object_name = object
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    LpmError::Store(format!(
                        "cache prune: invalid object identity at {}; repair the installation before pruning",
                        entry_path.display()
                    ))
                })?;
            let expected_object_path = format!("objects/{object_name}");
            if meta.object_path != expected_object_path {
                return Err(LpmError::Store(format!(
                    "cache prune: inconsistent object path at {}; repair the installation before pruning",
                    entry_path.display()
                )));
            }
            if complete_objects.contains(object_name)
                || v2_store.adopted_link_dir_for_segment(object_name).is_some()
            {
                referenced_segments.insert(object_name.to_owned());
            }
        }
        if let Some(keys) = live_graph_keys.as_deref_mut() {
            keys.insert(meta.graph_key_digest_hex.clone());
        }
    }
    Ok(())
}

fn collect_project_link_roots_for_stores(
    project: &Path,
    links_roots_canonical: &[PathBuf],
    outputs: &mut [HashSet<PathBuf>],
) -> Result<(), LpmError> {
    let node_modules = project.join("node_modules");
    let entries = match std::fs::read_dir(&node_modules) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(prune_inspection_error(&node_modules, error)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| prune_inspection_error(&node_modules, error))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name.starts_with('@') {
            for package in
                std::fs::read_dir(&path).map_err(|error| prune_inspection_error(&path, error))?
            {
                let package = package.map_err(|error| prune_inspection_error(&path, error))?;
                add_canonical_link_to_store(&package.path(), links_roots_canonical, outputs)?;
            }
        } else {
            add_canonical_link_to_store(&path, links_roots_canonical, outputs)?;
        }
    }
    Ok(())
}

fn add_canonical_link_to_store(
    candidate: &Path,
    links_roots_canonical: &[PathBuf],
    outputs: &mut [HashSet<PathBuf>],
) -> Result<(), LpmError> {
    // A store entry that links a local folder resolves to that folder, or to
    // nothing once the folder moves, so a project link to it is found by the
    // entry it names.
    let add_named_entry = |outputs: &mut [HashSet<PathBuf>]| {
        let Some(entry_package_dir) = link_target_without_its_last_hop(candidate) else {
            return false;
        };
        let mut found = false;
        for (links_root, output) in links_roots_canonical.iter().zip(outputs) {
            found |= add_canonical_if_link_descendant(&entry_package_dir, links_root, output);
        }
        found
    };
    let canonical = match std::fs::canonicalize(candidate) {
        Ok(canonical) => canonical,
        Err(_) if add_named_entry(outputs) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(prune_inspection_error(candidate, error)),
    };
    let mut found = false;
    for (links_root, output) in links_roots_canonical.iter().zip(outputs.iter_mut()) {
        found |= add_canonical_if_link_descendant(&canonical, links_root, output);
    }
    if !found {
        add_named_entry(outputs);
    }
    Ok(())
}

/// The canonical form of the path the link `candidate` names, with every
/// directory leading to it resolved but the path itself not followed.
fn link_target_without_its_last_hop(candidate: &Path) -> Option<PathBuf> {
    let target = std::fs::read_link(candidate).ok()?;
    let target = if target.is_absolute() {
        target
    } else {
        candidate.parent()?.join(target)
    };
    let name = target.file_name()?;
    let mut resolved = std::fs::canonicalize(target.parent()?).ok()?;
    resolved.push(name);
    Some(resolved)
}

fn add_canonical_if_link_descendant(
    canonical: &Path,
    links_root_canonical: &Path,
    out: &mut HashSet<PathBuf>,
) -> bool {
    if !canonical.starts_with(links_root_canonical) {
        return false;
    }
    // The canonical path is `<store>/links/<key>/node_modules/<pkg>/`.
    // The `links/<key>` directory itself is the link entry root —
    // strip the `node_modules/<pkg>/` tail to get there.
    let mut walk = canonical.to_path_buf();
    while walk.parent().is_some_and(|p| p != links_root_canonical) {
        walk.pop();
    }
    if walk.parent() == Some(links_root_canonical) {
        out.insert(walk);
        return true;
    }
    false
}

/// clap `value_parser` for `lpm cache prune --max-age`: a whole number of
/// days (`7d`) or hours (`24h`).
pub fn parse_max_age(s: &str) -> Result<Age, String> {
    let (num_str, unit_secs) = if let Some(stripped) = s.strip_suffix('d') {
        (stripped, 86_400)
    } else if let Some(stripped) = s.strip_suffix('h') {
        (stripped, 3_600)
    } else {
        return Err(format!("invalid --max-age {s} (use '7d' or '24h')"));
    };
    let num: i64 = num_str
        .parse()
        .map_err(|_| format!("invalid number in --max-age {s}"))?;
    if num < 0 {
        return Err(format!("--max-age must not be negative, got {s}"));
    }
    num.checked_mul(unit_secs)
        .map(Age::seconds)
        .ok_or_else(|| format!("--max-age {s} is too large to represent"))
}

fn sum_orphan_dir_sizes(groups: &[&[PathBuf]], serialized_volume: bool) -> u64 {
    let total_dirs: usize = groups.iter().map(|group| group.len()).sum();
    if total_dirs == 0 {
        return 0;
    }
    let workers = directory_sweep_workers(serialized_volume).min(4);
    if total_dirs < PARALLEL_DRY_RUN_DIR_SIZE_THRESHOLD || workers <= 1 {
        let mut total = 0u64;
        for dir in groups.iter().flat_map(|group| group.iter()) {
            total = total.saturating_add(dir_size(dir).unwrap_or(0));
        }
        return total;
    }
    let dirs: Vec<&Path> = groups
        .iter()
        .flat_map(|group| group.iter().map(PathBuf::as_path))
        .collect();
    let next_index = AtomicUsize::new(0);
    let desired_helpers = workers.min(dirs.len()).saturating_sub(1);
    let run_worker = || {
        let mut local = 0u64;
        loop {
            let idx = next_index.fetch_add(1, Ordering::Relaxed);
            let Some(&dir) = dirs.get(idx) else {
                break;
            };
            local = local.saturating_add(dir_size(dir).unwrap_or(0));
        }
        local
    };
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(desired_helpers);
        for _ in 0..desired_helpers {
            match spawn_prune_worker(scope, run_worker) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let mut total = run_worker();
        for handle in handles {
            if let Ok(local) = handle.join() {
                total = total.saturating_add(local);
            }
        }
        total
    })
}

fn dir_size(root: &Path) -> std::io::Result<u64> {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        // Drain each ReadDir into the stack before descending so deep trees
        // never hold more than one directory descriptor per worker.
        let entries = std::fs::read_dir(&dir)?;
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)?;
            if lpm_common::is_symlink_or_junction(&meta) {
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(total)
}

/// Whether an unreferenced v2 store object directory is newer than `max_age`
/// (and should therefore be retained under `--max-age`). Checks the most
/// recent modification time across the object directory, its metadata record,
/// and its `package.json`, conservatively keeping objects on clock skew.
fn object_is_within_max_age(object_dir: &Path, segment: &str, max_age: Duration) -> bool {
    let mut latest: Option<std::time::SystemTime> = None;
    let mut consider = |path: &Path| {
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && let Ok(mtime) = meta.modified()
        {
            latest = Some(match latest {
                Some(prev) if prev >= mtime => prev,
                _ => mtime,
            });
        }
    };
    consider(object_dir);
    consider(&object_dir.join("package.json"));
    if let Some(objects_root) = object_dir.parent() {
        consider(
            &objects_root
                .join(".lpm-object-meta")
                .join(format!("{segment}.json")),
        );
    }
    let Some(mtime) = latest else {
        return true;
    };
    match mtime.elapsed() {
        Ok(elapsed) => elapsed < max_age,
        Err(_) => true,
    }
}

/// LRU + crash-recovery orphan detection for the compat-island cache at
/// `~/.lpm/store/v2/compat/`.
///
/// An island is pruneable when it has no completion sentinel (a crashed
/// mid-build leftover) or — only under `--max-age` — when its sentinel mtime
/// (refreshed on every island reuse) is older than the cutoff. Reachability
/// plays no part: islands are content-keyed and shared across projects, so a
/// project walk can't prove an island unused; LRU is the safe policy. A
/// missing `compat/` dir (non-macOS, or no island ever built) yields
/// `(0, [])`. mtime-read / clock-skew failures conservatively keep a complete
/// island.
fn compute_compat_island_orphans(
    compat_root: &Path,
    max_age: Option<Age>,
) -> Result<(usize, Vec<PathBuf>), LpmError> {
    compute_lru_artifact_orphans(
        compat_root,
        lpm_store::v2::COMPAT_ISLAND_COMPLETE_FILENAME,
        max_age,
    )
}

fn compute_build_artifact_orphans(
    builds_root: &Path,
    max_age: Option<Age>,
) -> Result<(usize, Vec<PathBuf>), LpmError> {
    compute_lru_artifact_orphans(
        builds_root,
        lpm_store::v2::BUILD_ARTIFACT_COMPLETE_FILENAME,
        max_age,
    )
}

fn compute_lru_artifact_orphans(
    root: &Path,
    completion_sentinel: &str,
    max_age: Option<Age>,
) -> Result<(usize, Vec<PathBuf>), LpmError> {
    let read = match std::fs::read_dir(root) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, Vec::new())),
        Err(error) => return Err(prune_inspection_error(root, error)),
    };
    let max_age_std = max_age.and_then(|age| Duration::try_from(age).ok());
    let mut total = 0usize;
    let mut orphaned = Vec::new();
    for entry in read {
        let entry = entry.map_err(|error| prune_inspection_error(root, error))?;
        if !entry
            .file_type()
            .map_err(|error| prune_inspection_error(&entry.path(), error))?
            .is_dir()
        {
            continue;
        }
        let island = entry.path();
        total += 1;
        let sentinel = island.join(completion_sentinel);
        let meta = match std::fs::symlink_metadata(&sentinel) {
            Ok(meta) if meta.is_file() && !lpm_common::is_symlink_or_junction(&meta) => meta,
            Ok(_) => {
                return Err(LpmError::Store(format!(
                    "cache prune: invalid completion marker at {}",
                    sentinel.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                orphaned.push(island);
                continue;
            }
            Err(error) => return Err(prune_inspection_error(&sentinel, error)),
        };
        if let Some(max_age_std) = max_age_std
            && meta
                .modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|elapsed| elapsed >= max_age_std)
        {
            orphaned.push(island);
        }
    }
    Ok((total, orphaned))
}

fn emit_human(summary: &PruneSummary, applied: bool, elapsed: Duration) -> Result<(), LpmError> {
    use lpm_common::format_bytes;
    let elapsed = install_ui::green(&install_ui::format_duration(elapsed));

    if summary.registry_corrupt {
        // Corruption path: registry file exists but parses as
        // garbage / wrong schema / unreadable. Treat as no roots
        // (same as missing) but flag the corruption so the user can
        // act — silently degrading would hide a real problem with
        // their machine state. Sanitize the reason because it can
        // include parser-controlled bytes from the corrupt file.
        install_ui::warn_untrusted(&format!(
            "Project registry at ~/.lpm/known-projects.json is unusable ({reason}). \
             Delete the file (a fresh `lpm install` will recreate it) or pass \
             `--project <path>` to walk a specific project. Orphan detection is \
             skipped to avoid wiping the store; tombstone sweep still runs under --apply.",
            reason = sanitize_for_terminal(&summary.registry_corrupt_reason),
        ));
    } else if summary.registry_missing {
        // Degraded path: no project registry → no roots → orphan
        // detection is unsafe. Tombstone sweep still runs under
        // `--apply`. Surface this prominently so the user knows
        // why the orphan numbers aren't reported.
        install_ui::warn(
            "No project registry at ~/.lpm/known-projects.json — \
             run `lpm install` in a project to populate it, or pass \
             `--project <path>` to walk a specific project. Orphan \
             detection is skipped without roots; tombstone sweep \
             still runs under --apply.",
        );
    } else if applied {
        let physical = summary
            .observed_physical_bytes_freed
            .map_or_else(|| "unavailable".to_string(), format_bytes);
        install_ui::done_untrusted(&format!(
            "Done · pruned {} link entr{} + {} object{} + {} CAS materializations + {} CAS trees + {} CAS blobs ({} logical; {} physical free-space increase) in {}",
            summary.link_entries_orphaned.len(),
            if summary.link_entries_orphaned.len() == 1 {
                "y"
            } else {
                "ies"
            },
            summary.object_entries_orphaned.len(),
            if summary.object_entries_orphaned.len() == 1 {
                ""
            } else {
                "s"
            },
            summary.cas_materialized_entries_orphaned.len(),
            summary.cas_tree_files_orphaned.len(),
            summary.cas_blob_files_orphaned.len(),
            format_bytes(summary.bytes_freed_or_eligible),
            physical,
            elapsed,
        ));
    } else {
        install_ui::phase_untrusted(&format!(
            "{} orphan link entries, {} orphan objects, {} orphan CAS materializations, {} orphan CAS trees, {} orphan CAS blobs ({} eligible to free; pass --apply to remove)",
            summary.link_entries_orphaned.len(),
            summary.object_entries_orphaned.len(),
            summary.cas_materialized_entries_orphaned.len(),
            summary.cas_tree_files_orphaned.len(),
            summary.cas_blob_files_orphaned.len(),
            format_bytes(summary.bytes_freed_or_eligible),
        ));
    }
    if summary.link_entries_kept_recent > 0 {
        install_ui::phase_untrusted(&format!(
            "Kept {} package{} that no known project uses, installed or linked in the last 30 days; \
             `--max-age 0d` removes them too",
            summary.link_entries_kept_recent,
            if summary.link_entries_kept_recent == 1 {
                ""
            } else {
                "s"
            },
        ));
    }
    warn_about_other_projects(summary, applied);
    if applied && summary.tombstones_swept > 0 {
        install_ui::done_untrusted(&format!(
            "Swept {} global-install tombstone(s) (freed {})",
            summary.tombstones_swept,
            format_bytes(summary.tombstone_bytes_freed),
        ));
    }
    if applied && !summary.tombstones_retained.is_empty() {
        install_ui::warn_untrusted(&format!(
            "{} tombstone(s) could not be cleaned (files in use?); will retry on next prune",
            summary.tombstones_retained.len(),
        ));
        for failure in &summary.tombstones_retained {
            install_ui::warn_untrusted(&format!(
                "  {}: {}",
                sanitize_for_terminal(&failure.relative_path),
                sanitize_for_terminal(&failure.reason),
            ));
        }
    }
    if let Some(reason) = &summary.tombstone_sweep_error {
        install_ui::warn_untrusted(&format!(
            "Could not sweep global-install tombstones ({}). The global manifest may be \
             unreadable or corrupted — the retained list is unknown for this run.",
            sanitize_for_terminal(reason),
        ));
    }
    if let Some(reason) = &summary.tombstone_count_error {
        install_ui::warn_untrusted(&format!(
            "Could not inspect pending global-install tombstones ({}). Dry-run reports 0 \
             pending but the actual count is unknown until the manifest is readable.",
            sanitize_for_terminal(reason),
        ));
    }
    if !applied && summary.tombstones_pending > 0 && summary.tombstone_count_error.is_none() {
        install_ui::phase_untrusted(&format!(
            "{} pending global-install tombstone(s) — `lpm cache prune --apply` will sweep them",
            summary.tombstones_pending,
        ));
    }
    if summary.registry_entries_dropped > 0 {
        install_ui::phase_untrusted(&format!(
            "Dropped {} stale registry entr{}",
            summary.registry_entries_dropped,
            if summary.registry_entries_dropped == 1 {
                "y"
            } else {
                "ies"
            },
        ));
    }
    if !summary.compat_islands_orphaned.is_empty() {
        install_ui::phase_untrusted(&format!(
            "{} stale compat island(s) {} {}",
            summary.compat_islands_orphaned.len(),
            if applied { "evicted" } else { "eligible —" },
            if applied {
                String::new()
            } else {
                "`lpm cache prune --apply`".to_string()
            },
        ));
    }
    if !summary.build_artifacts_orphaned.is_empty() {
        install_ui::phase_untrusted(&format!(
            "{} stale build artifact(s) {} {}",
            summary.build_artifacts_orphaned.len(),
            if applied { "evicted" } else { "eligible —" },
            if applied {
                String::new()
            } else {
                "`lpm cache prune --apply`".to_string()
            },
        ));
    }
    if !applied {
        let stdout = std::io::stdout();
        write_human_orphan_details(summary, &mut stdout.lock())?;
    }
    if !applied {
        install_ui::done_untrusted(&format!("Done · checked cache in {elapsed}"));
    }
    Ok(())
}

fn warn_about_other_projects(summary: &PruneSummary, applied: bool) {
    for (affected, one, many, repair) in [
        (
            &summary.other_projects_affected,
            "other project uses",
            "other projects use",
            "To get them back, run `lpm install` there",
        ),
        (
            &summary.global_tools_affected,
            "global tool uses",
            "global tools use",
            "To get them back, run `lpm global update`",
        ),
    ] {
        if affected.is_empty() {
            continue;
        }
        install_ui::warn_untrusted(&format!(
            "{} packages that {} {}. {repair}. Without `--project`, packages in use are kept.",
            if applied {
                "Removed"
            } else {
                "--apply would remove"
            },
            affected.len(),
            if affected.len() == 1 { one } else { many },
        ));
        for folder in affected.iter().take(HUMAN_ORPHAN_DETAIL_LIMIT) {
            install_ui::warn_untrusted(&format!(
                "  {}",
                sanitize_for_terminal(&folder.display().to_string())
            ));
        }
        if affected.len() > HUMAN_ORPHAN_DETAIL_LIMIT {
            install_ui::warn_untrusted(&format!(
                "  ... and {} more",
                affected.len() - HUMAN_ORPHAN_DETAIL_LIMIT
            ));
        }
    }
    if let Some(reason) = &summary.other_projects_unknown {
        install_ui::warn_untrusted(&format!(
            "Could not check every other project ({}), so some may use packages that {}.",
            sanitize_for_terminal(reason),
            if applied {
                "were removed"
            } else {
                "--apply would remove"
            },
        ));
    }
}

const HUMAN_ORPHAN_DETAIL_LIMIT: usize = 20;

fn write_human_orphan_details(
    summary: &PruneSummary,
    writer: &mut impl Write,
) -> Result<(), LpmError> {
    let groups = [
        ("link orphan", summary.link_entries_orphaned.as_slice()),
        ("object orphan", summary.object_entries_orphaned.as_slice()),
        (
            "compat island orphan",
            summary.compat_islands_orphaned.as_slice(),
        ),
        (
            "build artifact orphan",
            summary.build_artifacts_orphaned.as_slice(),
        ),
    ];
    let total = groups
        .iter()
        .map(|(_, paths)| paths.len())
        .fold(0usize, usize::saturating_add);
    let mut remaining = HUMAN_ORPHAN_DETAIL_LIMIT;
    for (label, paths) in groups {
        for path in paths.iter().take(remaining) {
            writeln!(
                writer,
                "  {label}: {}",
                sanitize_for_terminal(&path.display().to_string())
            )?;
        }
        remaining = remaining.saturating_sub(paths.len());
        if remaining == 0 {
            break;
        }
    }
    if total > HUMAN_ORPHAN_DETAIL_LIMIT {
        writeln!(
            writer,
            "  ... {} additional orphan path(s) omitted",
            total - HUMAN_ORPHAN_DETAIL_LIMIT
        )?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct JsonPaths<'a>(&'a [PathBuf]);

impl Serialize for JsonPaths<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for path in self.0 {
            sequence.serialize_element(path.to_string_lossy().as_ref())?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct JsonSweepFailure<'a> {
    relative_path: &'a str,
    reason: &'a str,
}

struct JsonSweepFailures<'a>(&'a [lpm_global::SweepFailure]);

impl Serialize for JsonSweepFailures<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for failure in self.0 {
            sequence.serialize_element(&JsonSweepFailure {
                relative_path: &failure.relative_path,
                reason: &failure.reason,
            })?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct PruneJson<'a> {
    success: bool,
    applied: bool,
    projects_walked: usize,
    registry_entries_dropped: usize,
    link_entries_total: usize,
    link_entries_reachable: usize,
    link_entries_kept_recent: usize,
    link_entries_orphaned: JsonPaths<'a>,
    object_entries_total: usize,
    object_entries_reachable: usize,
    object_entries_orphaned: JsonPaths<'a>,
    cas_trees_total: usize,
    cas_tree_files_orphaned: JsonPaths<'a>,
    cas_blobs_total: usize,
    cas_blob_files_orphaned: JsonPaths<'a>,
    cas_source_record_files_orphaned: JsonPaths<'a>,
    cas_source_validation_files_orphaned: JsonPaths<'a>,
    cas_materialized_total: usize,
    cas_materialized_entries_orphaned: JsonPaths<'a>,
    compat_islands_total: usize,
    compat_islands_orphaned: JsonPaths<'a>,
    build_artifacts_total: usize,
    build_artifacts_orphaned: JsonPaths<'a>,
    bytes_freed_or_eligible: u64,
    logical_bytes_freed_or_eligible: u64,
    observed_physical_bytes_freed: Option<u64>,
    registry_missing: bool,
    registry_corrupt: bool,
    registry_corrupt_reason: &'a str,
    tombstones_pending: usize,
    tombstones_swept: usize,
    tombstones_retained: JsonSweepFailures<'a>,
    tombstone_bytes_freed: u64,
    tombstone_count_error: Option<&'a str>,
    tombstone_sweep_error: Option<&'a str>,
    other_projects_affected: JsonPaths<'a>,
    global_tools_affected: JsonPaths<'a>,
    other_projects_unknown: Option<&'a str>,
}

fn emit_json(summary: &PruneSummary) -> Result<(), LpmError> {
    let output = PruneJson {
        success: !prune_had_errors(summary),
        applied: summary.applied,
        projects_walked: summary.projects_walked,
        registry_entries_dropped: summary.registry_entries_dropped,
        link_entries_total: summary.link_entries_total,
        link_entries_reachable: summary.link_entries_reachable,
        link_entries_kept_recent: summary.link_entries_kept_recent,
        link_entries_orphaned: JsonPaths(&summary.link_entries_orphaned),
        object_entries_total: summary.object_entries_total,
        object_entries_reachable: summary.object_entries_reachable,
        object_entries_orphaned: JsonPaths(&summary.object_entries_orphaned),
        cas_trees_total: summary.cas_trees_total,
        cas_tree_files_orphaned: JsonPaths(&summary.cas_tree_files_orphaned),
        cas_blobs_total: summary.cas_blobs_total,
        cas_blob_files_orphaned: JsonPaths(&summary.cas_blob_files_orphaned),
        cas_source_record_files_orphaned: JsonPaths(&summary.cas_source_record_files_orphaned),
        cas_source_validation_files_orphaned: JsonPaths(
            &summary.cas_source_validation_files_orphaned,
        ),
        cas_materialized_total: summary.cas_materialized_total,
        cas_materialized_entries_orphaned: JsonPaths(&summary.cas_materialized_entries_orphaned),
        compat_islands_total: summary.compat_islands_total,
        compat_islands_orphaned: JsonPaths(&summary.compat_islands_orphaned),
        build_artifacts_total: summary.build_artifacts_total,
        build_artifacts_orphaned: JsonPaths(&summary.build_artifacts_orphaned),
        bytes_freed_or_eligible: summary.bytes_freed_or_eligible,
        logical_bytes_freed_or_eligible: summary.bytes_freed_or_eligible,
        observed_physical_bytes_freed: summary.observed_physical_bytes_freed,
        registry_missing: summary.registry_missing,
        registry_corrupt: summary.registry_corrupt,
        registry_corrupt_reason: &summary.registry_corrupt_reason,
        tombstones_pending: summary.tombstones_pending,
        tombstones_swept: summary.tombstones_swept,
        tombstones_retained: JsonSweepFailures(&summary.tombstones_retained),
        tombstone_bytes_freed: summary.tombstone_bytes_freed,
        tombstone_count_error: summary.tombstone_count_error.as_deref(),
        tombstone_sweep_error: summary.tombstone_sweep_error.as_deref(),
        other_projects_affected: JsonPaths(&summary.other_projects_affected),
        global_tools_affected: JsonPaths(&summary.global_tools_affected),
        other_projects_unknown: summary.other_projects_unknown.as_deref(),
    };
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer_pretty(&mut stdout, &output).map_err(|error| {
        LpmError::Store(format!("failed to serialize cache prune output: {error}"))
    })?;
    stdout.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use lpm_common::Timestamp;

    #[cfg(unix)]
    use lpm_common::known_projects::{Entry, Registry};
    #[cfg(unix)]
    use lpm_store::v2::{
        DepLink, GraphKey, GraphKeyInputs, LinkEntryRequest, LinkMetaPlatform,
        LinkedDirectoryEntryRequest, LinkerModeTag, PlatformTuple,
    };
    #[cfg(unix)]
    use std::sync::Arc;

    #[cfg(unix)]
    fn synthetic_sri(seed: &[u8]) -> String {
        lpm_store::compute_sri_hash(seed)
    }

    #[cfg(unix)]
    fn test_tarball() -> Vec<u8> {
        use std::io::Write;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let content = br#"{"name":"x","version":"1.0.0"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", &content[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    #[cfg(unix)]
    fn write_object(store: &V2Store, sri: &str) {
        store.extract_object(sri, &test_tarball()).unwrap();
    }

    #[cfg(unix)]
    fn sample_meta_platform() -> LinkMetaPlatform {
        LinkMetaPlatform {
            os: "darwin".into(),
            cpu: "arm64".into(),
            libc: None,
        }
    }

    #[cfg(unix)]
    fn key_for(name: &str, version: &str) -> Arc<GraphKey> {
        let inputs = GraphKeyInputs::new(
            name,
            version,
            PlatformTuple::current(),
            LinkerModeTag::Isolated,
        );
        Arc::new(GraphKey::derive(&inputs))
    }

    /// Helper: synthesize a project whose `node_modules/<dep>` symlinks
    /// point at `links/<key>/node_modules/<dep>/` for each given key.
    #[cfg(unix)]
    fn synthesize_project(project: &Path, store: &V2Store, keys: &[(&str, Arc<GraphKey>)]) {
        let nm = project.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        for (name, key) in keys {
            let target = store.paths().link_package_dir(key);
            std::os::unix::fs::symlink(&target, nm.join(name)).unwrap();
        }
    }

    #[test]
    #[cfg(unix)]
    fn compute_prune_plan_marks_unreachable_link_entries() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);
        let store = V2Store::from_lpm_root(&root).with_direct_link_rename(false);

        // Two link entries; only one is reachable from a project.
        let used_sri = synthetic_sri(b"prune/used");
        let orphan_sri = synthetic_sri(b"prune/orphan");
        write_object(&store, &used_sri);
        write_object(&store, &orphan_sri);

        let used_key = key_for("used-pkg", "1.0.0");
        let orphan_key = key_for("orphan-pkg", "1.0.0");
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: used_key.clone(),
                source_sri: used_sri.clone(),
                object_dir: store.paths().object_dir(&used_sri).unwrap(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: orphan_key,
                source_sri: orphan_sri.clone(),
                object_dir: store.paths().object_dir(&orphan_sri).unwrap(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();

        let project = dir.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        synthesize_project(&project, &store, &[("used-pkg", used_key)]);

        // Register the project.
        known_projects::register(&root.known_projects(), &project).unwrap();

        let summary = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();

        assert_eq!(summary.link_entries_total, 2);
        assert_eq!(summary.link_entries_reachable, 1);
        assert_eq!(summary.link_entries_orphaned.len(), 1);
        // The orphan must be the unused link entry, not the project's.
        assert!(
            summary.link_entries_orphaned[0]
                .display()
                .to_string()
                .contains("orphan-pkg"),
            "expected orphan-pkg in orphan list, got: {:?}",
            summary.link_entries_orphaned
        );
        // The orphan's object is also orphaned.
        assert_eq!(summary.object_entries_total, 2);
        assert_eq!(summary.object_entries_reachable, 1);
        assert_eq!(summary.object_entries_orphaned.len(), 1);

        let stats = compute_prune_stats(&root, &store, &PruneFlags::default(), None).unwrap();
        assert_eq!(
            stats.link_entries_orphaned,
            summary.link_entries_orphaned.len()
        );
        assert_eq!(
            stats.object_entries_orphaned,
            summary.object_entries_orphaned.len()
        );
    }

    #[test]
    #[cfg(unix)]
    fn one_prune_plan_reports_v2_and_v3_orphans_together() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);
        let v2 = V2Store::from_lpm_root_for_version(&root, lpm_store::StoreVersion::V2);
        let v3 = V2Store::from_lpm_root_for_version(&root, lpm_store::StoreVersion::V3);
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        known_projects::register(&root.known_projects(), &project).unwrap();

        for (store, name, seed) in [
            (&v2, "v2-orphan", b"prune/v2".as_slice()),
            (&v3, "v3-orphan", b"prune/v3".as_slice()),
        ] {
            let sri = synthetic_sri(seed);
            write_object(store, &sri);
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: key_for(name, "1.0.0"),
                    source_sri: sri.clone(),
                    object_dir: store.paths().object_dir(&sri).unwrap(),
                    deps: Vec::new(),
                    platform: Arc::new(sample_meta_platform()),
                })
                .unwrap();
        }

        let summary =
            run_all_virtual_stores_locked(&root, &v2, &v3, &PruneFlags::default(), None).unwrap();

        assert_eq!(summary.link_entries_total, 2);
        assert_eq!(summary.link_entries_orphaned.len(), 2);
        assert!(summary.cas_trees_total > 0);
        assert!(summary.cas_blobs_total > 0);
    }

    #[test]
    #[cfg(unix)]
    fn shared_discovery_scans_each_project_once_for_v2_and_v3() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let v2 = V2Store::from_lpm_root_for_version(&root, lpm_store::StoreVersion::V2);
        let v3 = V2Store::from_lpm_root_for_version(&root, lpm_store::StoreVersion::V3);
        let project = dir.path().join("project");

        for (store, package, seed) in [
            (&v2, "v2-live", b"discovery/v2".as_slice()),
            (&v3, "v3-live", b"discovery/v3".as_slice()),
        ] {
            let source_sri = synthetic_sri(seed);
            write_object(store, &source_sri);
            let key = key_for(package, "1.0.0");
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: Arc::clone(&key),
                    source_sri: source_sri.clone(),
                    object_dir: store.paths().object_dir(&source_sri).unwrap(),
                    deps: Vec::new(),
                    platform: Arc::new(sample_meta_platform()),
                })
                .unwrap();
            synthesize_project(&project, store, &[(package, key)]);
        }
        known_projects::register(&root.known_projects(), &project).unwrap();

        let stores = [&v2, &v3];
        let discovery =
            discover_prune_inputs(&root, &stores, &PruneFlags::default(), true).unwrap();

        assert_eq!(discovery.project_scans, 1);
        assert_eq!(discovery.root_link_dirs.len(), 2);
        assert_eq!(discovery.root_link_dirs[0].len(), 1);
        assert_eq!(discovery.root_link_dirs[1].len(), 1);
    }

    #[test]
    fn prune_tombstone_sweep_removes_crash_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let tombstones = dir.path().join(".prune-tombstones");
        let leftover = tombstones.join("stale-entry.0000000000000001");
        std::fs::create_dir_all(&leftover).unwrap();
        std::fs::write(leftover.join("partial"), b"partial").unwrap();

        sweep_prune_tombstones(&tombstones).unwrap();

        assert!(tombstones.read_dir().unwrap().next().is_none());
    }

    #[test]
    #[cfg(unix)]
    fn prune_tombstone_sweep_rejects_a_linked_root_without_touching_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        let sentinel = victim.join("nested").join("keep.txt");
        std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
        std::fs::write(&sentinel, b"keep").unwrap();
        let tombstones = dir.path().join(".prune-tombstones");
        std::os::unix::fs::symlink(&victim, &tombstones).unwrap();

        let error = sweep_prune_tombstones(&tombstones)
            .expect_err("a linked prune tombstone root must be rejected");

        assert!(
            error.to_string().contains("tombstone"),
            "error should identify the rejected tombstone root: {error}",
        );
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
    }

    #[test]
    #[cfg(unix)]
    fn prune_tombstone_sweep_unlinks_linked_entries_without_touching_targets() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        let sentinel = victim.join("nested").join("keep.txt");
        std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
        std::fs::write(&sentinel, b"keep").unwrap();
        let tombstones = dir.path().join(".prune-tombstones");
        std::fs::create_dir_all(&tombstones).unwrap();
        let linked_entry = tombstones.join("linked-entry.0000000000000001");
        std::os::unix::fs::symlink(&victim, &linked_entry).unwrap();

        sweep_prune_tombstones(&tombstones).unwrap();

        assert!(!linked_entry.exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
    }

    #[test]
    fn prune_max_age_rejects_values_too_large_to_represent() {
        for value in ["9223372036854775807d", "9223372036854775807h"] {
            let error =
                parse_max_age(value).expect_err("an overflowing duration must return an error");

            assert!(
                error.contains("too large"),
                "overflow should produce a useful validation error: {error}",
            );
        }
    }

    #[test]
    fn compat_island_prune_evicts_incomplete_and_stale_islands() {
        let tmp = tempfile::tempdir().unwrap();
        let compat_root = tmp.path().join("compat");
        std::fs::create_dir_all(&compat_root).unwrap();
        let sentinel = lpm_store::v2::COMPAT_ISLAND_COMPLETE_FILENAME;

        // Complete + freshly-used island (sentinel just written).
        let fresh = compat_root.join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::write(fresh.join(sentinel), b"v1").unwrap();

        // Incomplete island — crashed mid-build, no sentinel.
        let incomplete = compat_root.join("incomplete");
        std::fs::create_dir_all(&incomplete).unwrap();

        // Complete but stale: sentinel mtime backdated 10 days.
        let stale = compat_root.join("stale");
        std::fs::create_dir_all(&stale).unwrap();
        let stale_sentinel = stale.join(sentinel);
        std::fs::write(&stale_sentinel, b"v1").unwrap();
        let ten_days_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        std::fs::File::options()
            .write(true)
            .open(&stale_sentinel)
            .unwrap()
            .set_modified(ten_days_ago)
            .unwrap();

        // No --max-age: only the incomplete (crash-recovery) island is pruned.
        let (total, orphans) = compute_compat_island_orphans(&compat_root, None).unwrap();
        assert_eq!(total, 3);
        assert_eq!(orphans, vec![incomplete.clone()]);

        // --max-age 7d: incomplete + stale pruned; the fresh island is kept.
        let (total, mut orphans) =
            compute_compat_island_orphans(&compat_root, Some(Age::days(7))).unwrap();
        assert_eq!(total, 3);
        orphans.sort();
        let mut expected = vec![incomplete, stale];
        expected.sort();
        assert_eq!(orphans, expected);

        // Missing compat dir → no-op, never errors.
        assert_eq!(
            compute_compat_island_orphans(&tmp.path().join("nope"), None).unwrap(),
            (0, Vec::new())
        );
    }

    #[test]
    fn build_artifact_prune_evicts_incomplete_and_stale_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let builds_root = tmp.path().join("builds");
        std::fs::create_dir_all(&builds_root).unwrap();
        let sentinel = lpm_store::v2::BUILD_ARTIFACT_COMPLETE_FILENAME;

        let fresh = builds_root.join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::write(fresh.join(sentinel), b"").unwrap();

        let incomplete = builds_root.join("incomplete");
        std::fs::create_dir_all(&incomplete).unwrap();

        let stale = builds_root.join("stale");
        std::fs::create_dir_all(&stale).unwrap();
        let stale_sentinel = stale.join(sentinel);
        std::fs::write(&stale_sentinel, b"").unwrap();
        let ten_days_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        std::fs::File::options()
            .write(true)
            .open(&stale_sentinel)
            .unwrap()
            .set_modified(ten_days_ago)
            .unwrap();

        let (total, orphans) = compute_build_artifact_orphans(&builds_root, None).unwrap();
        assert_eq!(total, 3);
        assert_eq!(orphans, vec![incomplete.clone()]);

        let (total, mut orphans) =
            compute_build_artifact_orphans(&builds_root, Some(Age::days(7))).unwrap();
        assert_eq!(total, 3);
        orphans.sort();
        let mut expected = vec![incomplete, stale];
        expected.sort();
        assert_eq!(orphans, expected);
    }

    #[test]
    fn build_artifact_crash_recovery_applies_without_project_registry() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let store = V2Store::from_lpm_root(&root);
        let incomplete = store.paths().builds_root().join("incomplete");
        std::fs::create_dir_all(&incomplete).unwrap();
        std::fs::write(incomplete.join("partial"), b"partial").unwrap();

        let summary = run_locked(
            &root,
            &store,
            &PruneFlags {
                apply: true,
                ..PruneFlags::default()
            },
            None,
            true,
            None,
        )
        .unwrap();

        assert!(summary.registry_missing);
        assert_eq!(summary.build_artifacts_orphaned, vec![incomplete.clone()]);
        assert!(!incomplete.exists());
    }

    #[test]
    fn build_lock_cleanup_removes_only_locks_without_artifacts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let store = V2Store::from_lpm_root(&root);
        let orphan_key = "a".repeat(64);
        let live_key = "b".repeat(64);
        std::fs::create_dir_all(store.paths().build_locks_root()).unwrap();
        std::fs::create_dir_all(store.paths().builds_root().join(&live_key)).unwrap();
        let orphan_lock = store.paths().build_lock_path_for_key(&orphan_key);
        let live_lock = store.paths().build_lock_path_for_key(&live_key);
        std::fs::write(&orphan_lock, b"").unwrap();
        std::fs::write(format!("{}.writer-intent", orphan_lock.display()), b"").unwrap();
        std::fs::write(format!("{}.writer-queue", orphan_lock.display()), b"").unwrap();
        std::fs::write(&live_lock, b"").unwrap();
        std::fs::write(format!("{}.writer-intent", live_lock.display()), b"").unwrap();
        std::fs::write(format!("{}.writer-queue", live_lock.display()), b"").unwrap();

        let directory =
            cap_std::fs::Dir::open_ambient_dir(store.paths().root(), cap_std::ambient_authority())
                .unwrap();
        remove_orphaned_build_locks_in(&store, &directory).unwrap();

        assert!(!orphan_lock.exists());
        assert!(!std::fs::exists(format!("{}.writer-intent", orphan_lock.display())).unwrap());
        assert!(!std::fs::exists(format!("{}.writer-queue", orphan_lock.display())).unwrap());
        assert!(live_lock.exists());
        assert!(std::fs::exists(format!("{}.writer-intent", live_lock.display())).unwrap());
        assert!(std::fs::exists(format!("{}.writer-queue", live_lock.display())).unwrap());
    }

    #[test]
    fn build_entry_lock_cleanup_removes_only_locks_without_link_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let store = V2Store::from_lpm_root(&root);
        let orphan_key = "a".repeat(64);
        let live_key = "b".repeat(64);
        std::fs::create_dir_all(store.paths().build_entry_locks_root()).unwrap();
        let orphan_lock = store.paths().build_entry_lock_path(&orphan_key).unwrap();
        let live_lock = store.paths().build_entry_lock_path(&live_key).unwrap();
        std::fs::write(&orphan_lock, b"").unwrap();
        std::fs::write(format!("{}.writer-intent", orphan_lock.display()), b"").unwrap();
        std::fs::write(format!("{}.writer-queue", orphan_lock.display()), b"").unwrap();
        std::fs::write(&live_lock, b"").unwrap();
        std::fs::write(format!("{}.writer-intent", live_lock.display()), b"").unwrap();
        std::fs::write(format!("{}.writer-queue", live_lock.display()), b"").unwrap();
        let link_dir = store
            .paths()
            .links_root()
            .join("example@1.0.0+bbbbbbbbbbbbbbbb");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::fs::write(
            link_dir.join(lpm_store::v2::LINK_META_FILENAME),
            b"not parsed during cleanup",
        )
        .unwrap();

        remove_orphaned_build_entry_locks(&store, &HashSet::from([live_key])).unwrap();

        assert!(!orphan_lock.exists());
        assert!(!std::fs::exists(format!("{}.writer-intent", orphan_lock.display())).unwrap());
        assert!(!std::fs::exists(format!("{}.writer-queue", orphan_lock.display())).unwrap());
        assert!(live_lock.exists());
        assert!(std::fs::exists(format!("{}.writer-intent", live_lock.display())).unwrap());
        assert!(std::fs::exists(format!("{}.writer-queue", live_lock.display())).unwrap());
    }

    #[test]
    fn missing_build_entry_lock_root_does_not_read_link_sidecars() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let store = V2Store::from_lpm_root(&root);
        let link_dir = store.paths().links_root().join("malformed");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::fs::write(
            link_dir.join(lpm_store::v2::LINK_META_FILENAME),
            b"not valid json",
        )
        .unwrap();

        remove_orphaned_build_entry_locks(&store, &HashSet::new()).unwrap();

        assert!(!store.paths().build_entry_locks_root().exists());
    }

    #[test]
    #[cfg(unix)]
    fn compute_prune_plan_follows_dep_edges_via_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);
        let store = V2Store::from_lpm_root(&root);

        // Three packages: parent → child → grandchild. Project only
        // symlinks `parent`. BFS through dep edges must mark all three
        // as reachable.
        let parent_sri = synthetic_sri(b"prune-bfs/parent");
        let child_sri = synthetic_sri(b"prune-bfs/child");
        let grand_sri = synthetic_sri(b"prune-bfs/grand");
        write_object(&store, &parent_sri);
        write_object(&store, &child_sri);
        write_object(&store, &grand_sri);

        let parent_key = key_for("parent", "1.0.0");
        let child_key = key_for("child", "1.0.0");
        let grand_key = key_for("grand", "1.0.0");

        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: grand_key.clone(),
                source_sri: grand_sri.clone(),
                object_dir: store.paths().object_dir(&grand_sri).unwrap(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: child_key.clone(),
                source_sri: child_sri.clone(),
                object_dir: store.paths().object_dir(&child_sri).unwrap(),
                deps: vec![DepLink {
                    local: "grand".into(),
                    target: grand_key,
                }],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: parent_key.clone(),
                source_sri: parent_sri.clone(),
                object_dir: store.paths().object_dir(&parent_sri).unwrap(),
                deps: vec![DepLink {
                    local: "child".into(),
                    target: child_key,
                }],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();

        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[("parent", parent_key)]);
        known_projects::register(&root.known_projects(), &project).unwrap();

        let summary = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();

        assert_eq!(summary.link_entries_total, 3);
        assert_eq!(
            summary.link_entries_reachable, 3,
            "BFS must mark all three through the dep-edge chain"
        );
        assert!(summary.link_entries_orphaned.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn compute_prune_plan_max_age_preserves_recent_entries() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);
        let store = V2Store::from_lpm_root(&root);

        let sri = synthetic_sri(b"prune-maxage/recent");
        write_object(&store, &sri);
        let key = key_for("recent-orphan", "1.0.0");
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: key,
                source_sri: sri.clone(),
                object_dir: store.paths().object_dir(&sri).unwrap(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();

        // No projects registered → entry is unreachable. But its
        // sidecar's `last_referenced_at` is "now"; with --max-age 30d
        // the entry stays.
        let project = dir.path().join("empty-project");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        known_projects::register(&root.known_projects(), &project).unwrap();

        let summary =
            compute_prune_plan(&root, &store, &PruneFlags::default(), Some(Age::days(30))).unwrap();
        assert_eq!(
            summary.link_entries_orphaned.len(),
            0,
            "recent entry must NOT be marked orphan under --max-age 30d"
        );
    }

    #[test]
    #[cfg(unix)]
    fn compute_prune_plan_project_mode_skips_registry() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);
        let store = V2Store::from_lpm_root(&root);

        // Synthesize a stale registry entry pointing at a deleted path
        // — without --project the registry would silently drop it; with
        // --project the registry is bypassed entirely so the drop count
        // stays 0.
        let stale = dir.path().join("stale-project");
        let mut r = Registry::new();
        r.projects.push(Entry {
            path: stale,
            last_seen: Timestamp::now(),
        });
        known_projects::write(&root.known_projects(), &r).unwrap();

        let sri = synthetic_sri(b"prune-project/used");
        write_object(&store, &sri);
        let key = key_for("used", "1.0.0");
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: key.clone(),
                source_sri: sri.clone(),
                object_dir: store.paths().object_dir(&sri).unwrap(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();

        let project = dir.path().join("real-project");
        synthesize_project(&project, &store, &[("used", key)]);

        let project_str = project.to_str().unwrap().to_string();
        let flags = PruneFlags {
            project: Some(&project_str),
            ..PruneFlags::default()
        };

        let summary = compute_prune_plan(&root, &store, &flags, None).unwrap();
        assert_eq!(summary.projects_walked, 1);
        assert_eq!(
            summary.registry_entries_dropped, 0,
            "--project mode must not touch the registry"
        );
        assert_eq!(summary.link_entries_orphaned.len(), 0);

        // After --project run the stale entry is still there.
        let still_there = known_projects::load(&root.known_projects());
        assert_eq!(still_there.projects.len(), 1);
    }

    /// A poisoned link entry shaped as a symlink resolving outside the
    /// store must not appear in the orphan list — otherwise `--apply`
    /// would call `remove_dir_all` on the symlink target outside the
    /// store. The prune inventory rejects a redirected entry before deletion.
    #[test]
    #[cfg(unix)]
    fn compute_prune_plan_rejects_symlinked_link_entry_resolving_outside_store() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);
        let store = V2Store::from_lpm_root(&root);

        let used_sri = synthetic_sri(b"prune-symlink/used");
        write_object(&store, &used_sri);
        let used_key = key_for("used-pkg", "1.0.0");
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: used_key.clone(),
                source_sri: used_sri.clone(),
                object_dir: store.paths().object_dir(&used_sri).unwrap(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();

        let outside = dir.path().join("attacker-controlled");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join(lpm_store::v2::LINK_META_FILENAME),
            br#"{"schema":1,"name":"poisoned","version":"99.0.0","source_sri":"sha512-x","object_path":"objects/sha512-x","graph_key_digest_hex":"deadbeef","deps":[],"platform":{"os":"darwin","cpu":"arm64"},"last_referenced_at":"2024-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, store.paths().links_root().join("poisoned-entry"))
            .unwrap();

        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[("used-pkg", used_key)]);
        known_projects::register(&root.known_projects(), &project).unwrap();

        let error = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap_err();
        assert!(error.to_string().contains("redirected link entry"));

        assert!(
            outside.exists(),
            "outside-of-store directory must still exist after the prune walk"
        );
    }

    /// A corrupt global manifest (parseable file → garbage TOML) must
    /// surface as `tombstone_count_error: Some(...)` in the dry-run
    /// summary instead of collapsing to `tombstones_pending: 0` with
    /// no signal. JSON consumers depend on this to tell "no tombstones"
    /// apart from "could not inspect tombstones."
    #[test]
    #[cfg(unix)]
    fn compute_prune_plan_surfaces_tombstone_count_error_when_manifest_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);

        std::fs::create_dir_all(root.global_root()).unwrap();
        std::fs::write(
            root.global_manifest(),
            b"this = is = not = valid = toml\n[[",
        )
        .unwrap();

        let store = V2Store::from_lpm_root(&root);
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        known_projects::register(&root.known_projects(), &project).unwrap();

        let summary = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();
        assert_eq!(
            summary.tombstones_pending, 0,
            "count collapses to 0 on read failure, but the error field carries the signal"
        );
        let reason = summary
            .tombstone_count_error
            .as_deref()
            .expect("corrupt manifest must surface a count error");
        assert!(
            reason.to_lowercase().contains("manifest") || reason.to_lowercase().contains("toml"),
            "tombstone_count_error must describe the failure, got: {reason}"
        );
    }

    /// `--apply` against a corrupt global manifest must surface
    /// `tombstone_sweep_error: Some(...)` instead of returning a clean
    /// `tombstones_swept: 0, tombstones_retained: []` shape that would
    /// look identical to a successful no-op sweep.
    #[test]
    #[cfg(unix)]
    fn run_locked_surfaces_tombstone_sweep_error_when_manifest_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);

        std::fs::create_dir_all(root.global_root()).unwrap();
        std::fs::write(root.global_manifest(), b"@@@ not toml @@@").unwrap();

        let store = V2Store::from_lpm_root(&root);
        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[]);
        known_projects::register(&root.known_projects(), &project).unwrap();

        let flags = PruneFlags {
            apply: true,
            ..PruneFlags::default()
        };
        let summary = run_locked(&root, &store, &flags, None, true, None).unwrap();

        assert_eq!(
            summary.tombstones_swept, 0,
            "no tombstones were actually swept under a corrupt manifest"
        );
        assert!(
            summary.tombstones_retained.is_empty(),
            "retained list stays empty on hard sweep failure"
        );
        let reason = summary
            .tombstone_sweep_error
            .as_deref()
            .expect("corrupt manifest must surface a sweep error under --apply");
        assert!(
            !reason.is_empty(),
            "tombstone_sweep_error must be a non-empty reason, got: {reason:?}"
        );
    }

    /// The cache-prune human emitter must scrub control bytes from
    /// state-derived fields (tombstone failure reasons / paths,
    /// registry corruption reasons). The sanitizer is exercised via
    /// `sanitize_for_terminal`; this asserts a worked example so a
    /// future refactor of `emit_human` doesn't silently drop the
    /// scrub.
    #[test]
    fn sanitize_for_terminal_strips_osc_and_bel_from_sample_tombstone_reason() {
        let raw = "installs/evil-pkg@1.0.0\x1b]8;;file:///etc/shadow\x07";
        let cleaned = lpm_common::sanitize_for_terminal(raw);
        assert!(
            !cleaned.contains('\x1b'),
            "ESC must be stripped from {raw:?}, got {cleaned:?}"
        );
        assert!(
            !cleaned.contains('\x07'),
            "BEL must be stripped from {raw:?}, got {cleaned:?}"
        );
        assert!(
            cleaned.contains("installs/evil-pkg@1.0.0"),
            "printable prefix must survive the scrub, got {cleaned:?}"
        );
    }

    #[test]
    fn human_orphan_details_use_one_combined_output_budget() {
        let summary = PruneSummary {
            link_entries_orphaned: (0..10)
                .map(|index| PathBuf::from(format!("link-{index}")))
                .collect(),
            object_entries_orphaned: (0..10)
                .map(|index| PathBuf::from(format!("object-{index}")))
                .collect(),
            compat_islands_orphaned: (0..7)
                .map(|index| PathBuf::from(format!("compat-{index}")))
                .collect(),
            ..PruneSummary::default()
        };
        let mut output = Vec::new();

        write_human_orphan_details(&summary, &mut output).unwrap();

        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.lines().count(), HUMAN_ORPHAN_DETAIL_LIMIT + 1);
        assert_eq!(output.matches("link orphan:").count(), 10);
        assert_eq!(output.matches("object orphan:").count(), 10);
        assert!(!output.contains("compat island orphan:"));
        assert!(output.contains("7 additional orphan path(s) omitted"));
    }

    #[test]
    #[cfg(unix)]
    fn walk_link_entries_rejects_tampered_dep_and_symlink_traversal_targets() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root);

        let parent_sri = synthetic_sri(b"tamper/parent");
        let child_sri = synthetic_sri(b"tamper/child");
        let other_sri = synthetic_sri(b"tamper/other");
        write_object(&store, &parent_sri);
        write_object(&store, &child_sri);
        write_object(&store, &other_sri);

        let parent_key = key_for("parent", "1.0.0");
        let child_key = key_for("child", "1.0.0");
        let other_key = key_for("other", "1.0.0");

        for (key, sri, deps) in [
            (child_key.clone(), child_sri, vec![]),
            (other_key.clone(), other_sri, vec![]),
            (
                parent_key.clone(),
                parent_sri,
                vec![DepLink {
                    local: "child".into(),
                    target: child_key.clone(),
                }],
            ),
        ] {
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: key,
                    source_sri: sri.clone(),
                    object_dir: store.paths().object_dir(&sri).unwrap(),
                    deps,
                    platform: Arc::new(sample_meta_platform()),
                })
                .unwrap();
        }

        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[("parent", parent_key.clone())]);
        known_projects::register(&root.known_projects(), &project).unwrap();

        let clean = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();
        assert_eq!(clean.link_entries_reachable, 2);

        let dep_link = store
            .paths()
            .link_dir(&parent_key)
            .join("node_modules")
            .join("child");
        std::fs::remove_file(&dep_link).unwrap();
        std::os::unix::fs::symlink(store.paths().link_package_dir(&other_key), &dep_link).unwrap();
        let err = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap_err();
        assert!(
            err.to_string().contains("disagrees with installed link"),
            "tampered dep link must fail validation: {err}"
        );

        let outside_base = dir.path().join("outside-tree");
        let decoy_target = outside_base.join("a").join("b").join("c");
        let fake_child = outside_base
            .join(child_key.dir_name())
            .join("node_modules")
            .join("child");
        std::fs::create_dir_all(&decoy_target).unwrap();
        std::fs::create_dir_all(&fake_child).unwrap();
        let decoy_link = store
            .paths()
            .link_dir(&parent_key)
            .join("node_modules")
            .join("decoy");
        std::os::unix::fs::symlink(&decoy_target, &decoy_link).unwrap();
        std::fs::remove_file(&dep_link).unwrap();
        let sneaky_target = PathBuf::from("decoy")
            .join("..")
            .join("..")
            .join("..")
            .join(child_key.dir_name())
            .join("node_modules")
            .join("child");
        std::os::unix::fs::symlink(&sneaky_target, &dep_link).unwrap();

        let err = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap_err();
        assert!(
            err.to_string().contains("disagrees with installed link"),
            "symlink traversal must fall back to canonicalize and reject: {err}"
        );
    }

    /// A workspace member folder under `dir` and the store entry linking
    /// it, keyed `key`.
    #[cfg(unix)]
    fn linked_member_entry(dir: &Path, store: &V2Store, key: &Arc<GraphKey>) -> PathBuf {
        let member = dir.join("workspace/packages/member");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            br#"{"name":"member","version":"1.0.0"}"#,
        )
        .unwrap();
        store
            .populate_linked_directory_entry(LinkedDirectoryEntryRequest {
                graph_key: Arc::clone(key),
                source_sri: synthetic_sri(b"linked/member"),
                directory: member.clone(),
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        member
    }

    #[test]
    #[cfg(unix)]
    fn prune_keeps_a_linked_member_entry_a_retained_package_reaches_without_an_object() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root).with_direct_link_rename(false);
        let member_key = key_for("member", "1.0.0");
        linked_member_entry(dir.path(), &store, &member_key);
        let consumer_key = entry_depending_on_member(&store, &member_key);
        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[("consumer", consumer_key)]);
        known_projects::register(&root.known_projects(), &project).unwrap();

        let summary = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();

        assert_eq!(summary.link_entries_total, 2);
        assert_eq!(summary.link_entries_reachable, 2);
        assert!(summary.link_entries_orphaned.is_empty());
        assert_eq!(summary.object_entries_total, 1);
        assert_eq!(summary.object_entries_reachable, 1);
    }

    #[test]
    #[cfg(unix)]
    fn prune_finds_a_linked_member_entry_a_project_links_to_directly() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root);
        let member_key = key_for("member", "1.0.0");
        linked_member_entry(dir.path(), &store, &member_key);
        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[("member", member_key)]);
        known_projects::register(&root.known_projects(), &project).unwrap();

        let summary = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();

        assert_eq!(summary.link_entries_reachable, 1);
        assert!(summary.link_entries_orphaned.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn prune_apply_removes_an_unused_linked_member_entry_and_keeps_the_member() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root);
        let member_key = key_for("member", "1.0.0");
        let member = linked_member_entry(dir.path(), &store, &member_key);
        let unrelated = dir.path().join("unrelated");
        std::fs::create_dir_all(&unrelated).unwrap();
        known_projects::register(&root.known_projects(), &unrelated).unwrap();

        let summary = run_locked(
            &root,
            &store,
            &PruneFlags {
                apply: true,
                ..PruneFlags::default()
            },
            None,
            false,
            None,
        )
        .unwrap();

        assert!(summary.applied);
        assert_eq!(summary.link_entries_orphaned.len(), 1);
        assert!(summary.object_entries_orphaned.is_empty());
        assert!(!store.paths().link_dir(&member_key).exists());
        assert_eq!(
            std::fs::read(member.join("package.json")).unwrap(),
            br#"{"name":"member","version":"1.0.0"}"#
        );
    }

    /// A registry package's entry depending on the linked member entry
    /// `member_key`, keyed `consumer`.
    #[cfg(unix)]
    fn entry_depending_on_member(store: &V2Store, member_key: &Arc<GraphKey>) -> Arc<GraphKey> {
        let consumer_sri = synthetic_sri(b"linked/consumer-of-member");
        write_object(store, &consumer_sri);
        let consumer_key = key_for("consumer", "1.0.0");
        store
            .populate_link_entry(LinkEntryRequest {
                graph_key: consumer_key.clone(),
                source_sri: consumer_sri.clone(),
                object_dir: store.paths().object_dir(&consumer_sri).unwrap(),
                deps: vec![DepLink {
                    local: "member".into(),
                    target: Arc::clone(member_key),
                }],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        consumer_key
    }

    #[test]
    #[cfg(unix)]
    fn prune_apply_removes_the_entries_of_a_removed_workspace_without_following_its_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root);
        let member_key = key_for("member", "1.0.0");
        let member = linked_member_entry(dir.path(), &store, &member_key);
        let consumer_key = entry_depending_on_member(&store, &member_key);
        let unrelated = dir.path().join("unrelated");
        std::fs::create_dir_all(&unrelated).unwrap();
        known_projects::register(&root.known_projects(), &unrelated).unwrap();
        std::fs::rename(&member, dir.path().join("workspace-moved")).unwrap();

        let summary = run_locked(
            &root,
            &store,
            &PruneFlags {
                apply: true,
                ..PruneFlags::default()
            },
            None,
            false,
            None,
        )
        .unwrap();

        assert_eq!(summary.link_entries_orphaned.len(), 2);
        assert!(!store.paths().link_dir(&consumer_key).exists());
        assert!(!store.paths().link_dir(&member_key).exists());
        assert!(dir.path().join("workspace-moved/package.json").exists());
    }

    #[test]
    #[cfg(unix)]
    fn prune_keeps_a_used_entry_whose_linked_member_folder_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root);
        let member_key = key_for("member", "1.0.0");
        let member = linked_member_entry(dir.path(), &store, &member_key);
        let consumer_key = entry_depending_on_member(&store, &member_key);
        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[("consumer", consumer_key)]);
        known_projects::register(&root.known_projects(), &project).unwrap();
        std::fs::rename(&member, dir.path().join("workspace-moved")).unwrap();

        let summary = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();

        assert_eq!(summary.link_entries_reachable, 2);
        assert!(summary.link_entries_orphaned.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn prune_keeps_a_linked_member_entry_a_project_links_after_its_folder_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root);
        let member_key = key_for("member", "1.0.0");
        let member = linked_member_entry(dir.path(), &store, &member_key);
        let project = dir.path().join("project");
        synthesize_project(&project, &store, &[("member", member_key)]);
        known_projects::register(&root.known_projects(), &project).unwrap();
        std::fs::rename(&member, dir.path().join("workspace-moved")).unwrap();

        let summary = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap();

        assert_eq!(summary.link_entries_reachable, 1);
        assert!(summary.link_entries_orphaned.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn prune_refuses_a_linked_member_entry_that_holds_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let store = V2Store::from_lpm_root(&root);
        let member_key = key_for("member", "1.0.0");
        linked_member_entry(dir.path(), &store, &member_key);
        let package_dir = store.paths().link_package_dir(&member_key);
        std::fs::remove_file(&package_dir).unwrap();
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::write(package_dir.join("index.js"), b"planted").unwrap();
        let unrelated = dir.path().join("unrelated");
        std::fs::create_dir_all(&unrelated).unwrap();
        known_projects::register(&root.known_projects(), &unrelated).unwrap();

        let err = compute_prune_plan(&root, &store, &PruneFlags::default(), None).unwrap_err();

        assert!(
            err.to_string().contains("linked entry holds files"),
            "{err}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn prune_apply_unlinks_cas_files_directly_and_sweeps_orphan_dir_batch() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path().join("lpm-home"));
        let v3 = V2Store::from_lpm_root_for_version(&root, lpm_store::StoreVersion::V3);

        let live_sri = synthetic_sri(b"batch-prune/live");
        write_object(&v3, &live_sri);
        let live_key = key_for("live-pkg", "1.0.0");
        v3.populate_link_entry(LinkEntryRequest {
            graph_key: live_key.clone(),
            source_sri: live_sri.clone(),
            object_dir: v3.paths().object_dir(&live_sri).unwrap(),
            deps: Vec::new(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

        for i in 0..10 {
            let name = format!("orphan-{i}");
            let seed = format!("batch-prune/orphan-{i}");
            let sri = synthetic_sri(seed.as_bytes());
            write_object(&v3, &sri);
            let key = key_for(&name, "1.0.0");
            v3.populate_link_entry(LinkEntryRequest {
                graph_key: key,
                source_sri: sri.clone(),
                object_dir: v3.paths().object_dir(&sri).unwrap(),
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        }

        let project = dir.path().join("project");
        synthesize_project(&project, &v3, &[("live-pkg", live_key.clone())]);
        known_projects::register(&root.known_projects(), &project).unwrap();

        let summary = run_locked(
            &root,
            &v3,
            &PruneFlags {
                apply: true,
                ..PruneFlags::default()
            },
            None,
            false,
            None,
        )
        .unwrap();

        assert!(summary.applied);
        assert_eq!(summary.link_entries_orphaned.len(), 10);
        assert_eq!(summary.object_entries_orphaned.len(), 10);
        assert!(summary.bytes_freed_or_eligible > 0);
        assert!(v3.paths().link_dir(&live_key).exists());
        for orphan in &summary.link_entries_orphaned {
            assert!(
                !orphan.exists(),
                "orphan link dir should be removed: {}",
                orphan.display()
            );
        }
        for orphan in &summary.object_entries_orphaned {
            assert!(
                !orphan.exists(),
                "orphan object dir should be removed: {}",
                orphan.display()
            );
        }
        for cas_file in summary
            .cas_source_record_files_orphaned
            .iter()
            .chain(&summary.cas_source_validation_files_orphaned)
            .chain(&summary.cas_tree_files_orphaned)
            .chain(&summary.cas_blob_files_orphaned)
        {
            assert!(
                !cas_file.exists(),
                "orphan CAS file should be directly unlinked: {}",
                cas_file.display()
            );
        }
    }

    #[test]
    fn remove_file_direct_counts_zero_freed_bytes_while_other_hardlinks_remain() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("store");
        let blobs_shard = store_root.join("blobs/blake3/aa");
        let retained_dir = store_root.join("objects/live");
        std::fs::create_dir_all(&blobs_shard).unwrap();
        std::fs::create_dir_all(&retained_dir).unwrap();
        let orphan_blob = blobs_shard.join("shared-blob");
        let retained_link = retained_dir.join("index.js");
        std::fs::write(&orphan_blob, b"0123456789").unwrap();
        std::fs::hard_link(&orphan_blob, &retained_link).unwrap();
        let solo_blob = blobs_shard.join("solo-blob");
        std::fs::write(&solo_blob, b"0123456789").unwrap();

        let tombstone_root = store_root.join(".prune-tombstones");
        let mut tombstones = PruneTombstones::open(&tombstone_root, true)
            .unwrap()
            .unwrap();

        assert_eq!(
            tombstones.remove_file_direct(&orphan_blob, true).unwrap(),
            0,
            "unlinking a file with another remaining hardlink must report zero freed bytes"
        );
        assert!(!orphan_blob.exists());
        assert!(retained_link.exists());
        assert_eq!(
            tombstones.remove_file_direct(&solo_blob, true).unwrap(),
            10,
            "unlinking the final link of a file must report its byte length"
        );
    }

    #[test]
    fn prune_tombstone_sweep_falls_back_serially_when_worker_spawn_fails() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("store");
        let links_root = store_root.join("links");
        std::fs::create_dir_all(&links_root).unwrap();
        let mut orphan_dirs = Vec::new();
        for idx in 0..10 {
            let orphan = links_root.join(format!("orphan-{idx}"));
            std::fs::create_dir_all(&orphan).unwrap();
            std::fs::write(orphan.join("index.js"), b"hello").unwrap();
            orphan_dirs.push(orphan);
        }

        let tombstone_root = store_root.join(".prune-tombstones");
        let mut tombstones = PruneTombstones::open(&tombstone_root, true)
            .unwrap()
            .unwrap();
        tombstones.sweep_workers = 4;

        FORCE_PRUNE_SPAWN_FAILURE.with(|flag| flag.set(true));
        let freed = tombstones.remove_directories(&orphan_dirs);
        FORCE_PRUNE_SPAWN_FAILURE.with(|flag| flag.set(false));

        assert_eq!(freed.unwrap(), 50);
        for orphan in &orphan_dirs {
            assert!(!orphan.exists());
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn cache_prune_promotes_adopted_object_when_owning_link_pruned_and_sibling_survives() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let root = LpmRoot::from_dir(&lpm_home);
        let default_v2 = V2Store::from_lpm_root_for_version(&root, lpm_store::StoreVersion::V2);
        let store = V2Store::at_with_policies(
            default_v2.paths().root().to_path_buf(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
        );
        if !store.uses_direct_link_rename() {
            return;
        }

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (rel, body) in [
                (
                    "package/package.json",
                    br#"{"name":"adopted-prune-pkg","version":"1.0.0"}"#.as_slice(),
                ),
                ("package/index.js", b"module.exports = 42;\n".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, rel, body).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_bytes).unwrap();
        let tarball = gz.finish().unwrap();

        let (object_path, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
        let canonical_object_dir = store.paths().object_dir(&sri).unwrap();

        let key1 = Arc::new(GraphKey::from_recorded(
            "adopted-prune-pkg",
            "1.0.0",
            [0x11; 32],
        ));
        let key2 = Arc::new(GraphKey::from_recorded(
            "adopted-prune-pkg",
            "1.0.0",
            [0x22; 32],
        ));
        let entry1 = store
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&key1),
                source_sri: sri.clone(),
                object_dir: object_path,
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(!canonical_object_dir.exists());

        let entry2 = store
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&key2),
                source_sri: sri.clone(),
                object_dir: canonical_object_dir.clone(),
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(entry2.link_dir.exists());

        let project = dir.path().join("project");
        synthesize_project(
            &project,
            &store,
            &[("adopted-prune-pkg", Arc::clone(&key2))],
        );
        known_projects::register(&root.known_projects(), &project).unwrap();

        let flags = PruneFlags {
            apply: true,
            ..PruneFlags::default()
        };
        let summary = run_locked(&root, &store, &flags, None, true, None).unwrap();

        assert!(
            !entry1.link_dir.exists(),
            "orphaned owning link entry key1 must be pruned"
        );
        assert!(
            entry2.link_dir.exists(),
            "reachable sibling link entry key2 must survive"
        );
        assert!(
            canonical_object_dir.join("index.js").is_file(),
            "adopted object must be promoted back to objects/<sri> before deleting key1"
        );
        assert!(
            store.reusable_object(&sri).unwrap().is_some(),
            "promoted object must remain reusable after prune"
        );
        assert_eq!(summary.adopted_objects_to_promote.len(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn cache_prune_retains_objects_referenced_by_hoisted_v2_manifest_and_fails_closed_on_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path().join("home"));
        let store = V2Store::from_lpm_root(&root);
        let project = tmp.path().join("project");
        std::fs::create_dir_all(project.join(".lpm")).unwrap();
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        lpm_common::known_projects::register(&root.known_projects(), &project).unwrap();

        let retained_sri = synthetic_sri(b"hoisted_v2_prune/retained");
        let orphan_sri = synthetic_sri(b"hoisted_v2_prune/orphan");
        write_object(&store, &retained_sri);
        write_object(&store, &orphan_sri);

        let manifest = serde_json::json!({
            "schema_version": 1,
            "generation_id": "gen-1",
            "entries": [{
                "rel_path": "debug",
                "name": "debug",
                "version": "4.3.7",
                "source_sri": retained_sri,
                "fingerprint": "fp-1",
                "kind": "cas"
            }]
        });
        std::fs::write(
            project.join(".lpm/hoisted-v2.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let flags = PruneFlags {
            apply: true,
            ..PruneFlags::default()
        };
        let summary = run_locked(&root, &store, &flags, None, true, None).unwrap();
        assert_eq!(summary.object_entries_reachable, 1);
        assert!(
            store.paths().object_dir(&retained_sri).unwrap().exists(),
            "object referenced by hoisted-v2.json must be retained"
        );
        assert!(
            !store.paths().object_dir(&orphan_sri).unwrap().exists(),
            "unreferenced object must be pruned"
        );

        // Cross-tier reference (object stored in another store generation, absent
        // from this store's `complete_objects`) must not abort pruning this store.
        let other_tier_sri = synthetic_sri(b"hoisted_v2_prune/other-tier-object");
        let cross_tier_manifest = serde_json::json!({
            "schema_version": 1,
            "generation_id": "gen-2",
            "entries": [
                {
                    "rel_path": "debug",
                    "name": "debug",
                    "version": "4.3.7",
                    "source_sri": retained_sri,
                    "fingerprint": "fp-1",
                    "kind": "cas"
                },
                {
                    "rel_path": "other-tier-pkg",
                    "name": "other-tier-pkg",
                    "version": "1.0.0",
                    "source_sri": other_tier_sri,
                    "fingerprint": "fp-2",
                    "kind": "cas"
                }
            ]
        });
        std::fs::write(
            project.join(".lpm/hoisted-v2.json"),
            serde_json::to_vec(&cross_tier_manifest).unwrap(),
        )
        .unwrap();
        let cross_summary = run_locked(&root, &store, &flags, None, true, None).unwrap();
        assert_eq!(cross_summary.object_entries_reachable, 1);

        // Empty `source_sri` on a `cas` entry must fail closed.
        let empty_sri_manifest = serde_json::json!({
            "schema_version": 1,
            "generation_id": "gen-3",
            "entries": [{
                "rel_path": "debug",
                "name": "debug",
                "version": "4.3.7",
                "source_sri": "",
                "fingerprint": "fp-3",
                "kind": "cas"
            }]
        });
        std::fs::write(
            project.join(".lpm/hoisted-v2.json"),
            serde_json::to_vec(&empty_sri_manifest).unwrap(),
        )
        .unwrap();
        let empty_err = run_locked(&root, &store, &flags, None, true, None).unwrap_err();
        assert!(
            empty_err.to_string().contains("empty source_sri"),
            "expected fail-closed empty source_sri error, got: {empty_err}"
        );

        // Corrupt hoisted-v2.json must fail closed rather than pruning blindly.
        std::fs::write(project.join(".lpm/hoisted-v2.json"), b"{not json").unwrap();
        let err = run_locked(&root, &store, &flags, None, true, None).unwrap_err();
        assert!(
            err.to_string().contains("invalid hoisted-v2 manifest"),
            "expected fail-closed error, got: {err}"
        );
    }

    #[test]
    fn cache_prune_max_age_retains_recent_unreferenced_objects_and_prunes_aged_ones() {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&root);

        let build_tgz = |body: &[u8]| {
            use std::io::Write as _;
            let mut tar_data = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_data);
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, "package/package.json", body)
                    .unwrap();
                builder.finish().unwrap();
            }
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(&tar_data).unwrap();
            enc.finish().unwrap()
        };

        let recent_tar = build_tgz(br#"{"name":"recent-pkg","version":"1.0.0"}"#);
        let aged_tar = build_tgz(br#"{"name":"aged-pkg","version":"1.0.0"}"#);

        let (recent_obj, _, _) = store.extract_object_from_bytes(&recent_tar, None).unwrap();
        let (aged_obj, _, _) = store.extract_object_from_bytes(&aged_tar, None).unwrap();

        let old_time = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        let aged_seg = aged_obj.file_name().unwrap().to_str().unwrap();
        let aged_meta = store
            .paths()
            .objects_root()
            .join(".lpm-object-meta")
            .join(format!("{aged_seg}.json"));
        std::fs::OpenOptions::new()
            .write(true)
            .open(aged_obj.join("package.json"))
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&aged_meta)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        #[cfg(unix)]
        {
            std::fs::File::open(&aged_obj)
                .unwrap()
                .set_modified(old_time)
                .unwrap();
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(0x02000000)
                .open(&aged_obj)
                .unwrap()
                .set_modified(old_time)
                .unwrap();
        }

        known_projects::write(&root.known_projects(), &known_projects::Registry::new()).unwrap();

        let flags = PruneFlags {
            apply: true,
            max_age: Some(Age::days(30)),
            ..PruneFlags::default()
        };
        let summary = run_locked(&root, &store, &flags, flags.max_age, false, None).unwrap();
        assert_eq!(summary.object_entries_total, 2);
        assert_eq!(summary.object_entries_reachable, 1);
        assert_eq!(summary.object_entries_orphaned.len(), 1);
        assert_eq!(summary.object_entries_orphaned[0], aged_obj);
        assert!(
            recent_obj.exists(),
            "brand-new unreferenced object must be retained under --max-age 30d"
        );
        assert!(
            !aged_obj.exists(),
            "aged unreferenced object must be pruned under --max-age 30d"
        );
    }

    #[test]
    fn cache_prune_apply_sweeps_abandoned_object_staging_and_clean_retirements_and_defers_registry_write()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(dir.path());
        let store = V2Store::from_lpm_root(&root);
        let objects_root = store.paths().objects_root();
        std::fs::create_dir_all(&objects_root).unwrap();

        let deleted_project = dir.path().join("deleted-project");
        let mut reg = known_projects::Registry::new();
        reg.projects.push(known_projects::Entry {
            path: deleted_project,
            last_seen: Timestamp::now(),
        });
        known_projects::write(&root.known_projects(), &reg).unwrap();
        let before_registry = std::fs::read_to_string(root.known_projects()).unwrap();

        let flags = PruneFlags {
            apply: true,
            ..PruneFlags::default()
        };
        let discovery = discover_prune_inputs(&root, &[&store], &flags, false).unwrap();
        assert_eq!(discovery.registry_entries_dropped, 1);
        assert_eq!(discovery.missing_projects.len(), 1);
        assert_eq!(
            std::fs::read_to_string(root.known_projects()).unwrap(),
            before_registry,
            "discover_prune_inputs must not rewrite known-projects.json before apply_plan frees space"
        );

        let aged_tmp = objects_root.join("sha512-abandoned.tmp.0123456789abcdef");
        std::fs::create_dir_all(&aged_tmp).unwrap();
        std::fs::write(aged_tmp.join("half.js"), b"partial").unwrap();
        let old_time = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        std::fs::OpenOptions::new()
            .write(true)
            .open(aged_tmp.join("half.js"))
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        #[cfg(unix)]
        {
            std::fs::File::open(&aged_tmp)
                .unwrap()
                .set_modified(old_time)
                .unwrap();
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(0x02000000)
                .open(&aged_tmp)
                .unwrap()
                .set_modified(old_time)
                .unwrap();
        }
        let leftover_clean = root.store_root().join(".tmp.clean.12345.fedcba9876543210");
        std::fs::create_dir_all(&leftover_clean).unwrap();
        std::fs::write(leftover_clean.join("leftover.bin"), b"leftover").unwrap();

        let summary = run_locked(&root, &store, &flags, None, false, None).unwrap();
        assert!(summary.applied);
        assert!(summary.bytes_freed_or_eligible > 0);
        assert!(!aged_tmp.exists(), "aged objects/*.tmp.* must be swept");
        assert!(
            !leftover_clean.exists(),
            "leftover .tmp.clean.* dir must be swept"
        );
        let after_registry = known_projects::load(&root.known_projects());
        assert!(
            after_registry.projects.is_empty(),
            "known-projects.json must be rewritten after apply_plan completes"
        );
    }

    #[test]
    #[cfg(unix)]
    fn json_paths_preserve_lossy_non_utf8_path_rendering_without_owned_path_vectors() {
        use std::os::unix::ffi::OsStringExt;

        let paths = vec![PathBuf::from(std::ffi::OsString::from_vec(vec![
            b'b', b'a', b'd', 0xff,
        ]))];

        let value = serde_json::to_value(JsonPaths(&paths)).unwrap();

        assert_eq!(value, serde_json::json!(["bad�"]));
    }
}
