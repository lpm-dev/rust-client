use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use lpm_common::LpmError;

struct CachedProjectionContent {
    revision: u64,
    libc_generation: u64,
    version_ok: bool,
    has_dep_node_engines: bool,
    content: Option<Arc<String>>,
}

struct PendingConflictNotice {
    json_output: bool,
    is_warn: bool,
    hunk_count: usize,
    lockfile: String,
    message: String,
}

pub(crate) type WorkspacePublishTimeMap =
    std::collections::HashMap<(String, String, String, String), String>;

struct DroppedExistingSummary {
    importers: BTreeSet<String>,
    relabel: bool,
    holds_unrecordable: bool,
    sync_noop_flags: (bool, bool),
}

pub(super) struct WorkspaceLockfileCoordinator {
    root: PathBuf,
    initial_lockfile_fingerprint: Mutex<Option<crate::manifest_tx::PathFingerprint>>,
    /// Canonical target of root `lpm.lock` if it was a symlink at coordinator
    /// construction, preserved through member-lockfile cleanup even after an
    /// atomic write replaces the symlink with a regular file.
    initial_root_symlink_target: Option<PathBuf>,
    repaired_conflict: bool,
    pending_conflict_notice: Mutex<Option<PendingConflictNotice>>,
    existing: RwLock<Option<lpm_lockfile::ValidatedLockfile>>,
    dropped_existing_summary: Mutex<Option<DroppedExistingSummary>>,
    migrated_staging: Option<lpm_lockfile::ValidatedLockfile>,
    migrated_direct_pins: Option<Arc<lpm_migrate::DirectImporterPins>>,
    /// The union as the root lockfile held it, before members' own older
    /// lockfiles joined `existing` at their versions. A migration projects
    /// the root's importers from it, so a member's older lockfile that a
    /// fresh resolution replaces doesn't take their rows down to its schema.
    union_before_legacy_importers: Option<lpm_lockfile::ValidatedLockfile>,
    migration_pending: bool,
    exact_graph_migration_pending: bool,
    /// Whether the root lockfile is one `lpm migrate` wrote, whose recorded
    /// integrities every member's install must be checked against before a
    /// new lockfile replaces it.
    migrated_lockfile: bool,
    suppress_migration_summary: std::sync::atomic::AtomicBool,
    pub(super) locked_integrities: Option<Arc<super::LockedIntegrities>>,
    recorded_locked_integrities:
        std::sync::OnceLock<Result<Option<Arc<super::LockedIntegrities>>, String>>,
    valid_importers: BTreeSet<String>,
    conflict_omitted_importers: BTreeSet<String>,
    conflict_diverged_importers: BTreeSet<String>,
    existing_projection_metadata: Mutex<BTreeMap<String, Arc<lpm_lockfile::Lockfile>>>,
    projection_content: Mutex<BTreeMap<String, CachedProjectionContent>>,
    staged: Mutex<BTreeMap<String, Arc<lpm_lockfile::Lockfile>>>,
    non_persisting_importers: Mutex<BTreeSet<String>>,
    /// Workspace-root patch selectors that matched at least one installed package
    /// in any importer during this workspace install.
    matched_root_patches: Mutex<BTreeSet<String>>,
    /// Per-importer map of patch keys inherited from the workspace root (so
    /// their file paths resolve relative to `self.root` instead of the member).
    inherited_root_patch_keys: Mutex<BTreeMap<String, BTreeSet<String>>>,
    /// An install in this transaction runs with a frozen lockfile, so a
    /// commit that stages nothing doesn't rewrite it to drop URLs it no
    /// longer keeps.
    frozen: std::sync::atomic::AtomicBool,
    fixed_point_verified: std::sync::atomic::AtomicBool,
    committed_sync_noop_flags: Mutex<Option<(bool, bool)>>,
    /// Whether `Auto` freezes installs in this transaction in CI, decided
    /// on first use (see [`active_workspace_freezes_auto`]).
    auto_frozen: std::sync::OnceLock<bool>,
    existing_publish_times: std::sync::OnceLock<Arc<WorkspacePublishTimeMap>>,
    #[cfg(test)]
    projection_materializations: AtomicUsize,
}

fn merged_string_map<'a>(
    root: Option<impl Iterator<Item = (&'a String, &'a String)>>,
    member: Option<impl Iterator<Item = (&'a String, &'a String)>>,
) -> BTreeMap<&'a str, &'a str> {
    let mut merged = BTreeMap::new();
    if let Some(iter) = root {
        for (k, v) in iter {
            merged.insert(k.as_str(), v.as_str());
        }
    }
    if let Some(iter) = member {
        for (k, v) in iter {
            merged.insert(k.as_str(), v.as_str());
        }
    }
    merged
}

fn canonical_resolution_mode_for_snapshot(raw: Option<&str>) -> Option<&'static str> {
    let mode = raw.and_then(|value| lpm_resolver::ResolutionMode::parse_str(value).ok())?;
    (mode != lpm_resolver::ResolutionMode::Highest).then(|| mode.as_str())
}

fn importer_side_prefers_theirs(
    workspace_root: &Path,
    root_pkg: Option<&lpm_workspace::PackageJson>,
    importer: &str,
    ours: &lpm_lockfile::ImporterSnapshot,
    theirs: &lpm_lockfile::ImporterSnapshot,
) -> bool {
    let is_root = importer == ".";
    let member_pkg;
    let pkg = if is_root {
        match root_pkg {
            Some(pkg) => pkg,
            None => return false,
        }
    } else {
        let Ok(loaded) =
            lpm_workspace::read_package_json(&workspace_root.join(importer).join("package.json"))
        else {
            return false;
        };
        member_pkg = loaded;
        &member_pkg
    };
    let inherited_root = (!is_root).then_some(root_pkg).flatten();
    let expected_lpm_overrides = merged_string_map(
        inherited_root
            .and_then(|r| r.lpm.as_ref())
            .map(|lpm| lpm.overrides.iter()),
        pkg.lpm.as_ref().map(|lpm| lpm.overrides.iter()),
    );
    let expected_overrides = merged_string_map(
        inherited_root.map(|r| r.overrides.iter()),
        Some(pkg.overrides.iter()),
    );
    let expected_resolutions = merged_string_map(
        inherited_root.map(|r| r.resolutions.iter()),
        Some(pkg.resolutions.iter()),
    );
    let mut expected_pnpm_overrides: BTreeMap<&str, &str> = BTreeMap::new();
    if let Some(overrides) = inherited_root
        .and_then(|r| r.pnpm.as_ref())
        .and_then(|pnpm| pnpm.overrides.as_object())
    {
        for (k, v) in overrides {
            if let Some(s) = v.as_str() {
                expected_pnpm_overrides.insert(k.as_str(), s);
            }
        }
    }
    if let Some(overrides) = pkg
        .pnpm
        .as_ref()
        .and_then(|pnpm| pnpm.overrides.as_object())
    {
        for (k, v) in overrides {
            if let Some(s) = v.as_str() {
                expected_pnpm_overrides.insert(k.as_str(), s);
            }
        }
    }
    let expected_resolution_mode = canonical_resolution_mode_for_snapshot(
        pkg.lpm
            .as_ref()
            .and_then(|lpm| lpm.resolution_mode.as_ref())
            .and_then(|v| v.as_str())
            .or_else(|| {
                inherited_root
                    .and_then(|r| r.lpm.as_ref())
                    .and_then(|lpm| lpm.resolution_mode.as_ref())
                    .and_then(|v| v.as_str())
            }),
    );

    let deps_and_policy_match = |snap: &lpm_lockfile::ImporterSnapshot| {
        let deps_ok = snap.dependencies.len() == pkg.dependencies.len()
            && snap
                .dependencies
                .iter()
                .all(|(k, v)| pkg.dependencies.get(k) == Some(v))
            && snap.dev_dependencies.len() == pkg.dev_dependencies.len()
            && snap
                .dev_dependencies
                .iter()
                .all(|(k, v)| pkg.dev_dependencies.get(k) == Some(v))
            && snap.optional_dependencies.len() == pkg.optional_dependencies.len()
            && snap
                .optional_dependencies
                .iter()
                .all(|(k, v)| pkg.optional_dependencies.get(k) == Some(v))
            && snap.peer_dependencies.len() == pkg.peer_dependencies.len()
            && snap
                .peer_dependencies
                .iter()
                .all(|(k, v)| pkg.peer_dependencies.get(k) == Some(v));
        if !deps_ok {
            return false;
        }
        let lpm_overrides_ok = snap.lpm_overrides.len() == expected_lpm_overrides.len()
            && snap
                .lpm_overrides
                .iter()
                .all(|(k, v)| expected_lpm_overrides.get(k.as_str()) == Some(&v.as_str()));
        let overrides_ok = snap.overrides.len() == expected_overrides.len()
            && snap
                .overrides
                .iter()
                .all(|(k, v)| expected_overrides.get(k.as_str()) == Some(&v.as_str()));
        let resolutions_ok = snap.resolutions.len() == expected_resolutions.len()
            && snap
                .resolutions
                .iter()
                .all(|(k, v)| expected_resolutions.get(k.as_str()) == Some(&v.as_str()));
        let pnpm_overrides_ok = snap.pnpm_overrides.len() == expected_pnpm_overrides.len()
            && snap
                .pnpm_overrides
                .iter()
                .all(|(k, v)| expected_pnpm_overrides.get(k.as_str()) == Some(&v.as_str()));
        let resolution_mode_ok = match expected_resolution_mode {
            Some(mode) => snap.resolution_mode.as_deref() == Some(mode),
            None => true,
        };
        lpm_overrides_ok
            && overrides_ok
            && resolutions_ok
            && pnpm_overrides_ok
            && resolution_mode_ok
    };
    deps_and_policy_match(theirs) && !deps_and_policy_match(ours)
}

fn locked_pkg_platform_compatible(lp: &lpm_lockfile::LockedPackage) -> bool {
    if lp.os.is_empty() && lp.cpu.is_empty() && lp.libc.is_empty() {
        return true;
    }
    lpm_resolver::is_platform_compatible_values(
        lp.os.iter().map(String::as_str),
        lp.cpu.iter().map(String::as_str),
        lp.libc.iter().map(String::as_str),
    )
}

impl WorkspaceLockfileCoordinator {
    pub(super) fn new(
        root: &Path,
        legacy_importers: &[(String, PathBuf)],
    ) -> Result<Self, LpmError> {
        Self::new_with_conflict_repair(root, legacy_importers, false, false)
    }

    pub(super) fn new_with_conflict_repair(
        root: &Path,
        legacy_importers: &[(String, PathBuf)],
        allow_conflict_repair: bool,
        json_output: bool,
    ) -> Result<Self, LpmError> {
        Self::new_with_conflict_repair_and_guard(
            root,
            legacy_importers,
            allow_conflict_repair,
            json_output,
            None,
        )
    }

    pub(super) fn new_with_conflict_repair_and_guard(
        root: &Path,
        legacy_importers: &[(String, PathBuf)],
        allow_conflict_repair: bool,
        json_output: bool,
        initial_lockfile_fingerprint: Option<crate::manifest_tx::PathFingerprint>,
    ) -> Result<Self, LpmError> {
        let path = root.join(lpm_lockfile::LOCKFILE_NAME);
        let initial_root_symlink_target = std::fs::symlink_metadata(&path)
            .ok()
            .filter(lpm_common::is_symlink_or_junction)
            .and_then(|_| std::fs::canonicalize(&path).ok());
        let mut repaired_conflict = false;
        let mut pending_conflict_notice: Option<PendingConflictNotice> = None;
        let mut conflict_omitted_importers = BTreeSet::new();
        let mut conflict_diverged_importers = BTreeSet::new();
        let root_lockfile = if path.exists() {
            match lpm_lockfile::ValidatedLockfile::read_fast(&path) {
                Ok(lockfile) => Some(lockfile),
                Err(error) => {
                    let raw_text = lpm_lockfile::read_conflicted_lockfile_text(&path).ok();
                    if let Some(raw) = raw_text.as_deref()
                        && lpm_lockfile::has_git_conflict_markers(raw)
                    {
                        if !allow_conflict_repair {
                            return Err(LpmError::Lockfile(format!(
                                "Frozen lockfile error: {} contains unresolved git merge conflict markers. Run `lpm install` locally to repair and re-resolve lpm.lock, then commit the result.",
                                path.display()
                            )));
                        }
                        let root_pkg =
                            lpm_workspace::read_package_json(&root.join("package.json")).ok();
                        let repaired = lpm_lockfile::repair_conflicted_lockfile_with_selector(
                            raw,
                            |importer, ours_snap, theirs_snap| {
                                importer_side_prefers_theirs(
                                    root,
                                    root_pkg.as_ref(),
                                    importer,
                                    ours_snap,
                                    theirs_snap,
                                )
                            },
                        )
                        .map_err(|repair_err| {
                            if lpm_lockfile::is_fatal_conflict_repair_error(&repair_err) {
                                LpmError::Lockfile(format!(
                                    "failed to repair git merge conflicts in {}: {repair_err}",
                                    path.display()
                                ))
                            } else {
                                LpmError::Lockfile(format!(
                                    "failed to repair git merge conflicts in {}: {repair_err}\n  hint: run `git checkout --ours lpm.lock && lpm install` (or `--theirs`) to regenerate a clean lockfile",
                                    path.display()
                                ))
                            }
                        })?;
                        repaired_conflict = true;
                        conflict_omitted_importers
                            .extend(repaired.omitted_importers.iter().cloned());
                        conflict_diverged_importers
                            .extend(repaired.conflicted_importers.iter().cloned());
                        let (is_warn, message) = if let Some(note) = &repaired.dropped_side_note {
                            let side_prefix = if repaired.parsed_sides >= 2 {
                                "repaired"
                            } else {
                                "repaired from one surviving side"
                            };
                            if repaired.omitted_importers.is_empty() {
                                (
                                    true,
                                    format!(
                                        "Detected {} git merge conflict hunk(s) in {}; {side_prefix} ({note}) and re-resolving.",
                                        repaired.hunk_count,
                                        path.display()
                                    ),
                                )
                            } else {
                                (
                                    true,
                                    format!(
                                        "Detected {} git merge conflict hunk(s) in {}; {side_prefix} ({note}) and re-resolving omitted importer(s): {}.",
                                        repaired.hunk_count,
                                        path.display(),
                                        repaired.omitted_importers.join(", ")
                                    ),
                                )
                            }
                        } else if !repaired.omitted_importers.is_empty() {
                            (
                                true,
                                format!(
                                    "Detected {} git merge conflict hunk(s) in {}; repaired surviving importers and re-resolving damaged importer(s): {}.",
                                    repaired.hunk_count,
                                    path.display(),
                                    repaired.omitted_importers.join(", ")
                                ),
                            )
                        } else {
                            (
                                false,
                                format!(
                                    "Detected {} git merge conflict hunk(s) in {}; repairing from both sides and re-resolving.",
                                    repaired.hunk_count,
                                    path.display()
                                ),
                            )
                        };
                        pending_conflict_notice = Some(PendingConflictNotice {
                            json_output,
                            is_warn,
                            hunk_count: repaired.hunk_count,
                            lockfile: path.display().to_string(),
                            message,
                        });
                        Some(repaired.merged_lockfile)
                    } else if allow_conflict_repair
                        && let Some(raw) = raw_text.as_deref()
                        && let Some(repaired) = lpm_lockfile::repair_clean_merged_lockfile(raw)
                            .map_err(|repair_err| {
                                LpmError::Lockfile(format!(
                                    "failed to read workspace lockfile {}: {repair_err}",
                                    path.display()
                                ))
                            })?
                    {
                        repaired_conflict = true;
                        conflict_omitted_importers
                            .extend(repaired.omitted_importers.iter().cloned());
                        let (is_warn, message) = if !repaired.omitted_importers.is_empty() {
                            (
                                true,
                                format!(
                                    "Detected post-merge lockfile inconsistencies in {}; repaired surviving importers and re-resolving damaged importer(s): {}.",
                                    path.display(),
                                    repaired.omitted_importers.join(", ")
                                ),
                            )
                        } else {
                            (
                                false,
                                format!(
                                    "Detected cross-version or post-merge references in {}; normalized workspace lockfile.",
                                    path.display()
                                ),
                            )
                        };
                        pending_conflict_notice = Some(PendingConflictNotice {
                            json_output,
                            is_warn,
                            hunk_count: repaired.hunk_count,
                            lockfile: path.display().to_string(),
                            message,
                        });
                        Some(repaired.merged_lockfile)
                    } else if matches!(
                        error,
                        lpm_lockfile::LockfileError::UnsupportedVersion { .. }
                    ) {
                        return Err(super::validation::unreadable_lockfile_error(&path, &error));
                    } else {
                        return Err(LpmError::Lockfile(format!(
                            "failed to read workspace lockfile {}: {error}",
                            path.display()
                        )));
                    }
                }
            }
        } else {
            None
        };
        let migrated_lockfile = root_lockfile.as_ref().is_some_and(|lockfile| {
            lockfile.as_lockfile().metadata.resolved_with.as_deref()
                == Some(lpm_migrate::MIGRATED_LOCKFILE_RESOLVER)
        });
        let migrated_staging = if migrated_lockfile {
            root_lockfile.clone()
        } else {
            None
        };
        let migrated_direct_pins = migrated_lockfile
            .then(|| lpm_migrate::read_migrate_pins(root))
            .flatten()
            .map(Arc::new);
        // Keep migrated lockfile rows eagerly (needed up front for workspace
        // migration checks); build recorded pins lazily only on replay miss.
        let locked_integrities = if migrated_lockfile {
            root_lockfile
                .as_ref()
                .map(|lockfile| super::LockedIntegrities::recorded(lockfile.as_lockfile()))
                .transpose()?
                .flatten()
        } else {
            None
        };
        let exact_graph_migration_pending = root_lockfile.as_ref().is_some_and(|lockfile| {
            lockfile.as_lockfile().metadata.lockfile_version
                < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
        });
        let mut migration_pending = repaired_conflict
            || root_lockfile.as_ref().is_some_and(|lockfile| {
                let lockfile = lockfile.as_lockfile();
                lockfile.metadata.lockfile_version
                    < lpm_lockfile::LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS
                    || lockfile.metadata.lockfile_version
                        < lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
                    || lockfile.metadata.lockfile_version
                        < lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
                        && lockfile
                            .packages
                            .iter()
                            .chain(lockfile.workspace_packages.values())
                            .any(|package| !package.peers.is_empty())
            });
        let resolver_of = |lockfile: &lpm_lockfile::ValidatedLockfile| {
            lockfile
                .as_lockfile()
                .metadata
                .resolved_with
                .clone()
                .unwrap_or_else(|| lpm_lockfile::DEFAULT_RESOLVED_WITH.to_string())
        };
        let mut union = match root_lockfile {
            // A project's own lockfile that a new workspace inherits holds its
            // rows as a standalone project does; the union takes them in as
            // the root importer's projection. A lockfile that absorbing leaves
            // as it is already has the union's layout.
            Some(lockfile)
                if lockfile.as_lockfile().metadata.lockfile_version
                    >= lpm_lockfile::LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES
                    && !lockfile.as_lockfile().has_workspace_projections() =>
            {
                let mut layout =
                    lpm_lockfile::ValidatedLockfile::new_with_resolver(&resolver_of(&lockfile));
                layout
                    .absorb_importer(".", lockfile.clone())
                    .map_err(lockfile_error)?;
                if layout.as_lockfile() == lockfile.as_lockfile() {
                    lockfile
                } else {
                    migration_pending = true;
                    let mut standalone = lockfile;
                    standalone.upgrade_version().map_err(lockfile_error)?;
                    let mut union = lpm_lockfile::ValidatedLockfile::new_with_resolver(
                        &resolver_of(&standalone),
                    );
                    union
                        .absorb_importer(".", standalone)
                        .map_err(lockfile_error)?;
                    union
                }
            }
            Some(lockfile)
                if lockfile.as_lockfile().metadata.lockfile_version
                    >= lpm_lockfile::LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS =>
            {
                lockfile
            }
            // Older layouts migrate through fresh projections.
            Some(lockfile) => {
                let mut union =
                    lpm_lockfile::ValidatedLockfile::new_with_resolver(&resolver_of(&lockfile));
                union
                    .absorb_importer(".", lockfile)
                    .map_err(lockfile_error)?;
                union
            }
            None => lpm_lockfile::ValidatedLockfile::new(),
        };
        let mut union_before_legacy_importers: Option<lpm_lockfile::ValidatedLockfile> = None;
        for (importer, importer_root) in legacy_importers {
            if union.as_lockfile().importers.contains_key(importer) {
                continue;
            }
            let importer_path = importer_root.join(lpm_lockfile::LOCKFILE_NAME);
            if !importer_path.exists() {
                continue;
            }
            let mut lockfile =
                lpm_lockfile::ValidatedLockfile::read_fast(&importer_path).map_err(|error| {
                    LpmError::Lockfile(format!(
                        "failed to read importer lockfile {}: {error}",
                        importer_path.display()
                    ))
                })?;
            union_before_legacy_importers.get_or_insert_with(|| union.clone());
            // The union takes the older of the two versions, so a member's
            // own lockfile moves to the newest its rows allow first.
            lockfile.upgrade_version().map_err(lockfile_error)?;
            union
                .absorb_importer(importer, lockfile)
                .map_err(lockfile_error)?;
            migration_pending = true;
        }
        let existing = (!union.as_lockfile().importers.is_empty()).then_some(union);
        let mut fixed_point_already_verified = false;
        if !migration_pending && let Some(existing_union) = existing.as_ref() {
            if lpm_lockfile::verify_frozen_fixed_point_for_layout(
                existing_union.as_lockfile(),
                Some(true),
            )
            .is_err()
            {
                migration_pending = true;
            } else {
                fixed_point_already_verified = true;
            }
        }
        let mut valid_importers = BTreeSet::from([".".to_string()]);
        valid_importers.extend(
            legacy_importers
                .iter()
                .map(|(importer, _)| importer.clone()),
        );
        Ok(Self {
            root: root.to_path_buf(),
            initial_lockfile_fingerprint: Mutex::new(initial_lockfile_fingerprint),
            initial_root_symlink_target,
            repaired_conflict,
            pending_conflict_notice: Mutex::new(pending_conflict_notice),
            existing: RwLock::new(existing),
            dropped_existing_summary: Mutex::new(None),
            migrated_staging,
            migrated_direct_pins,
            union_before_legacy_importers,
            migration_pending,
            exact_graph_migration_pending,
            migrated_lockfile,
            suppress_migration_summary: std::sync::atomic::AtomicBool::new(json_output),
            locked_integrities,
            recorded_locked_integrities: std::sync::OnceLock::new(),
            valid_importers,
            conflict_omitted_importers,
            conflict_diverged_importers,
            existing_projection_metadata: Mutex::new(BTreeMap::new()),
            projection_content: Mutex::new(BTreeMap::new()),
            staged: Mutex::new(BTreeMap::new()),
            non_persisting_importers: Mutex::new(BTreeSet::new()),
            matched_root_patches: Mutex::new(BTreeSet::new()),
            inherited_root_patch_keys: Mutex::new(BTreeMap::new()),
            frozen: std::sync::atomic::AtomicBool::new(false),
            fixed_point_verified: std::sync::atomic::AtomicBool::new(fixed_point_already_verified),
            committed_sync_noop_flags: Mutex::new(None),
            auto_frozen: std::sync::OnceLock::new(),
            existing_publish_times: std::sync::OnceLock::new(),
            #[cfg(test)]
            projection_materializations: AtomicUsize::new(0),
        })
    }

    fn existing_read(
        &self,
    ) -> std::sync::RwLockReadGuard<'_, Option<lpm_lockfile::ValidatedLockfile>> {
        self.existing
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drop the parsed existing workspace lockfile and cached projection
    /// metadata once planning has finished on a read-only warm replay (before
    /// `link_await`), preserving only the small metadata summary needed by
    /// `commit()`.
    pub(super) fn drop_existing_for_warm_replay(&self, capture: bool) -> bool {
        if capture || self.migration_pending || self.exact_graph_migration_pending {
            return false;
        }
        let staged_empty = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty();
        if !staged_empty {
            return false;
        }
        let mut existing_guard = self
            .existing
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(existing) = existing_guard.as_ref() else {
            return false;
        };
        let lockfile = existing.as_lockfile();
        let relabel = lockfile.upgradable_version() > lockfile.metadata.lockfile_version;
        let holds_unrecordable = holds_unrecordable_tarball_hint(lockfile);
        let has_obsolete_importers = lockfile
            .importers
            .keys()
            .any(|importer| !self.valid_importers.contains(importer));
        if relabel || holds_unrecordable || has_obsolete_importers {
            return false;
        }
        let summary = DroppedExistingSummary {
            importers: lockfile.importers.keys().cloned().collect(),
            relabel,
            holds_unrecordable,
            sync_noop_flags: lockfile_sync_noop_flags(lockfile),
        };
        *self
            .dropped_existing_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(summary);
        self.existing_projection_metadata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.projection_content
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        *existing_guard = None;
        true
    }

    fn existing_publish_times(&self) -> Arc<WorkspacePublishTimeMap> {
        Arc::clone(self.existing_publish_times.get_or_init(|| {
            let mut map = WorkspacePublishTimeMap::new();
            let existing_guard = self.existing_read();
            if let Some(existing) = existing_guard.as_ref() {
                let lockfile = existing.as_lockfile();
                for pkg in lockfile
                    .packages
                    .iter()
                    .chain(lockfile.workspace_packages.values())
                {
                    if let Some(published_at) = pkg.registry_published_at.as_deref()
                        && let Some((name, version, source, integrity)) =
                            super::lockfile::publish_time_identity(pkg)
                    {
                        map.entry((
                            name.to_string(),
                            version.to_string(),
                            source.to_string(),
                            integrity.to_string(),
                        ))
                        .or_insert_with(|| published_at.to_string());
                    }
                }
            }
            Arc::new(map)
        }))
    }

    pub(super) fn sync_noop_lockfile_flags(&self) -> Option<(bool, bool)> {
        if let Some(flags) = *self
            .committed_sync_noop_flags
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Some(flags);
        }
        if let Some(summary) = self
            .dropped_existing_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            return Some(summary.sync_noop_flags);
        }
        self.existing_read()
            .as_ref()
            .map(|existing| lockfile_sync_noop_flags(existing.as_lockfile()))
    }

    /// Refuse a partial replacement before any member runs its install scripts.
    /// Commit checks what was actually staged, even after this check succeeds.
    pub(super) fn validate_migration_targets<'a>(
        &self,
        targets: impl Iterator<Item = &'a str>,
    ) -> Result<(), LpmError> {
        if !self.migrated_lockfile {
            return Ok(());
        }
        let selected: std::collections::HashSet<_> = targets.collect();
        self.validate_migration_coverage(|importer| selected.contains(importer))
    }

    pub(super) fn validate_conflict_targets<'a>(
        &self,
        targets: impl Iterator<Item = &'a str>,
    ) -> Result<(), LpmError> {
        if self.conflict_omitted_importers.is_empty() && self.conflict_diverged_importers.is_empty()
        {
            return Ok(());
        }
        let selected: std::collections::HashSet<&str> = targets.collect();
        let unresolved: Vec<&str> = self
            .conflict_omitted_importers
            .iter()
            .chain(self.conflict_diverged_importers.iter())
            .filter(|importer| {
                self.valid_importers.contains(*importer) && !selected.contains(importer.as_str())
            })
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !unresolved.is_empty() {
            return Err(LpmError::Lockfile(format!(
                "git merge conflicts in {} affect workspace importer(s) [{}] that were not covered by this targeted install; run `lpm install` from the workspace root to repair and re-resolve them without dropping pins.",
                self.root.join(lpm_lockfile::LOCKFILE_NAME).display(),
                unresolved.join(", ")
            )));
        }
        Ok(())
    }

    pub(super) fn emit_pending_conflict_notice(&self) {
        let Some(notice) = self
            .pending_conflict_notice
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return;
        };
        if notice.json_output {
            super::report_capture::push_structured_warning(serde_json::json!({
                "code": "lockfile_conflict_repaired",
                "hunk_count": notice.hunk_count,
                "lockfile": notice.lockfile,
                "message": notice.message,
            }));
        } else if notice.is_warn {
            crate::output::warn(&notice.message);
        } else {
            crate::output::info(&notice.message);
        }
    }

    fn validate_migration_coverage(&self, covered: impl Fn(&str) -> bool) -> Result<(), LpmError> {
        if self.migrated_lockfile
            && let Some(importer) = self
                .valid_importers
                .iter()
                .find(|importer| !covered(importer))
        {
            return Err(LpmError::Lockfile(format!(
                "{} was written by `lpm migrate`, and this install doesn't cover workspace \
                 importer {importer:?}, so replacing the lockfile now would drop the integrities \
                 recorded for it before it's checked. Run `lpm install --recursive` from the \
                 workspace root. No lockfile changes were committed.",
                self.root.join(lpm_lockfile::LOCKFILE_NAME).display()
            )));
        }
        Ok(())
    }

    pub(super) fn existing_lockfile(&self) -> Option<Arc<lpm_lockfile::Lockfile>> {
        self.existing_read()
            .as_ref()
            .map(lpm_lockfile::ValidatedLockfile::as_arc)
    }

    pub(super) fn is_multi_importer(&self) -> bool {
        self.valid_importers.len() > 1
            || self
                .existing_read()
                .as_ref()
                .is_some_and(|existing| existing.as_lockfile().importers.len() > 1)
            || self
                .dropped_existing_summary
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|summary| summary.importers.len() > 1)
    }

    pub(super) fn projection_shared(
        &self,
        importer: &str,
    ) -> Result<Arc<lpm_lockfile::Lockfile>, lpm_lockfile::LockfileError> {
        if let Some(lockfile) = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(importer)
        {
            return Ok(Arc::clone(lockfile));
        }
        let existing_guard = self.existing_read();
        let existing = existing_guard.as_ref().ok_or_else(|| {
            lpm_lockfile::LockfileError::NotFound("workspace lockfile does not exist".to_string())
        })?;
        #[cfg(test)]
        self.projection_materializations
            .fetch_add(1, Ordering::Relaxed);
        existing.project_importer(importer).map(Arc::new)
    }

    pub(super) fn projection(
        &self,
        importer: &str,
    ) -> Result<lpm_lockfile::Lockfile, lpm_lockfile::LockfileError> {
        if let Some(lockfile) = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(importer)
        {
            return Ok(lockfile.as_ref().clone());
        }
        let existing_guard = self.existing_read();
        let existing = existing_guard.as_ref().ok_or_else(|| {
            lpm_lockfile::LockfileError::NotFound("workspace lockfile does not exist".to_string())
        })?;
        #[cfg(test)]
        self.projection_materializations
            .fetch_add(1, Ordering::Relaxed);
        existing.project_importer(importer)
    }

    fn projection_content(
        &self,
        importer: &str,
    ) -> Result<Arc<String>, lpm_lockfile::LockfileError> {
        loop {
            let libc_generation = lpm_lockfile::libc_verification_generation();
            let revision = {
                let cache = self
                    .projection_content
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(entry) = cache.get(importer) {
                    if entry.libc_generation == libc_generation
                        && let Some(content) = &entry.content
                    {
                        return Ok(Arc::clone(content));
                    }
                    entry.revision
                } else {
                    0
                }
            };

            let staged = self
                .staged
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(importer)
                .map(Arc::clone);
            let (content, version_ok, has_dep_node_engines) = if let Some(lockfile) = staged {
                let v_ok = lockfile.metadata.lockfile_version
                    >= lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES;
                let has_engines = v_ok
                    && lockfile
                        .packages
                        .iter()
                        .any(|pkg| pkg.node_engine.is_some());
                let mut toml = lockfile.to_toml()?;
                if toml.capacity() > toml.len() + (toml.len() / 4).max(4096) {
                    toml.shrink_to_fit();
                }
                (Arc::new(toml), v_ok, has_engines)
            } else {
                let existing_guard = self.existing_read();
                let existing = existing_guard.as_ref().ok_or_else(|| {
                    lpm_lockfile::LockfileError::NotFound(
                        "workspace lockfile does not exist".to_string(),
                    )
                })?;
                #[cfg(test)]
                self.projection_materializations
                    .fetch_add(1, Ordering::Relaxed);
                let v_ok = existing.as_lockfile().metadata.lockfile_version
                    >= lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES;
                let has_engines = v_ok
                    && existing
                        .importer_packages(importer)
                        .is_ok_and(|pkgs| pkgs.iter().any(|pkg| pkg.node_engine.is_some()));
                let mut toml = existing.project_importer_to_toml(importer)?;
                if toml.capacity() > toml.len() + (toml.len() / 4).max(4096) {
                    toml.shrink_to_fit();
                }
                (Arc::new(toml), v_ok, has_engines)
            };

            let mut cache = self
                .projection_content
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current_revision = cache.get(importer).map_or(0, |entry| entry.revision);
            if current_revision == revision
                && lpm_lockfile::libc_verification_generation() == libc_generation
            {
                cache.insert(
                    importer.to_string(),
                    CachedProjectionContent {
                        revision,
                        libc_generation,
                        version_ok,
                        has_dep_node_engines,
                        content: Some(Arc::clone(&content)),
                    },
                );
                return Ok(content);
            }
            if current_revision == revision {
                return Ok(content);
            }
        }
    }

    pub(super) fn importer_package_count(&self, importer: &str) -> Option<usize> {
        let existing_guard = self.existing_read();
        let lockfile = existing_guard.as_ref()?.as_lockfile();
        if let Some(snapshot) = lockfile.importers.get(importer) {
            return Some(snapshot.locked_packages.len());
        }
        (importer == "." && lockfile.workspace_packages.is_empty())
            .then_some(lockfile.packages.len())
    }

    pub(super) fn importer_replay_weight(&self, importer: &str) -> Option<usize> {
        const FALLBACK_PKG_KIB: u64 = 64;
        let existing_guard = self.existing_read();
        let lockfile = existing_guard.as_ref()?.as_lockfile();
        if let Some(snapshot) = lockfile.importers.get(importer) {
            let mut total_kib = 0u64;
            for id in &snapshot.locked_packages {
                let Some(pkg) = lockfile.workspace_packages.get(id) else {
                    total_kib = total_kib.saturating_add(FALLBACK_PKG_KIB);
                    continue;
                };
                if !locked_pkg_platform_compatible(pkg) {
                    continue;
                }
                let kib = pkg
                    .unpacked_size
                    .map_or(FALLBACK_PKG_KIB, |bytes| bytes.get().div_ceil(1024).max(1));
                total_kib = total_kib.saturating_add(kib);
            }
            return Some(usize::try_from(total_kib).unwrap_or(usize::MAX));
        }
        (importer == "." && lockfile.workspace_packages.is_empty()).then(|| {
            let total_kib = lockfile
                .packages
                .iter()
                .filter(|pkg| locked_pkg_platform_compatible(pkg))
                .map(|pkg| {
                    pkg.unpacked_size
                        .map_or(FALLBACK_PKG_KIB, |bytes| bytes.get().div_ceil(1024).max(1))
                })
                .fold(0u64, u64::saturating_add);
            usize::try_from(total_kib).unwrap_or(usize::MAX)
        })
    }

    pub(super) fn unique_source_integrities_for_importers(
        &self,
        importers: Option<&std::collections::HashSet<String>>,
    ) -> Vec<String> {
        let existing_guard = self.existing_read();
        let Some(existing) = existing_guard.as_ref() else {
            return Vec::new();
        };
        let lockfile = existing.as_lockfile();
        let packages_iter: Vec<&lpm_lockfile::LockedPackage> =
            if lockfile.workspace_packages.is_empty() {
                lockfile.packages.iter().collect()
            } else if let Some(scoped) = importers {
                let mut seen_ids = std::collections::HashSet::new();
                let mut out = Vec::new();
                for importer in scoped {
                    if let Some(snapshot) = lockfile.importers.get(importer) {
                        for id in &snapshot.locked_packages {
                            if seen_ids.insert(id.as_str())
                                && let Some(pkg) = lockfile.workspace_packages.get(id)
                            {
                                out.push(pkg);
                            }
                        }
                    }
                }
                out
            } else {
                lockfile.workspace_packages.values().collect()
            };
        let mut seen = std::collections::HashSet::with_capacity(packages_iter.len());
        let mut result = Vec::with_capacity(packages_iter.len());
        for package in packages_iter {
            if !locked_pkg_platform_compatible(package) {
                continue;
            }
            if matches!(
                package.source_kind(),
                Some(Ok(
                    lpm_lockfile::Source::Directory { .. } | lpm_lockfile::Source::Link { .. }
                ))
            ) {
                continue;
            }
            if let Some(integrity) = package.integrity.as_deref()
                && !integrity.is_empty()
                && seen.insert(integrity)
            {
                result.push(integrity.to_owned());
            }
        }
        result
    }

    pub(super) fn probe_top_replay_candidates_present_in_store_v2(
        &self,
        store_paths: &lpm_store::v2::StoreV2Paths,
    ) -> bool {
        let existing_guard = self.existing_read();
        let Some(existing) = existing_guard.as_ref() else {
            return true;
        };
        let lockfile = existing.as_lockfile();
        let packages_iter: Box<dyn Iterator<Item = &lpm_lockfile::LockedPackage> + '_> =
            if lockfile.workspace_packages.is_empty() {
                Box::new(lockfile.packages.iter())
            } else {
                Box::new(lockfile.workspace_packages.values())
            };
        const TOP_PROBE_LIMIT: usize = 3;
        const SPREAD_PROBE_LIMIT: usize = 5;
        let mut top: [Option<&lpm_lockfile::LockedPackage>; TOP_PROBE_LIMIT] =
            [None; TOP_PROBE_LIMIT];
        let mut top_len = 0usize;
        let mut eligible: Vec<&lpm_lockfile::LockedPackage> = Vec::new();
        let mut saw_unprobed_registry = false;
        let candidate_order = |a: &lpm_lockfile::LockedPackage, b: &lpm_lockfile::LockedPackage| {
            let bucket = |lp: &lpm_lockfile::LockedPackage| {
                lp.unpacked_size
                    .map(std::num::NonZeroU64::get)
                    .filter(|&size| size >= super::resolve::LARGE_FETCH_SCHEDULE_BYTES)
                    .unwrap_or(0)
            };
            bucket(b)
                .cmp(&bucket(a))
                .then_with(|| b.dependencies.len().cmp(&a.dependencies.len()))
                .then_with(|| b.peers.len().cmp(&a.peers.len()))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.source.cmp(&b.source))
        };
        for lp in packages_iter {
            if !matches!(
                lp.source_kind(),
                None | Some(Ok(lpm_lockfile::Source::Registry { .. }))
            ) {
                continue;
            }
            if lp.optional && lp.node_engine.is_some() {
                continue;
            }
            if super::lockfile::platform_meta_from_lockfile(lp)
                .as_ref()
                .is_some_and(|platform| !lpm_resolver::is_platform_compatible(platform))
            {
                continue;
            }
            if !lp
                .integrity
                .as_deref()
                .is_some_and(|sri| sri.starts_with("sha512-"))
            {
                saw_unprobed_registry = true;
                continue;
            }
            eligible.push(lp);
            if top[..top_len].iter().flatten().any(|existing| {
                existing.name == lp.name
                    && existing.version == lp.version
                    && existing.source == lp.source
                    && existing.integrity == lp.integrity
            }) {
                continue;
            }
            if top_len < TOP_PROBE_LIMIT {
                top[top_len] = Some(lp);
                top_len += 1;
                top[..top_len].sort_by(|left, right| {
                    candidate_order(
                        left.expect("filled top slot"),
                        right.expect("filled top slot"),
                    )
                });
            } else if let Some(worst) = top[TOP_PROBE_LIMIT - 1]
                && candidate_order(lp, worst) == std::cmp::Ordering::Less
            {
                top[TOP_PROBE_LIMIT - 1] = Some(lp);
                top.sort_by(|left, right| {
                    candidate_order(
                        left.expect("filled top slot"),
                        right.expect("filled top slot"),
                    )
                });
            }
        }
        if top_len == 0 {
            return !saw_unprobed_registry;
        }
        let is_present = |lp: &lpm_lockfile::LockedPackage| {
            lp.integrity.as_deref().is_some_and(|sri| {
                store_paths.has_object_or_adopted_for_package(sri, &lp.name, &lp.version)
            })
        };
        if !top[..top_len].iter().flatten().all(|lp| is_present(lp)) {
            return false;
        }
        if eligible.len() > TOP_PROBE_LIMIT {
            let step = (eligible.len() / SPREAD_PROBE_LIMIT).max(1);
            for lp in eligible.iter().step_by(step).take(SPREAD_PROBE_LIMIT) {
                if !is_present(lp) {
                    return false;
                }
            }
        }
        true
    }

    pub(super) fn unique_replay_packages_for_prefetch(
        &self,
        client: &lpm_registry::RegistryClient,
        route_table: &lpm_registry::route::RouteTable,
        gate_stats: &super::GateStats,
        dependency_engine_policy: &crate::engine_check::DependencyEnginePolicy,
        scoped_importers: Option<&[&str]>,
    ) -> Vec<super::InstallPackage> {
        let existing_guard = self.existing_read();
        let Some(existing) = existing_guard.as_ref() else {
            return Vec::new();
        };
        let lockfile = existing.as_lockfile();
        let packages_iter = if lockfile.workspace_packages.is_empty() {
            lockfile.packages.iter().collect::<Vec<_>>()
        } else if let Some(importers) = scoped_importers {
            let mut seen_ids = std::collections::HashSet::new();
            let mut scoped = Vec::new();
            for importer in importers {
                if let Some(snapshot) = lockfile.importers.get(*importer) {
                    for id in &snapshot.locked_packages {
                        if seen_ids.insert(id.as_str())
                            && let Some(pkg) = lockfile.workspace_packages.get(id)
                        {
                            scoped.push(pkg);
                        }
                    }
                }
            }
            scoped
        } else {
            lockfile.workspace_packages.values().collect::<Vec<_>>()
        };
        let empty_root_links = std::collections::HashMap::new();
        let empty_deps = std::collections::HashMap::new();
        let mut seen = std::collections::HashSet::with_capacity(packages_iter.len());
        let mut result = Vec::with_capacity(packages_iter.len());
        for lp in packages_iter {
            if !matches!(
                lp.source_kind(),
                None | Some(Ok(lpm_lockfile::Source::Registry { .. }))
            ) {
                continue;
            }
            // Only prefetch entries already indexed by SHA-512; weaker hashes
            // must go through the importer's pin-upgrading fetch so they aren't
            // downloaded twice.
            if !lp
                .integrity
                .as_deref()
                .is_some_and(|sri| sri.starts_with("sha512-"))
            {
                continue;
            }
            if lp.optional && dependency_engine_policy.skips_optional_mismatches() {
                continue;
            }
            if !dependency_engine_policy
                .allows_dependency_materialization_on_runtime(lp.node_engine.as_deref())
            {
                continue;
            }
            let package = super::lockfile::locked_package_to_install_package(
                lp,
                lockfile.metadata.lockfile_version,
                &empty_root_links,
                &empty_deps,
                &[],
                super::lockfile::RegistrySourceContext::new(route_table, client),
                gate_stats,
            );
            if package.tarball_url.as_deref().is_none_or(str::is_empty)
                || !super::package_platform_compatible(&package)
            {
                continue;
            }
            if seen.insert(super::install_pkg_key(&package)) {
                result.push(package);
            }
        }
        super::resolve::prioritize_fetch_schedule(&mut result);
        result
    }

    /// Precompute one primary [`lpm_store::v2::FusedLinkSpec`] per unique
    /// `source_sri` across locked workspace importers so the workspace replay
    /// prefetch can extract scriptless Source-policy tarballs straight into
    /// `links/<graph-key>/` and pre-warm `graph_key_cache` for every member.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fused_link_specs_for_prefetch(
        &self,
        client: &lpm_registry::RegistryClient,
        route_table: &lpm_registry::route::RouteTable,
        store: &lpm_store::PackageStore,
        gate_stats: &super::GateStats,
        dependency_engine_policy: &crate::engine_check::DependencyEnginePolicy,
        store_v2: &lpm_store::v2::Store,
        linker_mode: lpm_linker::LinkerMode,
        virtual_store_mode: lpm_linker::VirtualStoreMode,
        graph_key_cache: &lpm_linker::v2::GraphKeyCache,
        importers: &[(String, PathBuf)],
    ) -> std::collections::HashMap<String, lpm_store::v2::FusedLinkSpec> {
        let mut specs = std::collections::HashMap::new();
        if virtual_store_mode == lpm_linker::VirtualStoreMode::Global
            || !store_v2.uses_direct_link_rename()
            || store_v2.uses_file_cas()
            || store_v2.object_integrity_policy() != lpm_store::v2::ObjectIntegrityPolicy::Source
            || store_v2.security_analysis_policy().is_enabled()
        {
            return specs;
        }
        {
            let existing_guard = self.existing_read();
            let Some(existing) = existing_guard.as_ref() else {
                return specs;
            };
            let lockfile = existing.as_lockfile();
            if lockfile.metadata.lockfile_version
                < super::MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE
                || !lockfile.patches.is_empty()
            {
                return specs;
            }
        }
        for (importer, target_path) in importers {
            let Ok(plan_result) = self.with_projection_packages(importer, |metadata, rows| {
                if !metadata.patches.is_empty() || rows.is_empty() {
                    return None;
                }
                let mut root_link_map: std::collections::HashMap<
                    lpm_common::PackageInstanceId,
                    Vec<String>,
                > = std::collections::HashMap::new();
                let mut direct_deps: std::collections::HashMap<String, String> =
                    std::collections::HashMap::with_capacity(metadata.root_resolutions.len());
                for (local, selected) in &metadata.root_resolutions {
                    if !metadata.ambient_peer_installs.contains(local) {
                        direct_deps.insert(local.clone(), String::new());
                    }
                    if let Some(instance_id) = selected.instance_id {
                        root_link_map
                            .entry(instance_id)
                            .or_default()
                            .push(local.clone());
                    }
                }
                for locals in root_link_map.values_mut() {
                    locals.sort();
                    locals.dedup();
                }
                let mut packages = Vec::with_capacity(rows.len());
                for lp in rows {
                    let package = super::lockfile::locked_package_to_install_package(
                        lp,
                        metadata.metadata.lockfile_version,
                        &root_link_map,
                        &direct_deps,
                        &metadata.ambient_peer_installs,
                        super::lockfile::RegistrySourceContext::new(route_table, client),
                        gate_stats,
                    );
                    package.instance_id?;
                    packages.push(package);
                }
                super::lockfile::filter_platform_packages_for_install(
                    &mut packages,
                    &metadata.ambient_peer_installs,
                )
                .ok()?;
                super::lockfile::filter_dependency_engine_packages_silent(
                    &mut packages,
                    dependency_engine_policy,
                    &metadata.ambient_peer_installs,
                )
                .ok()?;
                if packages.is_empty() {
                    return None;
                }
                let source_index = super::linking::source_dependency_index(&packages);
                let linked_member_dirs =
                    super::workspace::linked_member_dirs_for_packages(target_path, &packages);
                let scopes = super::linking::ProjectScopes::new(target_path, &packages);
                let member_runtime_abi =
                    super::linking::workspace_member_runtime_abi_scope(target_path);
                let mut v2_targets = Vec::with_capacity(packages.len());
                let mut unclaimed_unshared: std::collections::HashSet<
                    lpm_common::PackageInstanceId,
                > = std::collections::HashSet::new();
                for p in &packages {
                    let instance_id = p.instance_id?;
                    let linked_member_dir =
                        p.linked_member_dir(target_path, &linked_member_dirs);
                    let materialization =
                        p.link_materialization(linked_member_dir.is_some(), true);
                    let store_path = if matches!(
                        materialization,
                        lpm_linker::Materialization::CasBacked
                    ) && matches!(
                        p.source_kind(),
                        Ok(lpm_lockfile::Source::Registry { .. })
                    ) {
                        PathBuf::new()
                    } else {
                        p.store_path_or_err(store, target_path, None).ok()?
                    };
                    let dependencies =
                        super::linking::link_dependencies_for_package(p, &source_index).ok()?;
                    let target = Arc::new(lpm_linker::LinkTarget {
                        name: p.name.clone(),
                        version: p.version.clone(),
                        store_path,
                        dependencies,
                        aliases: p.aliases.clone(),
                        is_direct: p.is_direct,
                        root_link_names: p.root_link_names.clone(),
                        wrapper_id: p.wrapper_id_for_source(),
                        materialization,
                        peers: p.peers.clone(),
                        patch_fingerprint: None,
                    });
                    let source_sri = match materialization {
                        lpm_linker::Materialization::CasBacked => {
                            let sri = p.integrity.as_deref()?;
                            if !super::linking::names_stored_object(sri) {
                                return None;
                            }
                            sri.to_string()
                        }
                        lpm_linker::Materialization::DirectorySource
                        | lpm_linker::Materialization::LinkedDirectory => {
                            super::linking::local_source_sri_for_target(&target)
                        }
                    };
                    let project_scope = match scopes.scope_if_claimed(&instance_id, &target) {
                        Some(scope) => scope,
                        None => {
                            unclaimed_unshared.insert(instance_id);
                            Some(Arc::from("__prefetch_unclaimed_unshared__"))
                        }
                    };
                    let project_scope_writes_beside_only =
                        scopes.writes_beside_only(&instance_id, &target);
                    v2_targets.push(lpm_linker::v2::V2Target {
                        instance_id,
                        target,
                        dependency_targets: p.dependency_targets.clone(),
                        peer_targets: p.peer_targets.clone(),
                        source_sri,
                        runtime_abi: member_runtime_abi.clone(),
                        script_scope: None,
                        project_scope,
                        project_scope_writes_beside_only,
                        verified_object_integrity: None,
                        fresh_object: None,
                        warm_object_hints: None,
                    });
                }
                let tainted = if unclaimed_unshared.is_empty() {
                    std::collections::HashSet::new()
                } else {
                    let mut reverse: std::collections::HashMap<
                        lpm_common::PackageInstanceId,
                        Vec<lpm_common::PackageInstanceId>,
                    > = std::collections::HashMap::new();
                    for t in &v2_targets {
                        for &dep_id in t
                            .dependency_targets
                            .values()
                            .chain(t.peer_targets.values())
                        {
                            reverse.entry(dep_id).or_default().push(t.instance_id);
                        }
                    }
                    let mut visited = unclaimed_unshared.clone();
                    let mut queue: std::collections::VecDeque<lpm_common::PackageInstanceId> =
                        unclaimed_unshared.into_iter().collect();
                    while let Some(id) = queue.pop_front() {
                        if let Some(parents) = reverse.get(&id) {
                            for &parent in parents {
                                if visited.insert(parent) {
                                    queue.push_back(parent);
                                }
                            }
                        }
                    }
                    visited
                };
                let local_cache;
                let active_cache = if tainted.is_empty() {
                    graph_key_cache
                } else {
                    local_cache = lpm_linker::v2::GraphKeyCache::default();
                    &local_cache
                };
                let plan = lpm_linker::v2::link_v2_prepare_with_authoritative_peer_context_and_compatibility_bin_names_and_graph_key_cache(
                    target_path,
                    v2_targets,
                    store_v2,
                    linker_mode,
                    &[],
                    active_cache,
                )
                .ok()?
                .with_virtual_store_mode(virtual_store_mode, store_v2);
                Some((plan, tainted))
            }) else {
                continue;
            };
            if let Some((plan, tainted)) = plan_result {
                for target in &plan.augmented_targets {
                    if specs.contains_key(&target.source_sri)
                        || tainted.contains(&target.instance_id)
                    {
                        continue;
                    }
                    if let Ok(Some(spec)) = plan.fused_link_spec_for(target, store_v2) {
                        specs.insert(target.source_sri.clone(), spec);
                    }
                }
            }
        }
        specs
    }

    pub(super) fn projection_metadata_shared(
        &self,
        importer: &str,
    ) -> Result<Arc<lpm_lockfile::Lockfile>, lpm_lockfile::LockfileError> {
        if let Some(lockfile) = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(importer)
            .map(Arc::clone)
        {
            return Ok(lockfile);
        }
        let mut existing_projection_metadata = self
            .existing_projection_metadata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lockfile) = existing_projection_metadata.get(importer) {
            return Ok(Arc::clone(lockfile));
        }
        let existing_guard = self.existing_read();
        let existing = existing_guard.as_ref().ok_or_else(|| {
            lpm_lockfile::LockfileError::NotFound("workspace lockfile does not exist".to_string())
        })?;
        #[cfg(test)]
        self.projection_materializations
            .fetch_add(1, Ordering::Relaxed);
        let lockfile = Arc::new(existing.project_importer_metadata(importer)?);
        existing_projection_metadata.insert(importer.to_string(), Arc::clone(&lockfile));
        Ok(lockfile)
    }

    pub(super) fn with_projection_packages<R>(
        &self,
        importer: &str,
        inspect: impl FnOnce(Arc<lpm_lockfile::Lockfile>, &[&lpm_lockfile::LockedPackage]) -> R,
    ) -> Result<R, lpm_lockfile::LockfileError> {
        if let Some(lockfile) = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(importer)
            .map(Arc::clone)
        {
            let packages = lockfile.packages.iter().collect::<Vec<_>>();
            return Ok(inspect(Arc::clone(&lockfile), &packages));
        }
        let metadata = self.projection_metadata_shared(importer)?;
        let existing_guard = self.existing_read();
        let packages = existing_guard
            .as_ref()
            .ok_or_else(|| {
                lpm_lockfile::LockfileError::NotFound(
                    "workspace lockfile does not exist".to_string(),
                )
            })?
            .importer_packages(importer)?;
        Ok(inspect(metadata, &packages))
    }

    pub(super) fn preload_existing_projection_metadata(
        &self,
        importers: &[&str],
    ) -> Result<(), lpm_lockfile::LockfileError> {
        let existing_guard = self.existing_read();
        let existing = existing_guard.as_ref().ok_or_else(|| {
            lpm_lockfile::LockfileError::NotFound("workspace lockfile does not exist".to_string())
        })?;
        let missing = {
            let existing_projection_metadata = self
                .existing_projection_metadata
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            importers
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|importer| !existing_projection_metadata.contains_key(*importer))
                .collect::<Vec<_>>()
        };
        // Project importer metadata serially: each projection is a lightweight
        // metadata slice (<0.1 ms), so avoiding Rayon here prevents spawning
        // the global Rayon thread pool and extra glibc arenas on warm installs.
        let projections = missing
            .into_iter()
            .map(|importer| {
                #[cfg(test)]
                self.projection_materializations
                    .fetch_add(1, Ordering::Relaxed);
                existing
                    .project_importer_metadata(importer)
                    .map(|lockfile| (importer.to_string(), Arc::new(lockfile)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.existing_projection_metadata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(projections);
        Ok(())
    }

    #[cfg(test)]
    fn projection_materialization_count(&self) -> usize {
        self.projection_materializations.load(Ordering::Relaxed)
    }

    pub(super) fn release_projection_content(&self, importer: &str) {
        let mut cache = self
            .projection_content
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = cache.get_mut(importer) {
            entry.revision = entry.revision.wrapping_add(1);
            entry.content = None;
        }
    }

    fn stage(&self, importer: &str, lockfile: lpm_lockfile::Lockfile) {
        self.staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(importer.to_string(), Arc::new(lockfile));
        let mut cache = self
            .projection_content
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = cache
            .entry(importer.to_string())
            .or_insert(CachedProjectionContent {
                revision: 0,
                libc_generation: 0,
                version_ok: false,
                has_dep_node_engines: false,
                content: None,
            });
        entry.revision = entry.revision.wrapping_add(1);
        entry.content = None;
    }

    fn mark_non_persisting(&self, importer: &str) {
        self.non_persisting_importers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(importer.to_string());
    }

    pub(super) fn mark_frozen(&self) {
        self.frozen
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn is_frozen(&self) -> bool {
        self.frozen.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Reject structural workspace lockfile states that can never pass a frozen
    /// commit (legacy migrations, schema upgrades, or obsolete importers) before
    /// scheduling member installs or running lifecycle hooks.
    pub(super) fn validate_frozen_preflight(&self) -> Result<(), LpmError> {
        self.validate_frozen_preflight_for_importer(None)
    }

    /// Like [`Self::validate_frozen_preflight`], and when `importer` is given
    /// also rejects a newly added importer missing from `lpm.lock` (unless
    /// marked non-persisting) before running member hooks or auto-builds.
    pub(super) fn validate_frozen_preflight_for_importer(
        &self,
        importer: Option<&str>,
    ) -> Result<(), LpmError> {
        if self.migrated_lockfile {
            return Err(LpmError::Lockfile(
                "lpm.lock was created by `lpm migrate` and has not been finalized yet. Run `lpm install --no-frozen-lockfile` once to finalize the workspace lockfile before running `lpm ci` or `--frozen-lockfile`."
                    .to_string(),
            ));
        }
        if self.exact_graph_migration_pending {
            return Err(LpmError::Lockfile(
                "workspace lockfile requires an exact-graph upgrade; cannot modify lpm.lock in frozen mode. Run `lpm install` first."
                    .to_string(),
            ));
        }
        if self.migration_pending {
            return Err(LpmError::Lockfile(
                "workspace lockfile requires migration (legacy member lockfiles or older schema version); cannot modify lockfiles in frozen mode. Run `lpm install` first."
                    .to_string(),
            ));
        }
        let existing_guard = self.existing_read();
        if let Some(existing) = existing_guard.as_ref() {
            if !self
                .fixed_point_verified
                .load(std::sync::atomic::Ordering::Acquire)
            {
                lpm_lockfile::verify_frozen_fixed_point_for_layout(
                    existing.as_lockfile(),
                    Some(true),
                )
                .map_err(|err| LpmError::Lockfile(err.to_string()))?;
                self.fixed_point_verified
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            if let Some(obsolete) = existing
                .as_lockfile()
                .importers
                .keys()
                .find(|existing_importer| !self.valid_importers.contains(*existing_importer))
            {
                return Err(LpmError::Lockfile(format!(
                    "workspace lockfile contains removed importer {obsolete:?} and cannot be modified in frozen mode. Run `lpm install` to update lpm.lock."
                )));
            }
            if let Some(importer) = importer
                && !existing.as_lockfile().importers.contains_key(importer)
                && !self
                    .non_persisting_importers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(importer)
            {
                return Err(LpmError::Lockfile(format!(
                    "workspace importer {importer:?} is missing from lpm.lock in frozen mode. Run `lpm install` to update lpm.lock."
                )));
            }
        } else if let Some(summary) = self
            .dropped_existing_summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            if let Some(obsolete) = summary
                .importers
                .iter()
                .find(|existing_importer| !self.valid_importers.contains(*existing_importer))
            {
                return Err(LpmError::Lockfile(format!(
                    "workspace lockfile contains removed importer {obsolete:?} and cannot be modified in frozen mode. Run `lpm install` to update lpm.lock."
                )));
            }
            if let Some(importer) = importer
                && !summary.importers.contains(importer)
                && !self
                    .non_persisting_importers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(importer)
            {
                return Err(LpmError::Lockfile(format!(
                    "workspace importer {importer:?} is missing from lpm.lock in frozen mode. Run `lpm install` to update lpm.lock."
                )));
            }
        } else if let Some(importer) = importer
            && !self
                .non_persisting_importers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(importer)
        {
            return Err(LpmError::Lockfile(
                "workspace lockfile is missing and cannot be created in frozen mode. Run `lpm install` first."
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Run structural frozen-lockfile preflight once and verify that every
    /// selected workspace target is present in `lpm.lock` with a matching
    /// manifest importer snapshot before scheduling any member or root hooks.
    pub(super) fn validate_frozen_preflight_for_targets(
        &self,
        workspace: &lpm_workspace::Workspace,
        targets: &[(&str, &lpm_workspace::PackageJson)],
        global_auto_install_peers: Option<bool>,
        resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
        global_config: Option<&lpm_cli_config::GlobalConfig>,
    ) -> Result<(), LpmError> {
        let workspace_root_dir = &workspace.root;
        let workspace_root = &workspace.root_package;
        self.validate_frozen_preflight()?;
        let non_persisting = self
            .non_persisting_importers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let existing_guard = self.existing_read();
        let Some(existing) = existing_guard.as_ref() else {
            if targets
                .iter()
                .any(|(importer, _)| !non_persisting.contains(*importer))
            {
                return Err(LpmError::Lockfile(
                    "workspace lockfile is missing and cannot be created in frozen mode. Run `lpm install` first."
                        .to_string(),
                ));
            }
            return Ok(());
        };
        let lockfile = existing.as_lockfile();
        let resolution_mode_base =
            crate::resolution_mode_config::WorkspaceResolutionModeBase::load(
                workspace_root_dir,
                Some(workspace_root),
                resolution_mode_override,
                global_config,
            )?;
        let root_patch_cache = super::validation::FrozenRootPatchPreflightCache::from_lockfile(
            workspace_root_dir,
            lockfile,
        );
        for &(importer, package) in targets {
            if non_persisting.contains(importer) {
                continue;
            }
            let Some(locked) = lockfile.importers.get(importer) else {
                return Err(LpmError::Lockfile(format!(
                    "workspace importer {importer:?} is missing from lpm.lock in frozen mode. Run `lpm install` to update lpm.lock."
                )));
            };
            let target_dir = if importer == "." {
                workspace_root_dir.to_path_buf()
            } else {
                workspace_root_dir.join(importer)
            };
            let resolution_mode =
                resolution_mode_base.resolve_for_member(&target_dir, Some(package))?;
            super::validation::validate_frozen_importer_manifest_preflight(
                importer,
                Some(&target_dir),
                package,
                workspace_root,
                Some(workspace),
                locked,
                lockfile.metadata.scoped_peers || locked.scoped_peers,
                global_auto_install_peers,
                resolution_mode,
                Some(&root_patch_cache),
            )?;
        }
        Ok(())
    }

    fn validate_frozen_commit_locked(
        &self,
        required_importers: &[String],
        staged: &BTreeMap<String, Arc<lpm_lockfile::Lockfile>>,
        non_persisting_importers: &BTreeSet<String>,
    ) -> Result<(), LpmError> {
        self.validate_frozen_preflight()?;
        let existing_guard = self.existing_read();
        let Some(existing) = existing_guard.as_ref() else {
            if let Some(summary) = self
                .dropped_existing_summary
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                for importer in required_importers {
                    if !summary.importers.contains(importer)
                        && !non_persisting_importers.contains(importer)
                    {
                        return Err(LpmError::Lockfile(format!(
                            "workspace importer {importer:?} is missing from lpm.lock in frozen mode. Run `lpm install` to update lpm.lock."
                        )));
                    }
                }
                if staged.is_empty() {
                    return Ok(());
                }
            }
            if staged.is_empty()
                && required_importers
                    .iter()
                    .all(|importer| non_persisting_importers.contains(importer))
            {
                return Ok(());
            }
            return Err(LpmError::Lockfile(
                "workspace lockfile is missing and cannot be created in frozen mode. Run `lpm install` first."
                    .to_string(),
            ));
        };
        for importer in required_importers {
            if !existing.as_lockfile().importers.contains_key(importer)
                && !non_persisting_importers.contains(importer)
            {
                return Err(LpmError::Lockfile(format!(
                    "workspace importer {importer:?} is missing from lpm.lock in frozen mode. Run `lpm install` to update lpm.lock."
                )));
            }
        }
        if !staged.is_empty() {
            for importer in staged.keys() {
                if !self.valid_importers.contains(importer) {
                    return Err(LpmError::Lockfile(format!(
                        "workspace importer {importer:?} is no longer a member and cannot be modified in frozen mode. Run `lpm install` to update lpm.lock."
                    )));
                }
            }
            // The preflight above already refused importers that are no longer
            // members, so every staged projection matching what the lockfile
            // already projects leaves the union as it is; only otherwise is
            // the union rebuilt to compare. Building it clones the whole
            // lockfile.
            if staged_projections_unchanged(existing, staged) {
                return Ok(());
            }
            let replacements = staged
                .iter()
                .map(|(importer, lockfile)| (importer.clone(), lockfile.as_ref().clone()))
                .collect();
            // Compare before any mutable cleanup (such as dropping legacy
            // tarball hints) so an unchanged staged projection keeps an
            // older lockfile byte-for-byte intact in frozen mode.
            let union = existing
                .update_workspace_importers(&self.valid_importers, replacements)
                .map_err(lockfile_error)?;
            if existing.as_lockfile() != &union {
                return Err(LpmError::Lockfile(
                    "workspace lockfile is out of date and cannot be modified in frozen mode. Run `lpm install` to update lpm.lock."
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn commit(&self, required_importers: &[String]) -> Result<bool, LpmError> {
        self.commit_with_capture(required_importers, WorkspaceCommitMode::WriteOnly)
            .map(|outcome| outcome.committed)
    }

    pub(super) fn commit_with_capture(
        &self,
        required_importers: &[String],
        mode: WorkspaceCommitMode,
    ) -> Result<WorkspaceCommitOutcome, LpmError> {
        let write_to_disk = mode != WorkspaceCommitMode::CaptureOnly;
        let capture = mode != WorkspaceCommitMode::WriteOnly;
        let mut staged = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let non_persisting_importers = self
            .non_persisting_importers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.frozen.load(std::sync::atomic::Ordering::Relaxed) {
            self.validate_frozen_commit_locked(
                required_importers,
                &staged,
                &non_persisting_importers,
            )?;
            return Ok(WorkspaceCommitOutcome {
                committed: false,
                wrote_lockfile: false,
                captured: None,
            });
        }
        let existing_guard = self.existing_read();
        if staged.is_empty()
            && !self.migration_pending
            && !capture
            && existing_guard.is_none()
            && let Some(summary) = self
                .dropped_existing_summary
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            && !summary.relabel
            && !summary.holds_unrecordable
            && summary
                .importers
                .iter()
                .all(|importer| self.valid_importers.contains(importer))
            && required_importers.iter().all(|importer| {
                summary.importers.contains(importer) || non_persisting_importers.contains(importer)
            })
        {
            if write_to_disk {
                *self
                    .committed_sync_noop_flags
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(summary.sync_noop_flags);
            }
            return Ok(WorkspaceCommitOutcome {
                committed: true,
                wrote_lockfile: false,
                captured: None,
            });
        }
        // Read at commit, once this install's libc answers are in.
        let relabel = existing_guard.as_ref().is_some_and(|existing| {
            let lockfile = existing.as_lockfile();
            lockfile.upgradable_version() > lockfile.metadata.lockfile_version
        });
        if staged.is_empty()
            && !self.migration_pending
            && !relabel
            && let Some(existing) = existing_guard.as_ref()
            && !holds_unrecordable_tarball_hint(existing.as_lockfile())
            && existing
                .as_lockfile()
                .importers
                .keys()
                .all(|importer| self.valid_importers.contains(importer))
            && required_importers.iter().all(|importer| {
                existing.as_lockfile().importers.contains_key(importer)
                    || non_persisting_importers.contains(importer)
            })
        {
            return Ok(WorkspaceCommitOutcome {
                committed: true,
                wrote_lockfile: false,
                captured: capture.then(|| existing.as_arc()),
            });
        }
        if write_to_disk
            && (!self.conflict_omitted_importers.is_empty()
                || !self.conflict_diverged_importers.is_empty())
        {
            let mut unresolved: BTreeSet<&str> = self
                .conflict_omitted_importers
                .iter()
                .filter(|importer| {
                    self.valid_importers.contains(*importer)
                        && !staged.contains_key(*importer)
                        && !non_persisting_importers.contains(*importer)
                })
                .map(String::as_str)
                .collect();
            for importer in &self.conflict_diverged_importers {
                if self.valid_importers.contains(importer)
                    && !staged.contains_key(importer)
                    && !non_persisting_importers.contains(importer)
                    && !required_importers.iter().any(|req| req == importer)
                {
                    unresolved.insert(importer.as_str());
                }
            }
            if !unresolved.is_empty() {
                let unresolved: Vec<&str> = unresolved.into_iter().collect();
                return Err(LpmError::Lockfile(format!(
                    "git merge conflicts in {} affect workspace importer(s) [{}] that were not covered by this targeted install; run `lpm install` from the workspace root to repair and re-resolve them without dropping pins.",
                    self.root.join(lpm_lockfile::LOCKFILE_NAME).display(),
                    unresolved.join(", ")
                )));
            }
        }
        for importer in staged.keys() {
            if !self.valid_importers.contains(importer) {
                return Err(LpmError::Workspace(format!(
                    "workspace importer {importer:?} is no longer a member; no lockfile changes were committed"
                )));
            }
        }
        for importer in required_importers {
            let has_projection = staged.contains_key(importer)
                || existing_guard.as_ref().is_some_and(|existing| {
                    self.valid_importers.contains(importer)
                        && existing.as_lockfile().importers.contains_key(importer)
                });
            if !has_projection && !non_persisting_importers.contains(importer) {
                return Err(LpmError::Internal(format!(
                    "workspace importer {importer:?} completed without producing a lockfile projection"
                )));
            }
        }
        if !staged.is_empty() {
            self.validate_migration_coverage(|importer| {
                staged.contains_key(importer) || non_persisting_importers.contains(importer)
            })?;
        }
        if self.exact_graph_migration_pending
            && let Some(existing) = existing_guard.as_ref()
            && let Some(importer) = existing
                .as_lockfile()
                .importers
                .keys()
                .filter(|importer| self.valid_importers.contains(*importer))
                .find(|importer| {
                    !staged.contains_key(*importer) && !non_persisting_importers.contains(*importer)
                })
        {
            return Err(LpmError::Lockfile(format!(
                "workspace lockfile upgrade requires a fresh projection for importer {importer:?}; run `lpm install --recursive` from the workspace root"
            )));
        }

        // With nothing to migrate, upgrade, drop or prune, staged projections
        // that match the lockfile's own would rebuild it unchanged; take the
        // unchanged outcome directly instead of cloning the union to find out.
        if !self.migration_pending
            && !relabel
            && !self.exact_graph_migration_pending
            && let Some(existing) = existing_guard.as_ref()
            && !holds_unrecordable_tarball_hint(existing.as_lockfile())
            && existing
                .as_lockfile()
                .importers
                .keys()
                .all(|importer| self.valid_importers.contains(importer))
            && staged_projections_unchanged(existing, &staged)
        {
            if write_to_disk {
                let path = self.root.join(lpm_lockfile::LOCKFILE_NAME);
                self.verify_lockfile_unchanged(&path)?;
                lpm_lockfile::remove_obsolete_binary_lockfile(&path).map_err(lockfile_error)?;
                *self
                    .committed_sync_noop_flags
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(lockfile_sync_noop_flags(existing.as_lockfile()));
            }
            return Ok(WorkspaceCommitOutcome {
                committed: true,
                wrote_lockfile: false,
                captured: capture.then(|| existing.as_arc()),
            });
        }

        let taken_importers: Vec<String> = if write_to_disk {
            staged.keys().cloned().collect()
        } else {
            Vec::new()
        };
        let take_staged_owned =
            |staged: &mut BTreeMap<String, Arc<lpm_lockfile::Lockfile>>| -> BTreeMap<String, lpm_lockfile::Lockfile> {
                if write_to_disk {
                    std::mem::take(staged)
                        .into_iter()
                        .map(|(importer, lockfile)| {
                            (
                                importer,
                                Arc::try_unwrap(lockfile).unwrap_or_else(|arc| (*arc).clone()),
                            )
                        })
                        .collect()
                } else {
                    staged
                        .iter()
                        .map(|(importer, lockfile)| (importer.clone(), lockfile.as_ref().clone()))
                        .collect()
                }
            };

        let union = if let Some(existing) = existing_guard.as_ref()
            && !self.migration_pending
        {
            let staged_owned = take_staged_owned(&mut staged);
            existing
                .upgrade_workspace_importers(&self.valid_importers, staged_owned)
                .map_err(lockfile_error)?
        } else {
            let mut projections = BTreeMap::new();
            if let Some(existing) = existing_guard.as_ref()
                && !self.exact_graph_migration_pending
            {
                for importer in existing
                    .as_lockfile()
                    .importers
                    .keys()
                    .filter(|importer| self.valid_importers.contains(*importer))
                {
                    #[cfg(test)]
                    self.projection_materializations
                        .fetch_add(1, Ordering::Relaxed);
                    let source = self
                        .union_before_legacy_importers
                        .as_ref()
                        .filter(|union| union.as_lockfile().importers.contains_key(importer))
                        .unwrap_or(existing);
                    projections.insert(
                        importer.clone(),
                        source.project_importer(importer).map_err(lockfile_error)?,
                    );
                }
            }
            for (importer, lockfile) in take_staged_owned(&mut staged) {
                projections.insert(importer, lockfile);
            }
            if projections.is_empty() {
                return Ok(WorkspaceCommitOutcome {
                    committed: false,
                    wrote_lockfile: false,
                    captured: None,
                });
            }
            let resolver = projections
                .values()
                .find_map(|lockfile| lockfile.metadata.resolved_with.as_deref())
                .unwrap_or(lpm_lockfile::DEFAULT_RESOLVED_WITH);
            let mut union = lpm_lockfile::Lockfile::new_with_resolver(resolver);
            for (importer, mut projection) in projections {
                projection.upgrade_version().map_err(lockfile_error)?;
                union
                    .absorb_importer(&importer, projection)
                    .map_err(lockfile_error)?;
            }
            union
        };

        let mut union = union;
        let restore_staged = |staged: &mut BTreeMap<String, Arc<lpm_lockfile::Lockfile>>,
                              union: &lpm_lockfile::Lockfile| {
            for importer in &taken_importers {
                if let Ok(projection) = union.project_importer(importer) {
                    staged.insert(importer.clone(), Arc::new(projection));
                }
            }
        };
        if let Err(error) = drop_unrecordable_tarball_hints(&mut union) {
            restore_staged(&mut staged, &union);
            return Err(lockfile_error(error));
        }
        let flags = lockfile_sync_noop_flags(&union);
        let path = self.root.join(lpm_lockfile::LOCKFILE_NAME);
        if !write_to_disk {
            return Ok(WorkspaceCommitOutcome {
                committed: true,
                wrote_lockfile: false,
                captured: capture.then(|| Arc::new(union)),
            });
        }
        if !self.migration_pending
            && existing_guard
                .as_ref()
                .is_some_and(|existing| existing.as_lockfile() == &union)
        {
            if let Err(error) = self.verify_lockfile_unchanged(&path) {
                restore_staged(&mut staged, &union);
                return Err(error);
            }
            if let Err(error) = lpm_lockfile::remove_obsolete_binary_lockfile(&path) {
                restore_staged(&mut staged, &union);
                return Err(lockfile_error(error));
            }
            *self
                .committed_sync_noop_flags
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(flags);
            return Ok(WorkspaceCommitOutcome {
                committed: true,
                wrote_lockfile: false,
                captured: capture.then(|| Arc::new(union)),
            });
        }
        enum StreamCommitError {
            Io(std::io::Error),
            Lpm(LpmError),
        }
        impl From<std::io::Error> for StreamCommitError {
            fn from(error: std::io::Error) -> Self {
                Self::Io(error)
            }
        }

        // Stream canonical TOML directly into the temp file, enforcing the size
        // cap and (only when a transaction guard is armed) updating the SHA-256
        // fingerprint in a single pass without allocating a full `String`.
        let update_fingerprint = self
            .initial_lockfile_fingerprint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        crate::install_recovery::mark_mutation_started();
        let write_result = lpm_common::write_file_atomic_with(
            &path,
            lpm_common::AtomicWriteOptions::new(),
            |file| -> Result<Option<crate::manifest_tx::FileFingerprint>, StreamCommitError> {
                use sha2::Digest as _;
                use std::io::Write as _;

                let mut writer = std::io::BufWriter::with_capacity(64 * 1024, file);
                let mut total_bytes: u64 = 0;
                let mut hasher = update_fingerprint.then(sha2::Sha256::new);
                let mut write_err: Option<StreamCommitError> = None;
                union
                    .stream_to_toml(|chunk| {
                        if write_err.is_some() {
                            return;
                        }
                        total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                        if total_bytes > lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES {
                            write_err = Some(StreamCommitError::Lpm(lockfile_error(
                                lpm_lockfile::LockfileError::Io(format!(
                                    "lockfile {} is {} bytes and exceeds {}-byte limit",
                                    path.display(),
                                    total_bytes,
                                    lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES
                                )),
                            )));
                            return;
                        }
                        if let Some(h) = hasher.as_mut() {
                            h.update(chunk);
                        }
                        if let Err(error) = writer.write_all(chunk) {
                            write_err = Some(StreamCommitError::Io(error));
                        }
                    })
                    .map_err(|error| StreamCommitError::Lpm(lockfile_error(error)))?;
                if let Some(err) = write_err {
                    return Err(err);
                }
                writer.flush()?;
                // Verify the lockfile immediately before disk publication (after
                // serialization and cap checks) to minimize the verify-to-write window.
                self.verify_lockfile_unchanged(&path)
                    .map_err(StreamCommitError::Lpm)?;
                // Remove obsolete `lpm.lockb` BEFORE publishing the authoritative
                // `lpm.lock` so a cleanup failure (e.g. a directory named `lpm.lockb`)
                // aborts before `lpm.lock` changes on disk.
                lpm_lockfile::remove_obsolete_binary_lockfile(&path)
                    .map_err(|error| StreamCommitError::Lpm(lockfile_error(error)))?;
                Ok(hasher.map(|h| {
                    let digest: [u8; 32] = h.finalize().into();
                    crate::manifest_tx::FileFingerprint::from_len_and_sha256(total_bytes, digest)
                }))
            },
        );
        let new_fingerprint = match write_result {
            Ok(fp) => fp,
            Err(StreamCommitError::Lpm(error)) => {
                restore_staged(&mut staged, &union);
                return Err(error);
            }
            Err(StreamCommitError::Io(e)) => {
                restore_staged(&mut staged, &union);
                return Err(lockfile_error(lpm_lockfile::LockfileError::Io(format!(
                    "failed to write {}: {e}",
                    path.display()
                ))));
            }
        };
        if let Some(fp) = new_fingerprint {
            let mut guard = self
                .initial_lockfile_fingerprint
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_some() {
                *guard = Some(crate::manifest_tx::PathFingerprint::File(fp));
            }
        }
        *self
            .committed_sync_noop_flags
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(flags);
        if self.migrated_lockfile {
            lpm_migrate::remove_migrate_pins(&self.root);
            if !self
                .suppress_migration_summary
                .load(std::sync::atomic::Ordering::Relaxed)
                && let Some(seed) = self.migrated_staging.as_ref().or(existing_guard.as_ref())
            {
                let pre = super::locked_version_map_from_lockfile(seed.as_lockfile());
                let post = super::locked_version_map_from_lockfile(&union);
                let (kept, changed, changed_entries) =
                    super::compute_locked_version_retention(&pre, &post);
                if kept > 0 || changed > 0 {
                    let detail = super::format_changed_version_detail(&changed_entries);
                    crate::install_ui::done_untrusted(&format!(
                        "Migrated lockfile finalized · {kept} kept, {changed} changed{detail}"
                    ));
                }
            }
        }
        Ok(WorkspaceCommitOutcome {
            committed: true,
            wrote_lockfile: true,
            captured: capture.then(|| Arc::new(union)),
        })
    }

    pub(super) fn suppress_migration_summary(&self) {
        self.suppress_migration_summary
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn initial_root_symlink_target(&self) -> Option<&Path> {
        self.initial_root_symlink_target.as_deref()
    }

    fn lockfile_fingerprint_cap(&self) -> u64 {
        if self.repaired_conflict {
            lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES.saturating_mul(3)
        } else {
            lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES
        }
    }

    fn verify_lockfile_unchanged(&self, path: &Path) -> Result<(), LpmError> {
        let expected = *self
            .initial_lockfile_fingerprint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(expected) = expected {
            let matches = expected
                .matches_path_following_capped(path, self.lockfile_fingerprint_cap())
                .map_err(|error| {
                    LpmError::ProjectFile(format!(
                        "failed to verify workspace lockfile before commit: {error}"
                    ))
                })?;
            if !matches {
                return Err(LpmError::ProjectFile(format!(
                    "project files changed during the transaction: {} changed during the transaction",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

/// Capture the root `lpm.lock` fingerprint BEFORE reading or verifying it so
/// non-regular files (e.g. FIFOs) fail immediately via `O_NONBLOCK`, oversized
/// files fail before hashing, symlinked lockfiles follow consistently with
/// `Lockfile::read_shared`, and any edit between read and commit fails closed.
pub(super) fn capture_workspace_lockfile_fingerprint(
    root: &Path,
    allow_conflict_repair: bool,
) -> Result<crate::manifest_tx::PathFingerprint, LpmError> {
    let path = root.join(lpm_lockfile::LOCKFILE_NAME);
    let cap = if allow_conflict_repair {
        lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES.saturating_mul(3)
    } else {
        lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES
    };
    crate::manifest_tx::PathFingerprint::from_path_following_capped(&path, cap).map_err(|error| {
        LpmError::Lockfile(format!(
            "failed to fingerprint workspace lockfile {}: {error}",
            path.display()
        ))
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WorkspaceCommitMode {
    WriteOnly,
    WriteAndCapture,
    CaptureOnly,
}

pub(super) struct WorkspaceCommitOutcome {
    pub(super) committed: bool,
    pub(super) wrote_lockfile: bool,
    pub(super) captured: Option<Arc<lpm_lockfile::Lockfile>>,
}

/// Whether every staged projection is exactly what `existing` already
/// projects for its importer, so absorbing them would leave it unchanged.
fn staged_projections_unchanged(
    existing: &lpm_lockfile::ValidatedLockfile,
    staged: &BTreeMap<String, Arc<lpm_lockfile::Lockfile>>,
) -> bool {
    staged
        .iter()
        .all(|(importer, lockfile)| existing.projects_importer_as(importer, lockfile))
}

fn lockfile_sync_noop_flags(lockfile: &lpm_lockfile::Lockfile) -> (bool, bool) {
    let mut mentions_lpm_scope = false;
    let mut has_node_engines = false;
    for package in lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
    {
        if !has_node_engines && package.node_engine.is_some() {
            has_node_engines = true;
        }
        if !mentions_lpm_scope
            && (package.name.contains("@lpm.dev/")
                || package
                    .source
                    .as_deref()
                    .is_some_and(|s| s.contains("@lpm.dev/"))
                || package
                    .tarball
                    .as_deref()
                    .is_some_and(|s| s.contains("@lpm.dev/"))
                || package
                    .dependencies
                    .iter()
                    .any(|dep| dep.contains("@lpm.dev/"))
                || package.peers.iter().any(|peer| peer.contains("@lpm.dev/")))
        {
            mentions_lpm_scope = true;
        }
        if mentions_lpm_scope && has_node_engines {
            return (true, true);
        }
    }
    if !mentions_lpm_scope {
        mentions_lpm_scope = lockfile.root_resolutions.iter().any(|(k, v)| {
            k.contains("@lpm.dev/")
                || v.package.contains("@lpm.dev/")
                || v.source.as_deref().is_some_and(|s| s.contains("@lpm.dev/"))
        }) || lockfile.importers.values().any(|snapshot| {
            snapshot
                .dependencies
                .iter()
                .chain(snapshot.dev_dependencies.iter())
                .chain(snapshot.optional_dependencies.iter())
                .any(|(k, v)| k.contains("@lpm.dev/") || v.contains("@lpm.dev/"))
                || snapshot.root_resolutions.iter().any(|(k, v)| {
                    k.contains("@lpm.dev/")
                        || v.package.contains("@lpm.dev/")
                        || v.source.as_deref().is_some_and(|s| s.contains("@lpm.dev/"))
                })
        });
    }
    (mentions_lpm_scope, has_node_engines)
}

fn is_unrecordable_tarball_hint(row: &lpm_lockfile::LockedPackage) -> bool {
    row.tarball
        .as_deref()
        .is_some_and(|url| !lpm_lockfile::is_recordable_tarball_hint(url))
}

fn holds_unrecordable_tarball_hint(lockfile: &lpm_lockfile::Lockfile) -> bool {
    lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .any(is_unrecordable_tarball_hint)
}

/// Drops, from every importer's rows, the tarball URLs a lockfile no longer
/// keeps. An install rewrites only the importers it covers; this keeps the
/// others from carrying such a URL on until they are installed.
fn drop_unrecordable_tarball_hints(
    union: &mut lpm_lockfile::Lockfile,
) -> Result<(), lpm_lockfile::LockfileError> {
    if !holds_unrecordable_tarball_hint(union) {
        return Ok(());
    }
    let importers: Vec<String> = union.importers.keys().cloned().collect();
    for importer in importers {
        let mut projection = union.project_importer(&importer)?;
        let mut changed = false;
        for row in projection
            .packages
            .iter_mut()
            .filter(|row| is_unrecordable_tarball_hint(row))
        {
            row.tarball = None;
            changed = true;
        }
        if changed {
            union.replace_importer(&importer, projection)?;
        }
    }
    Ok(())
}

fn lockfile_error(error: lpm_lockfile::LockfileError) -> LpmError {
    LpmError::Lockfile(format!("workspace lockfile transaction failed: {error}"))
}

struct WorkspaceLockfileTarget {
    coordinator: Arc<WorkspaceLockfileCoordinator>,
    importer: Arc<str>,
}

#[derive(Default)]
struct StagedManifestTransactions(Mutex<Vec<crate::manifest_tx::ManifestTransaction>>);

impl StagedManifestTransactions {
    fn push(&self, transaction: crate::manifest_tx::ManifestTransaction) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(transaction);
    }

    fn take(&self) -> Vec<crate::manifest_tx::ManifestTransaction> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn commit_all(&mut self) {
        for transaction in self.take() {
            transaction.commit();
        }
    }
}

impl Drop for StagedManifestTransactions {
    fn drop(&mut self) {
        // Roll back staged transactions newest-first (LIFO) so sequential
        // mutations to shared state files restore cleanly to their initial state.
        let mut transactions = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(transaction) = transactions.pop() {
            drop(transaction);
        }
    }
}

struct WorkspaceLockfileTransaction {
    root: PathBuf,
    coordinator: Arc<WorkspaceLockfileCoordinator>,
    manifest_transactions: StagedManifestTransactions,
}

fn legacy_lockfile_paths(legacy_importers: &[(String, PathBuf)]) -> Vec<PathBuf> {
    legacy_importers
        .iter()
        .map(|(_, path)| path.join(lpm_lockfile::LOCKFILE_NAME))
        .collect()
}

struct StandaloneRepairedLockfile {
    original_path: PathBuf,
    canonical_path: PathBuf,
    lockfile: Arc<lpm_lockfile::Lockfile>,
}

tokio::task_local! {
    static ACTIVE_TARGET: WorkspaceLockfileTarget;
    static ACTIVE_TRANSACTION: WorkspaceLockfileTransaction;
    static ACTIVE_STANDALONE_TRANSACTIONS: StagedManifestTransactions;
    static ACTIVE_PROJECT_INSTALL_ROOT: PathBuf;
    static ACTIVE_INSTALL_LOCK_ROOT: PathBuf;
    static NEVER_WAIT_FOR_INSTALL_LOCK: Arc<std::sync::atomic::AtomicBool>;
    static STANDALONE_REPAIRED: Mutex<Option<StandaloneRepairedLockfile>>;
}

pub(super) async fn scope_standalone_repaired<F: Future>(future: F) -> F::Output {
    STANDALONE_REPAIRED.scope(Mutex::new(None), future).await
}

pub(super) fn set_standalone_repaired(path: &Path, lockfile: Arc<lpm_lockfile::Lockfile>) {
    let canonical = crate::workspace_discovery_cache::canonicalize_or_original(path);
    let _ = STANDALONE_REPAIRED.try_with(|slot| {
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(StandaloneRepairedLockfile {
                original_path: path.to_path_buf(),
                canonical_path: canonical,
                lockfile,
            });
    });
}

pub(super) fn has_standalone_repaired(path: &Path) -> bool {
    get_standalone_repaired(path).is_some()
}

pub(super) fn clear_standalone_repaired() {
    let _ = STANDALONE_REPAIRED.try_with(|slot| {
        slot.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    });
}

pub(super) fn take_standalone_repaired() -> Option<(PathBuf, Arc<lpm_lockfile::Lockfile>)> {
    STANDALONE_REPAIRED
        .try_with(|slot| {
            slot.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .map(|entry| (entry.original_path, entry.lockfile))
        })
        .ok()
        .flatten()
}

fn get_standalone_repaired(path: &Path) -> Option<Arc<lpm_lockfile::Lockfile>> {
    let canonical = crate::workspace_discovery_cache::canonicalize_or_original(path);
    STANDALONE_REPAIRED
        .try_with(|slot| {
            slot.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .filter(|entry| entry.canonical_path == canonical || entry.original_path == path)
                .map(|entry| Arc::clone(&entry.lockfile))
        })
        .ok()
        .flatten()
}

/// Runs the install `future` so it never waits for another install to
/// release the project: when one holds it, the install fails at once and
/// `held` is set.
pub async fn without_waiting_for_install_lock<F: Future>(
    held: Arc<std::sync::atomic::AtomicBool>,
    future: F,
) -> F::Output {
    NEVER_WAIT_FOR_INSTALL_LOCK.scope(held, future).await
}

/// The root of the workspace whose lockfile this install runs under, a
/// member's or the root's own, as the install discovered it.
pub fn active_workspace_root() -> Option<PathBuf> {
    ACTIVE_TARGET
        .try_with(|target| target.coordinator.root.clone())
        .ok()
        .or_else(|| {
            ACTIVE_TRANSACTION
                .try_with(|transaction| transaction.root.clone())
                .ok()
        })
}

/// The lockfile coordinator of the workspace mutation this task runs inside,
/// when that mutation is of the workspace at `root`: a recursive install
/// nested in it stages its importers there, for the mutation to commit with
/// its own, rather than committing a lockfile the mutation would replace.
/// A member install the mutation spawned onto its own task carries only the
/// target, whose coordinator is the mutation's.
pub(super) fn active_mutation_coordinator(
    root: &Path,
) -> Option<Arc<WorkspaceLockfileCoordinator>> {
    let same_root = |coordinator: &Arc<WorkspaceLockfileCoordinator>| {
        lpm_workspace::is_same_directory(&coordinator.root, root).then(|| Arc::clone(coordinator))
    };
    ACTIVE_TRANSACTION
        .try_with(|transaction| same_root(&transaction.coordinator))
        .ok()
        .flatten()
        .or_else(|| {
            ACTIVE_TARGET
                .try_with(|target| same_root(&target.coordinator))
                .ok()
                .flatten()
        })
}

pub fn active_install_root() -> Option<PathBuf> {
    ACTIVE_TARGET
        .try_with(|target| target.coordinator.root.clone())
        .ok()
        .or_else(|| ACTIVE_PROJECT_INSTALL_ROOT.try_with(Clone::clone).ok())
        .or_else(|| {
            ACTIVE_TRANSACTION
                .try_with(|transaction| transaction.root.clone())
                .ok()
        })
}

/// Run a read-only command (such as `lpm dedupe --check` / `--dry-run`) scoped
/// to `project_root` without creating `.lpm/` or `.install.lock` on disk.
pub async fn with_read_only_project_scope<F, T>(
    project_root: &Path,
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    let canonical_root = project_root.canonicalize().map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "failed to resolve project scope root {}: {error}",
                project_root.display()
            ),
        ))
    })?;
    ACTIVE_PROJECT_INSTALL_ROOT
        .scope(canonical_root, future)
        .await
}

/// Resolve the directory whose `.lpm/.install.lock` protects `project_dir`,
/// matching [`scope_member_install`]'s declared-member rule: the owning
/// workspace root if `project_dir` is the workspace root or a declared member,
/// otherwise `project_dir` itself. Returns `None` if workspace discovery or
/// member lookup fails so callers skip opportunistic mutations rather than
/// falling back to an unprotected member lock.
pub(crate) fn resolve_install_lock_root(project_dir: &Path) -> Option<PathBuf> {
    match find_workspace_root(project_dir) {
        Ok(Some(root)) => {
            if lpm_workspace::is_same_directory(&root, project_dir) {
                return Some(root);
            }
            match lpm_workspace::workspace_declares_member(&root, project_dir) {
                Ok(true) => Some(root),
                Ok(false) => Some(project_dir.to_path_buf()),
                Err(_) => None,
            }
        }
        Ok(None) => Some(project_dir.to_path_buf()),
        Err(_) => None,
    }
}

pub(crate) fn current_task_holds_exact_install_lock(lock_root: &Path) -> bool {
    let Ok(active_lock_root) = ACTIVE_INSTALL_LOCK_ROOT.try_with(Clone::clone) else {
        return false;
    };
    let Ok(canon_lock_root) = lock_root.canonicalize() else {
        return false;
    };
    canon_lock_root == active_lock_root
}

pub(crate) fn current_task_holds_install_lock_for(project_dir: &Path) -> bool {
    let Some(lock_root) = resolve_install_lock_root(project_dir) else {
        return false;
    };
    current_task_holds_exact_install_lock(&lock_root)
}

pub(crate) fn capture_active_install_lock_root() -> Option<PathBuf> {
    ACTIVE_INSTALL_LOCK_ROOT.try_with(Clone::clone).ok()
}

pub(crate) async fn scope_active_install_lock_root<F, T>(root: Option<PathBuf>, future: F) -> T
where
    F: Future<Output = T>,
{
    match root {
        Some(lock_root) => ACTIVE_INSTALL_LOCK_ROOT.scope(lock_root, future).await,
        None => future.await,
    }
}

pub async fn with_project_install_lock<F, T>(project_root: &Path, future: F) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    let canonical_root = project_root.canonicalize().map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "failed to resolve project lock root {}: {error}",
                project_root.display()
            ),
        ))
    })?;
    if let Ok(active_root) = ACTIVE_PROJECT_INSTALL_ROOT.try_with(Clone::clone) {
        if active_root != canonical_root {
            return Err(LpmError::Workspace(format!(
                "nested install transaction changed project root ({} -> {}); retry the command",
                active_root.display(),
                canonical_root.display(),
            )));
        }
        return future.await;
    }

    let project_directory =
        cap_std::fs::Dir::open_ambient_dir(&canonical_root, cap_std::ambient_authority()).map_err(
            |error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to open project lock root {}: {error}",
                        canonical_root.display()
                    ),
                ))
            },
        )?;
    let lock_directory =
        lpm_common::ProjectLockDirectory::open_or_create(&project_directory, &canonical_root)?;
    // The trust snapshots an install stages are written only once everything
    // the locked transaction holds, such as a workspace's lockfile, commits.
    let transaction = crate::trust_snapshot::scope_install(ACTIVE_PROJECT_INSTALL_ROOT.scope(
        canonical_root.clone(),
        ACTIVE_INSTALL_LOCK_ROOT.scope(canonical_root.clone(), async {
            super::host::install_host()
                .ensure_no_pending_release_transaction_for_install(&canonical_root, true)?;
            crate::install_recovery::scope(&canonical_root, project_directory, future).await
        }),
    ));
    if let Ok(held) = NEVER_WAIT_FOR_INSTALL_LOCK.try_with(Arc::clone) {
        return lpm_common::try_with_project_exclusive_lock_async(
            lock_directory,
            lpm_common::ProjectLockKind::Install,
            transaction,
        )
        .await?
        .ok_or_else(|| {
            held.store(true, std::sync::atomic::Ordering::Release);
            LpmError::Workspace(format!(
                "another install holds {}",
                canonical_root.display()
            ))
        });
    }
    lpm_common::with_project_exclusive_lock_async(
        lock_directory,
        lpm_common::ProjectLockKind::Install,
        transaction,
    )
    .await
}

pub(super) async fn scope<F, T>(
    coordinator: Arc<WorkspaceLockfileCoordinator>,
    importer: Arc<str>,
    future: F,
) -> T
where
    F: Future<Output = T>,
{
    let future = Box::pin(future);
    ACTIVE_TARGET
        .scope(
            WorkspaceLockfileTarget {
                coordinator,
                importer,
            },
            future,
        )
        .await
}

/// Captured workspace-lockfile task-local state so spawned multi-member worker
/// tasks inherit the active transaction/importer scope without re-acquiring
/// `.install.lock`.
pub(super) struct SpawnedMemberScope {
    target: Option<(Arc<WorkspaceLockfileCoordinator>, Arc<str>)>,
    project_install_root: Option<PathBuf>,
    install_lock_root: Option<PathBuf>,
}

pub(super) fn capture_spawned_member_scope(
    project_dir: &Path,
) -> Result<SpawnedMemberScope, LpmError> {
    let target = if let Ok((coordinator, importer)) = ACTIVE_TARGET.try_with(|target| {
        (
            Arc::clone(&target.coordinator),
            Arc::clone(&target.importer),
        )
    }) {
        Some((coordinator, importer))
    } else if let Ok((root, coordinator)) = ACTIVE_TRANSACTION.try_with(|transaction| {
        (
            transaction.root.clone(),
            Arc::clone(&transaction.coordinator),
        )
    }) {
        let importer = importer_key(&root, project_dir)?;
        Some((coordinator, Arc::<str>::from(importer)))
    } else {
        None
    };
    let project_install_root = ACTIVE_PROJECT_INSTALL_ROOT.try_with(Clone::clone).ok();
    let install_lock_root = ACTIVE_INSTALL_LOCK_ROOT.try_with(Clone::clone).ok();
    Ok(SpawnedMemberScope {
        target,
        project_install_root,
        install_lock_root,
    })
}

pub(super) async fn with_spawned_member_scope<F, T>(scope_ctx: SpawnedMemberScope, future: F) -> T
where
    F: Future<Output = T>,
{
    let inner = async move {
        match scope_ctx.target {
            Some((coordinator, importer)) => scope(coordinator, importer, future).await,
            None => future.await,
        }
    };
    let inner = scope_active_install_lock_root(scope_ctx.install_lock_root, inner);
    match scope_ctx.project_install_root {
        Some(root) => ACTIVE_PROJECT_INSTALL_ROOT.scope(root, inner).await,
        None => inner.await,
    }
}

pub async fn scope_member_install<F, T>(project_dir: &Path, future: F) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    scope_member_install_with_options(
        project_dir,
        future,
        true,
        false,
        false,
        super::FrozenLockfileMode::Never,
    )
    .await
}

pub async fn scope_member_install_with_options<F, T>(
    project_dir: &Path,
    future: F,
    require_projection: bool,
    allow_conflict_repair: bool,
    json_output: bool,
    frozen_lockfile: super::FrozenLockfileMode,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    scope_member_install_with_projection_requirement(
        project_dir,
        future,
        require_projection,
        allow_conflict_repair,
        json_output,
        frozen_lockfile,
    )
    .await
}

pub async fn scope_member_source_delivery<F, T>(
    project_dir: &Path,
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    scope_member_install_with_projection_requirement(
        project_dir,
        future,
        false,
        true,
        false,
        super::FrozenLockfileMode::Never,
    )
    .await
}

async fn scope_member_install_with_projection_requirement<F, T>(
    project_dir: &Path,
    future: F,
    require_projection: bool,
    allow_conflict_repair: bool,
    json_output: bool,
    frozen_lockfile: super::FrozenLockfileMode,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    let future = Box::pin(future);
    if active() {
        return future.await;
    }
    // The command that opened this transaction verified what it loaded, if it
    // runs inside `scope_verification`. Verifying now would fill rows the
    // coordinator already snapshotted unfilled, so the install would build its
    // tree from those while its write recorded the answers; unverified rows
    // keep the older lockfile version instead, and the next install repairs.
    if let Ok((root, coordinator)) = ACTIVE_TRANSACTION.try_with(|transaction| {
        (
            transaction.root.clone(),
            Arc::clone(&transaction.coordinator),
        )
    }) {
        let importer = importer_key(&root, project_dir)?;
        return scope(coordinator, Arc::<str>::from(importer), future).await;
    }
    if let Ok(root) = ACTIVE_PROJECT_INSTALL_ROOT.try_with(Clone::clone) {
        // A caller already holds the project lock, so verify under it before
        // the install reads the lockfile.
        super::lockfile_libc::verify_in_transaction(&root, &[]).await;
        return future.await;
    }
    let workspace_root = match find_workspace_root(project_dir)? {
        Some(root)
            if lpm_workspace::is_same_directory(&root, project_dir)
                || lpm_workspace::workspace_declares_member(&root, project_dir)
                    .map_err(|error| LpmError::Workspace(error.to_string()))? =>
        {
            Some(root)
        }
        _ => None,
    };
    let Some(workspace_root) = workspace_root else {
        let transaction = async {
            if let Some(root) = find_workspace_root(project_dir)?
                && (lpm_workspace::is_same_directory(&root, project_dir)
                    || lpm_workspace::workspace_declares_member(&root, project_dir)
                        .map_err(|error| LpmError::Workspace(error.to_string()))?)
            {
                return Err(LpmError::Workspace(format!(
                    "a workspace rooted at {} appeared while waiting for the install transaction; retry the command",
                    root.display(),
                )));
            }
            super::lockfile_libc::verify_in_transaction(project_dir, &[]).await;
            ACTIVE_STANDALONE_TRANSACTIONS
                .scope(StagedManifestTransactions::default(), async {
                    let result = future.await?;
                    commit_pending_standalone_manifest_transactions()?;
                    Ok(result)
                })
                .await
        };
        return with_project_install_lock(project_dir, transaction).await;
    };
    let transaction = async {
        let workspace = discover_workspace(project_dir)?
            .ok_or_else(|| workspace_changed_while_waiting(&workspace_root, None))?;
        if workspace.root != workspace_root {
            return Err(workspace_changed_while_waiting(
                &workspace_root,
                Some(&workspace.root),
            ));
        }
        let importer = importer_key(&workspace.root, project_dir)?;
        let legacy_importers = workspace
            .members
            .iter()
            .map(|member| {
                importer_key(&workspace.root, &member.path).map(|key| (key, member.path.clone()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let legacy_lockfiles = legacy_lockfile_paths(&legacy_importers);
        let has_any_lockfile = || {
            workspace.root.join(lpm_lockfile::LOCKFILE_NAME).is_file()
                || legacy_importers
                    .iter()
                    .any(|(_, path)| path.join(lpm_lockfile::LOCKFILE_NAME).is_file())
        };
        let member_frozen = frozen_lockfile == super::FrozenLockfileMode::Always
            || (frozen_lockfile == super::FrozenLockfileMode::Auto
                && super::install_running_in_ci()
                && decide_auto_frozen(&workspace.root, has_any_lockfile()));
        let initial_lockfile_fingerprint = (!member_frozen)
            .then(|| capture_workspace_lockfile_fingerprint(&workspace.root, allow_conflict_repair))
            .transpose()?;
        super::lockfile_libc::verify_in_transaction(&workspace.root, &legacy_lockfiles).await;
        let coordinator = Arc::new(
            WorkspaceLockfileCoordinator::new_with_conflict_repair_and_guard(
                &workspace.root,
                &legacy_importers,
                allow_conflict_repair,
                json_output,
                initial_lockfile_fingerprint,
            )?,
        );
        if !member_frozen && allow_conflict_repair {
            coordinator.validate_conflict_targets(std::iter::once(importer.as_str()))?;
            coordinator.emit_pending_conflict_notice();
        }
        let transaction_root = workspace.root.clone();
        let (result, remove_legacy_importers) = ACTIVE_TRANSACTION
            .scope(
                WorkspaceLockfileTransaction {
                    root: transaction_root,
                    coordinator: Arc::clone(&coordinator),
                    manifest_transactions: StagedManifestTransactions::default(),
                },
                async {
                    let result = scope(
                        Arc::clone(&coordinator),
                        Arc::<str>::from(importer.as_str()),
                        future,
                    )
                    .await?;
                    // Verify all staged manifest guards BEFORE publishing the shared
                    // lockfile, keeping them wrapped in `StagedManifestTransactions` so
                    // any lockfile commit failure still rolls back manifests in LIFO order.
                    let mut staged_transactions = take_verified_pending_manifest_transactions()?;
                    let has_staged_projection = !coordinator
                        .staged
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_empty();
                    let remove_legacy_importers = if require_projection || has_staged_projection {
                        coordinator.commit(std::slice::from_ref(&importer))?
                    } else {
                        false
                    };
                    staged_transactions.commit_all();
                    Ok::<_, LpmError>((result, remove_legacy_importers))
                },
            )
            .await?;
        if remove_legacy_importers {
            remove_member_lockfiles(
                &workspace.root,
                coordinator.initial_root_symlink_target(),
                &legacy_importers,
            );
        }
        Ok(result)
    };
    with_project_install_lock(&workspace_root, transaction).await
}

pub async fn scope_member_project_mutation<F, T>(
    project_dir: &Path,
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    let future = Box::pin(future);
    if ACTIVE_TRANSACTION.try_with(|_| ()).is_ok()
        || ACTIVE_PROJECT_INSTALL_ROOT.try_with(|_| ()).is_ok()
    {
        return future.await;
    }

    let expected_workspace_root = find_workspace_root(project_dir)?;
    let lock_root = expected_workspace_root
        .as_deref()
        .unwrap_or(project_dir)
        .to_path_buf();
    let transaction = async {
        let current_workspace_root = find_workspace_root(project_dir)?;
        if current_workspace_root != expected_workspace_root {
            return Err(workspace_changed_while_waiting(
                expected_workspace_root.as_deref().unwrap_or(project_dir),
                current_workspace_root.as_deref(),
            ));
        }
        future.await
    };
    with_project_install_lock(&lock_root, transaction).await
}

pub async fn scope_workspace_mutation<F, T>(
    cwd: &Path,
    project_dirs: &[PathBuf],
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    scope_workspace_transaction(cwd, project_dirs, true, false, future).await
}

pub async fn scope_workspace_mutation_with_json<F, T>(
    cwd: &Path,
    project_dirs: &[PathBuf],
    json_output: bool,
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    scope_workspace_transaction(cwd, project_dirs, true, json_output, future).await
}

pub async fn scope_workspace_mutation_if_present<F, T>(
    cwd: &Path,
    project_dirs: &[PathBuf],
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    scope_workspace_transaction(cwd, project_dirs, false, false, future).await
}

pub async fn scope_workspace_mutation_if_present_with_json<F, T>(
    cwd: &Path,
    project_dirs: &[PathBuf],
    json_output: bool,
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    scope_workspace_transaction(cwd, project_dirs, false, json_output, future).await
}

async fn scope_workspace_transaction<F, T>(
    cwd: &Path,
    project_dirs: &[PathBuf],
    require_projections: bool,
    json_output: bool,
    future: F,
) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    let future = Box::pin(future);
    if ACTIVE_TRANSACTION.try_with(|_| ()).is_ok()
        || ACTIVE_PROJECT_INSTALL_ROOT.try_with(|_| ()).is_ok()
    {
        return future.await;
    }

    let Some(workspace_root) = find_workspace_root(cwd)? else {
        let transaction = async {
            if let Some(root) = find_workspace_root(cwd)? {
                return Err(LpmError::Workspace(format!(
                    "a workspace rooted at {} appeared while waiting for the install transaction; retry the command",
                    root.display(),
                )));
            }
            super::lockfile_libc::verify_in_transaction(cwd, &[]).await;
            future.await
        };
        return with_project_install_lock(cwd, transaction).await;
    };

    let transaction = async {
        let workspace = discover_workspace(cwd)?
            .ok_or_else(|| workspace_changed_while_waiting(&workspace_root, None))?;
        if workspace.root != workspace_root {
            return Err(workspace_changed_while_waiting(
                &workspace_root,
                Some(&workspace.root),
            ));
        }
        let target_importers = project_dirs
            .iter()
            .map(|project_dir| importer_key(&workspace.root, project_dir))
            .collect::<Result<Vec<_>, _>>()?;
        let required_importers = if require_projections {
            target_importers.clone()
        } else {
            Vec::new()
        };
        let legacy_importers = workspace
            .members
            .iter()
            .map(|member| {
                importer_key(&workspace.root, &member.path).map(|key| (key, member.path.clone()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let legacy_lockfiles = legacy_lockfile_paths(&legacy_importers);
        let initial_lockfile_fingerprint = Some(capture_workspace_lockfile_fingerprint(
            &workspace.root,
            true,
        )?);
        super::lockfile_libc::verify_in_transaction(&workspace.root, &legacy_lockfiles).await;
        let coordinator = Arc::new(
            WorkspaceLockfileCoordinator::new_with_conflict_repair_and_guard(
                &workspace.root,
                &legacy_importers,
                true,
                json_output,
                initial_lockfile_fingerprint,
            )?,
        );
        coordinator.validate_conflict_targets(target_importers.iter().map(String::as_str))?;
        coordinator.emit_pending_conflict_notice();
        let (result, remove_legacy_importers) = ACTIVE_TRANSACTION
            .scope(
                WorkspaceLockfileTransaction {
                    root: workspace.root.clone(),
                    coordinator: Arc::clone(&coordinator),
                    manifest_transactions: StagedManifestTransactions::default(),
                },
                async {
                    let result = future.await?;
                    let mut staged_transactions = take_verified_pending_manifest_transactions()?;
                    let remove_legacy_importers = coordinator.commit(&required_importers)?;
                    staged_transactions.commit_all();
                    Ok::<(T, bool), LpmError>((result, remove_legacy_importers))
                },
            )
            .await?;
        if remove_legacy_importers {
            remove_member_lockfiles(
                &workspace.root,
                coordinator.initial_root_symlink_target(),
                &legacy_importers,
            );
        }
        Ok(result)
    };
    with_project_install_lock(&workspace_root, transaction).await
}

fn find_workspace_root(project_dir: &Path) -> Result<Option<PathBuf>, LpmError> {
    lpm_workspace::find_workspace_root(project_dir)
        .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))
}

fn discover_workspace(project_dir: &Path) -> Result<Option<lpm_workspace::Workspace>, LpmError> {
    lpm_workspace::discover_workspace(project_dir)
        .map_err(|error| LpmError::Workspace(format!("workspace discovery failed: {error}")))
}

fn workspace_changed_while_waiting(expected: &Path, actual: Option<&Path>) -> LpmError {
    let actual = actual.map_or_else(|| "none".to_string(), |root| root.display().to_string());
    LpmError::Workspace(format!(
        "workspace root changed while waiting for the install transaction ({} -> {actual}); retry the command",
        expected.display(),
    ))
}

pub fn commit_manifest_transaction(transaction: crate::manifest_tx::ManifestTransaction) {
    let mut transaction = Some(transaction);
    let staged = ACTIVE_TRANSACTION
        .try_with(|workspace| {
            if let Some(transaction) = transaction.take() {
                workspace.manifest_transactions.push(transaction);
            }
        })
        .is_ok()
        || ACTIVE_STANDALONE_TRANSACTIONS
            .try_with(|standalone| {
                if let Some(transaction) = transaction.take() {
                    standalone.push(transaction);
                }
            })
            .is_ok();
    if !staged && let Some(transaction) = transaction {
        transaction.commit();
    }
}

pub fn commit_manifest_transaction_checked(
    transaction: crate::manifest_tx::ManifestTransaction,
) -> Result<(), LpmError> {
    transaction.verify_guarded_paths().map_err(|error| {
        LpmError::ProjectFile(format!(
            "project files changed during the transaction: {error}"
        ))
    })?;
    let mut transaction = Some(transaction);
    let staged = ACTIVE_TRANSACTION
        .try_with(|workspace| {
            if let Some(transaction) = transaction.take() {
                workspace.manifest_transactions.push(transaction);
            }
        })
        .is_ok()
        || ACTIVE_STANDALONE_TRANSACTIONS
            .try_with(|standalone| {
                if let Some(transaction) = transaction.take() {
                    standalone.push(transaction);
                }
            })
            .is_ok();
    if !staged && let Some(transaction) = transaction {
        transaction.commit();
    }
    Ok(())
}

fn verify_staged_transactions(
    mut transactions: Vec<crate::manifest_tx::ManifestTransaction>,
) -> Result<StagedManifestTransactions, LpmError> {
    for idx in 0..transactions.len() {
        if let Err(error) =
            transactions[idx].verify_guarded_paths_against_next(&transactions[idx + 1..])
        {
            while let Some(transaction) = transactions.pop() {
                drop(transaction);
            }
            return Err(LpmError::ProjectFile(format!(
                "project files changed during the transaction: {error}"
            )));
        }
    }
    Ok(StagedManifestTransactions(Mutex::new(transactions)))
}

fn verify_and_commit_transactions(
    transactions: Vec<crate::manifest_tx::ManifestTransaction>,
) -> Result<(), LpmError> {
    let mut verified = verify_staged_transactions(transactions)?;
    verified.commit_all();
    Ok(())
}

fn take_verified_pending_manifest_transactions() -> Result<StagedManifestTransactions, LpmError> {
    ACTIVE_TRANSACTION
        .with(|workspace| verify_staged_transactions(workspace.manifest_transactions.take()))
}

fn commit_pending_standalone_manifest_transactions() -> Result<(), LpmError> {
    ACTIVE_STANDALONE_TRANSACTIONS
        .with(|standalone| verify_and_commit_transactions(standalone.take()))
}

/// The frozen preflight a recursive install runs before any hook, for the
/// workspace projects `targets` names by directory, as the workspace
/// discovered it, and manifest: `lpm.lock` needs no migration, holds no
/// removed importer, and holds each target with a manifest that matches.
pub(super) fn validate_frozen_preflight_for_projects(
    workspace: &lpm_workspace::Workspace,
    targets: &[(&Path, &lpm_workspace::PackageJson)],
    resolution_mode_override: Option<lpm_resolver::ResolutionMode>,
) -> Result<(), LpmError> {
    let legacy_importers = workspace
        .members
        .iter()
        .map(|member| {
            importer_key(&workspace.root, &member.path).map(|key| (key, member.path.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let coordinator = WorkspaceLockfileCoordinator::new(&workspace.root, &legacy_importers)?;
    let importers = targets
        .iter()
        .map(|(dir, package)| importer_key(&workspace.root, dir).map(|key| (key, *package)))
        .collect::<Result<Vec<_>, _>>()?;
    let importers: Vec<(&str, &lpm_workspace::PackageJson)> = importers
        .iter()
        .map(|(key, package)| (key.as_str(), *package))
        .collect();
    let global_config = lpm_cli_config::GlobalConfig::load_checked().ok();
    let global_auto_install_peers = global_config
        .as_ref()
        .and_then(|config| config.get_bool("auto-install-peers"));
    coordinator.validate_frozen_preflight_for_targets(
        workspace,
        &importers,
        global_auto_install_peers,
        resolution_mode_override,
        global_config.as_ref(),
    )
}

/// Whether `Auto` freezes this command's installs in each workspace, by
/// root, as the command decided before any of its installs could write the
/// workspace's first lockfile.
static AUTO_FROZEN_DECISIONS: std::sync::LazyLock<Mutex<std::collections::HashMap<PathBuf, bool>>> =
    std::sync::LazyLock::new(Default::default);

/// Records, the first time this command asks for the workspace at `root`,
/// whether `Auto` freezes its installs (`has_lockfile`), and returns the
/// decision the command keeps: a member install that writes the workspace's
/// first lockfile doesn't freeze the installs after it.
pub(super) fn decide_auto_frozen(root: &Path, has_lockfile: bool) -> bool {
    *AUTO_FROZEN_DECISIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(crate::workspace_discovery_cache::canonicalize_or_original(
            root,
        ))
        .or_insert(has_lockfile)
}

/// The decision [`decide_auto_frozen`] recorded for the workspace at
/// `root`, if this command made one.
pub(super) fn recorded_auto_frozen(root: &Path) -> Option<bool> {
    AUTO_FROZEN_DECISIONS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&crate::workspace_discovery_cache::canonicalize_or_original(
            root,
        ))
        .copied()
}

/// Whether `Auto` freezes the member install running here in CI: the
/// command's decision for its workspace, or else whether the workspace had
/// a lockfile when its transaction began, as a recursive install decides.
/// `None` outside a member install.
pub(super) fn active_workspace_freezes_auto() -> Option<bool> {
    ACTIVE_TARGET
        .try_with(|target| {
            let coordinator = &target.coordinator;
            // Once per transaction, shared by all its targets.
            *coordinator.auto_frozen.get_or_init(|| {
                let root =
                    crate::workspace_discovery_cache::canonicalize_or_original(&coordinator.root);
                AUTO_FROZEN_DECISIONS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&root)
                    .copied()
                    .unwrap_or_else(|| {
                        coordinator.existing_read().is_some()
                            || coordinator
                                .dropped_existing_summary
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_some()
                    })
            })
        })
        .ok()
}

pub(super) fn importer_key(root: &Path, target: &Path) -> Result<String, LpmError> {
    let relative = target.strip_prefix(root).map_err(|_| {
        LpmError::Internal(format!(
            "workspace target {} is outside root {}",
            target.display(),
            root.display()
        ))
    })?;
    let mut importer = String::new();
    for component in relative.components() {
        let value = component.as_os_str().to_str().ok_or_else(|| {
            LpmError::Workspace(format!(
                "workspace target {} is not valid UTF-8",
                target.display()
            ))
        })?;
        if value.contains('\\') {
            return Err(LpmError::Workspace(format!(
                "workspace member directory '{}' contains a backslash (`\\`), which is not supported in workspace paths",
                relative.display()
            )));
        }
        if !importer.is_empty() {
            importer.push('/');
        }
        importer.push_str(value);
    }
    if importer.is_empty() {
        importer.push('.');
    }
    Ok(importer)
}

pub(super) fn remove_member_lockfiles(
    workspace_root: &Path,
    initial_root_symlink_target: Option<&Path>,
    importers: &[(String, PathBuf)],
) {
    let root_lockfile = workspace_root.join(lpm_lockfile::LOCKFILE_NAME);
    let current_symlink_target = std::fs::symlink_metadata(&root_lockfile)
        .ok()
        .filter(lpm_common::is_symlink_or_junction)
        .and_then(|_| std::fs::canonicalize(&root_lockfile).ok());
    for (_, member_path) in importers {
        for name in [
            lpm_lockfile::LOCKFILE_NAME,
            lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME,
        ] {
            let path = member_path.join(name);
            if std::fs::canonicalize(&path).ok().is_some_and(|canon| {
                initial_root_symlink_target == Some(canon.as_path())
                    || current_symlink_target.as_deref() == Some(canon.as_path())
            }) {
                continue;
            }
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %path.display(), %error, "failed to remove obsolete member lockfile");
            }
        }
    }
}

pub(super) fn active() -> bool {
    ACTIVE_TARGET.try_with(|_| ()).is_ok()
}

pub(super) fn lazy_recorded_locked_integrities()
-> Result<Option<Arc<super::LockedIntegrities>>, LpmError> {
    let Ok(result) = ACTIVE_TARGET.try_with(|target| {
        let coord = &target.coordinator;
        coord
            .recorded_locked_integrities
            .get_or_init(|| {
                let existing_guard = coord.existing_read();
                let Some(existing) = existing_guard.as_ref() else {
                    return Ok(None);
                };
                super::LockedIntegrities::from_recorded_lockfile(existing.as_lockfile()).map_err(
                    |error| match error {
                        LpmError::Lockfile(message) => message,
                        other => other.to_string(),
                    },
                )
            })
            .clone()
    }) else {
        return Ok(None);
    };
    result.map_err(LpmError::Lockfile)
}

pub fn read_metadata_shared(
    fallback_path: &Path,
) -> Result<Arc<lpm_lockfile::Lockfile>, lpm_lockfile::LockfileError> {
    if let Ok(result) = ACTIVE_TARGET.try_with(|target| {
        target
            .coordinator
            .projection_metadata_shared(&target.importer)
    }) {
        return result;
    }
    if let Some(repaired) = get_standalone_repaired(fallback_path) {
        return Ok(repaired);
    }
    lpm_lockfile::Lockfile::read_shared(fallback_path)
}

pub(crate) fn active_existing_publish_times() -> Option<Arc<WorkspacePublishTimeMap>> {
    ACTIVE_TARGET
        .try_with(|target| target.coordinator.existing_publish_times())
        .ok()
        .or_else(|| {
            ACTIVE_TRANSACTION
                .try_with(|transaction| transaction.coordinator.existing_publish_times())
                .ok()
        })
}

pub fn read_full_shared(
    fallback_path: &Path,
) -> Result<Arc<lpm_lockfile::Lockfile>, lpm_lockfile::LockfileError> {
    if let Ok(result) =
        ACTIVE_TARGET.try_with(|target| target.coordinator.projection_shared(&target.importer))
    {
        return result;
    }
    if let Some(repaired) = get_standalone_repaired(fallback_path) {
        return Ok(repaired);
    }
    lpm_lockfile::Lockfile::read_shared(fallback_path)
}

pub fn with_package_rows<R>(
    fallback_path: &Path,
    inspect: impl FnOnce(Arc<lpm_lockfile::Lockfile>, &[&lpm_lockfile::LockedPackage]) -> R,
) -> Result<R, lpm_lockfile::LockfileError> {
    if ACTIVE_TARGET.try_with(|_| ()).is_ok() {
        return ACTIVE_TARGET.with(|target| {
            target
                .coordinator
                .with_projection_packages(&target.importer, inspect)
        });
    }
    let lockfile = if let Some(repaired) = get_standalone_repaired(fallback_path) {
        repaired
    } else {
        lpm_lockfile::Lockfile::read_shared(fallback_path)?
    };
    let packages = lockfile.packages.iter().collect::<Vec<_>>();
    Ok(inspect(Arc::clone(&lockfile), &packages))
}

pub fn package_count(fallback_path: &Path) -> Result<usize, lpm_lockfile::LockfileError> {
    with_package_rows(fallback_path, |_, packages| packages.len())
}

pub fn read_project(
    project_dir: &Path,
) -> Result<lpm_lockfile::Lockfile, lpm_lockfile::LockfileError> {
    if let Ok(lockfile) =
        ACTIVE_TARGET.try_with(|target| target.coordinator.projection(&target.importer))
    {
        return lockfile;
    }
    if let Ok(result) = ACTIVE_TRANSACTION.try_with(|transaction| {
        let importer = importer_key(&transaction.root, project_dir)
            .map_err(|error| lpm_lockfile::LockfileError::Io(error.to_string()))?;
        transaction.coordinator.projection(&importer)
    }) {
        return result;
    }
    if let Some(repaired) = get_standalone_repaired(&project_dir.join(lpm_lockfile::LOCKFILE_NAME))
    {
        return Ok(repaired.as_ref().clone());
    }
    lpm_lockfile::Lockfile::read_project_view(project_dir)
}

pub fn read_project_metadata_shared(
    project_dir: &Path,
) -> Result<Arc<lpm_lockfile::Lockfile>, lpm_lockfile::LockfileError> {
    if let Ok(lockfile) = ACTIVE_TARGET.try_with(|target| {
        target
            .coordinator
            .projection_metadata_shared(&target.importer)
    }) {
        return lockfile;
    }
    if let Ok(result) = ACTIVE_TRANSACTION.try_with(|transaction| {
        let importer = importer_key(&transaction.root, project_dir)
            .map_err(|error| lpm_lockfile::LockfileError::Io(error.to_string()))?;
        transaction
            .coordinator
            .projection_metadata_shared(&importer)
    }) {
        return result;
    }
    if let Some(repaired) = get_standalone_repaired(&project_dir.join(lpm_lockfile::LOCKFILE_NAME))
    {
        return Ok(repaired);
    }
    lpm_lockfile::Lockfile::read_project_metadata_view(project_dir).map(Arc::new)
}

fn lockfiles_equal_ignoring_version(
    left: &lpm_lockfile::Lockfile,
    right: &lpm_lockfile::Lockfile,
) -> bool {
    let lpm_lockfile::Lockfile {
        metadata:
            lpm_lockfile::LockfileMetadata {
                lockfile_version: _,
                resolved_with: left_resolved_with,
                auto_isolated_peer_conflicts: left_auto_isolated,
                scoped_peers: left_scoped_peers,
            },
        importers: left_importers,
        patches: left_patches,
        catalogs: left_catalogs,
        provenance: left_provenance,
        packages: left_packages,
        workspace_packages: left_workspace_packages,
        root_aliases: left_root_aliases,
        root_resolutions: left_root_resolutions,
        ambient_peer_installs: left_ambient_peer_installs,
        removed_peers: left_removed_peers,
        runtimes: left_runtimes,
    } = left;
    let lpm_lockfile::Lockfile {
        metadata:
            lpm_lockfile::LockfileMetadata {
                lockfile_version: _,
                resolved_with: right_resolved_with,
                auto_isolated_peer_conflicts: right_auto_isolated,
                scoped_peers: right_scoped_peers,
            },
        importers: right_importers,
        patches: right_patches,
        catalogs: right_catalogs,
        provenance: right_provenance,
        packages: right_packages,
        workspace_packages: right_workspace_packages,
        root_aliases: right_root_aliases,
        root_resolutions: right_root_resolutions,
        ambient_peer_installs: right_ambient_peer_installs,
        removed_peers: right_removed_peers,
        runtimes: right_runtimes,
    } = right;
    left_resolved_with == right_resolved_with
        && left_auto_isolated == right_auto_isolated
        && left_scoped_peers == right_scoped_peers
        && left_importers == right_importers
        && left_patches == right_patches
        && left_catalogs == right_catalogs
        && left_provenance == right_provenance
        && left_packages == right_packages
        && left_workspace_packages == right_workspace_packages
        && left_root_aliases == right_root_aliases
        && left_root_resolutions == right_root_resolutions
        && left_ambient_peer_installs == right_ambient_peer_installs
        && left_removed_peers == right_removed_peers
        && left_runtimes == right_runtimes
}

pub fn project_lockfile_unchanged(
    project_dir: &Path,
    expected: Option<&lpm_lockfile::Lockfile>,
) -> Result<bool, lpm_lockfile::LockfileError> {
    let current = match read_project(project_dir) {
        Ok(lockfile) => Some(lockfile),
        Err(lpm_lockfile::LockfileError::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    match (current.as_ref(), expected) {
        (Some(current), Some(expected)) => Ok(lockfiles_equal_ignoring_version(current, expected)),
        (None, None) => Ok(true),
        _ => Ok(false),
    }
}

pub fn mutation_active() -> bool {
    ACTIVE_TRANSACTION.try_with(|_| ()).is_ok()
}

pub fn exists(fallback_path: &Path) -> bool {
    ACTIVE_TARGET
        .try_with(|target| {
            target
                .coordinator
                .projection_metadata_shared(&target.importer)
                .is_ok()
        })
        .unwrap_or_else(|_| lpm_lockfile::Lockfile::exists(fallback_path))
}

pub(super) fn has_migrated_staging() -> bool {
    ACTIVE_TARGET
        .try_with(|target| target.coordinator.migrated_staging.is_some())
        .or_else(|_| {
            ACTIVE_TRANSACTION
                .try_with(|transaction| transaction.coordinator.migrated_staging.is_some())
        })
        .unwrap_or(false)
}

pub(super) fn active_migrated_direct_pins() -> Option<BTreeMap<String, String>> {
    ACTIVE_TARGET
        .try_with(|target| {
            let all = target.coordinator.migrated_direct_pins.as_deref()?;
            all.get(target.importer.as_ref()).cloned()
        })
        .ok()
        .flatten()
}

pub(super) fn active_importer_key() -> Option<String> {
    ACTIVE_TARGET
        .try_with(|target| target.importer.to_string())
        .ok()
}

pub(super) fn register_inherited_root_patches(keys: impl IntoIterator<Item = String>) {
    let _ = ACTIVE_TARGET.try_with(|target| {
        let mut guard = target
            .coordinator
            .inherited_root_patch_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(target.importer.to_string()).or_default();
        entry.clear();
        entry.extend(keys);
    });
}

pub(super) enum RootImporterPatchState {
    Present(Option<String>, lpm_lockfile::LockfilePatches),
    MissingRootImporter,
    Unavailable,
}

pub(super) fn existing_root_importer_patch_state(
    workspace_root_dir: Option<&Path>,
) -> RootImporterPatchState {
    let extract = |lockfile: &lpm_lockfile::Lockfile| match lockfile.importers.get(".") {
        Some(root) => {
            let patches = if !root.patches.is_empty() {
                root.patches.clone()
            } else {
                lockfile.patches.clone()
            };
            RootImporterPatchState::Present(root.patches_fingerprint.clone(), patches)
        }
        None => RootImporterPatchState::MissingRootImporter,
    };
    if let Ok(result) = ACTIVE_TARGET.try_with(|target| {
        let existing_guard = target.coordinator.existing_read();
        match existing_guard.as_ref() {
            Some(existing) => extract(existing.as_lockfile()),
            None => RootImporterPatchState::Unavailable,
        }
    }) {
        return result;
    }
    let Some(root_dir) = workspace_root_dir else {
        return RootImporterPatchState::Unavailable;
    };
    let root_lock_path = root_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let Ok(lockfile) = lpm_lockfile::Lockfile::read_shared(&root_lock_path) else {
        return RootImporterPatchState::Unavailable;
    };
    extract(&lockfile)
}

pub(super) fn existing_root_importer_patches(
    workspace_root_dir: Option<&Path>,
) -> Option<(Option<String>, lpm_lockfile::LockfilePatches)> {
    match existing_root_importer_patch_state(workspace_root_dir) {
        RootImporterPatchState::Present(fp, patches) => Some((fp, patches)),
        RootImporterPatchState::MissingRootImporter | RootImporterPatchState::Unavailable => None,
    }
}

/// Pre-resolved patch base-directory and deferral context for one project
/// install pass, avoiding repeated ancestor/manifest walks per patch key.
pub(super) struct PatchBaseContext {
    project_dir: PathBuf,
    is_root_importer: bool,
    root_dir: Option<PathBuf>,
    inherited_root_keys: BTreeSet<String>,
}

impl PatchBaseContext {
    pub(super) fn for_project(project_dir: &Path) -> Self {
        if let Ok(ctx) = ACTIVE_TARGET.try_with(|target| {
            let is_root = target.importer.as_ref() == ".";
            let keys = target
                .coordinator
                .inherited_root_patch_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(target.importer.as_ref())
                .cloned()
                .unwrap_or_default();
            Self {
                project_dir: project_dir.to_path_buf(),
                is_root_importer: is_root,
                root_dir: (!keys.is_empty()).then(|| target.coordinator.root.clone()),
                inherited_root_keys: keys,
            }
        }) {
            return ctx;
        }
        let Some(found) =
            crate::workspace_discovery_cache::find_declared_member_workspace_with_root_patches(
                project_dir,
            )
        else {
            return Self {
                project_dir: project_dir.to_path_buf(),
                is_root_importer: false,
                root_dir: None,
                inherited_root_keys: BTreeSet::new(),
            };
        };
        let root_dir = found.root_dir().to_path_buf();
        let own_pkg_owned;
        let own_patches = match &found {
            crate::workspace_discovery_cache::DeclaredMemberRootPatches::Scoped(ws) => {
                let canon = crate::workspace_discovery_cache::canonicalize_or_original(project_dir);
                ws.members
                    .iter()
                    .find(|m| {
                        m.path == project_dir
                            || crate::workspace_discovery_cache::canonicalize_or_original(&m.path)
                                == canon
                    })
                    .and_then(|m| m.package.lpm.as_ref())
                    .map(|lpm| &lpm.patched_dependencies)
            }
            crate::workspace_discovery_cache::DeclaredMemberRootPatches::Standalone(_, _) => {
                own_pkg_owned = lpm_workspace::read_package_json(&project_dir.join("package.json"))
                    .ok()
                    .and_then(|pkg| pkg.lpm);
                own_pkg_owned.as_ref().map(|lpm| &lpm.patched_dependencies)
            }
        };
        let inherited_root_keys: BTreeSet<String> = found
            .root_patches()
            .keys()
            .filter(|key| own_patches.is_none_or(|own| !own.contains_key(*key)))
            .cloned()
            .collect();
        Self {
            project_dir: project_dir.to_path_buf(),
            is_root_importer: false,
            root_dir: (!inherited_root_keys.is_empty()).then_some(root_dir),
            inherited_root_keys,
        }
    }

    pub(super) fn patch_base_dir(&self, key: &str) -> &Path {
        if self.inherited_root_keys.contains(key)
            && let Some(root) = self.root_dir.as_deref()
        {
            return root;
        }
        &self.project_dir
    }

    pub(super) fn is_deferred(&self, key: &str) -> bool {
        self.is_root_importer || self.inherited_root_keys.contains(key)
    }
}

#[cfg(test)]
pub(super) fn patch_base_dir(project_dir: &Path, key: &str) -> PathBuf {
    PatchBaseContext::for_project(project_dir)
        .patch_base_dir(key)
        .to_path_buf()
}

pub(super) fn is_active_target_root_patch_deferred(key: &str) -> bool {
    ACTIVE_TARGET
        .try_with(|target| {
            if target.importer.as_ref() == "." {
                return true;
            }
            let guard = target
                .coordinator
                .inherited_root_patch_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get(target.importer.as_ref())
                .is_some_and(|keys| keys.contains(key))
        })
        .unwrap_or(false)
}

#[cfg(test)]
pub(super) fn is_workspace_root_patch_deferred(project_dir: &Path, key: &str) -> bool {
    PatchBaseContext::for_project(project_dir).is_deferred(key)
}

pub(super) fn record_matched_root_patch(selector: &str) {
    let _ = ACTIVE_TARGET.try_with(|target| {
        target
            .coordinator
            .matched_root_patches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(selector.to_owned());
    });
}

impl WorkspaceLockfileCoordinator {
    pub(super) fn has_matched_root_patch(&self, selector: &str) -> bool {
        self.matched_root_patches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(selector)
    }
}

pub(super) fn with_existing_projection_packages<R>(
    fallback_path: &Path,
    inspect: impl FnOnce(&lpm_lockfile::Lockfile, &[&lpm_lockfile::LockedPackage]) -> R,
) -> Option<R> {
    let mut inspect = Some(inspect);
    if let Ok(result) = ACTIVE_TARGET.try_with(|target| {
        let inspect = inspect.take().expect("inspect closure available");
        target
            .coordinator
            .with_projection_packages(&target.importer, |metadata, packages| {
                inspect(&metadata, packages)
            })
            .ok()
    }) {
        return result;
    }
    let inspect = inspect.take().expect("inspect closure available");
    let lockfile = if let Some(repaired) = get_standalone_repaired(fallback_path) {
        repaired
    } else {
        lpm_lockfile::Lockfile::read_shared(fallback_path).ok()?
    };
    let packages: Vec<&lpm_lockfile::LockedPackage> = lockfile.packages.iter().collect();
    Some(inspect(&lockfile, &packages))
}

/// Inspect all previously locked packages across the active workspace union (or
/// standalone lockfile) without materializing a per-importer projection.
pub(super) fn with_existing_workspace_packages<R>(
    fallback_path: &Path,
    inspect: impl FnOnce(&[&lpm_lockfile::LockedPackage]) -> R,
) -> Option<R> {
    fn collect_packages(lockfile: &lpm_lockfile::Lockfile) -> Vec<&lpm_lockfile::LockedPackage> {
        lockfile
            .packages
            .iter()
            .chain(lockfile.workspace_packages.values())
            .collect()
    }
    let mut inspect = Some(inspect);
    if let Ok(result) = ACTIVE_TARGET.try_with(|target| {
        let existing_guard = target.coordinator.existing_read();
        let existing = existing_guard
            .as_ref()
            .or(target.coordinator.migrated_staging.as_ref())?;
        let packages = collect_packages(existing.as_lockfile());
        let inspect = inspect.take().expect("inspect closure available");
        Some(inspect(&packages))
    }) {
        return result;
    }
    if let Ok(result) = ACTIVE_TRANSACTION.try_with(|transaction| {
        let existing_guard = transaction.coordinator.existing_read();
        let existing = existing_guard
            .as_ref()
            .or(transaction.coordinator.migrated_staging.as_ref())?;
        let packages = collect_packages(existing.as_lockfile());
        let inspect = inspect.take().expect("inspect closure available");
        Some(inspect(&packages))
    }) {
        return result;
    }
    let inspect = inspect.take().expect("inspect closure available");
    let lockfile = if let Some(repaired) = get_standalone_repaired(fallback_path) {
        repaired
    } else {
        lpm_lockfile::Lockfile::read_shared(fallback_path).ok()?
    };
    let packages = collect_packages(&lockfile);
    Some(inspect(&packages))
}

pub(super) fn stage(lockfile: &lpm_lockfile::Lockfile) -> bool {
    ACTIVE_TARGET
        .try_with(|target| {
            target.coordinator.stage(&target.importer, lockfile.clone());
        })
        .is_ok()
}

pub(super) fn mark_active_importer_non_persisting() {
    let _ = ACTIVE_TARGET.try_with(|target| {
        target.coordinator.mark_non_persisting(&target.importer);
    });
}

/// Keeps the workspace lockfile this install shares as it is, as a frozen
/// install must, even where a commit would otherwise drop URLs it no longer
/// keeps.
pub(super) fn mark_active_install_frozen() {
    if ACTIVE_TARGET
        .try_with(|target| target.coordinator.mark_frozen())
        .is_err()
    {
        let _ = ACTIVE_TRANSACTION.try_with(|transaction| transaction.coordinator.mark_frozen());
    }
}

pub(super) fn validate_active_frozen_preflight() -> Result<(), LpmError> {
    if let Ok(result) = ACTIVE_TARGET.try_with(|target| {
        if target.coordinator.is_frozen() {
            target
                .coordinator
                .validate_frozen_preflight_for_importer(Some(&target.importer))
        } else {
            Ok(())
        }
    }) {
        return result;
    }
    if let Ok(result) = ACTIVE_TRANSACTION.try_with(|transaction| {
        if transaction.coordinator.is_frozen() {
            transaction.coordinator.validate_frozen_preflight()
        } else {
            Ok(())
        }
    }) {
        return result;
    }
    Ok(())
}

pub fn write(
    project_dir: &Path,
    lockfile: lpm_lockfile::Lockfile,
) -> Result<PathBuf, lpm_lockfile::LockfileError> {
    if stage(&lockfile) {
        return Ok(active_lockfile_path(project_dir));
    }
    if let Ok(result) = ACTIVE_TRANSACTION.try_with(|transaction| {
        let importer = importer_key(&transaction.root, project_dir)
            .map_err(|error| lpm_lockfile::LockfileError::Io(error.to_string()))?;
        transaction.coordinator.stage(&importer, lockfile.clone());
        Ok(transaction.root.join(lpm_lockfile::LOCKFILE_NAME))
    }) {
        return result;
    }
    lpm_lockfile::Lockfile::write_for_project(project_dir, lockfile)
}

pub fn active_lockfile_path(project_dir: &Path) -> PathBuf {
    if let Ok(path) =
        ACTIVE_TARGET.try_with(|target| target.coordinator.root.join(lpm_lockfile::LOCKFILE_NAME))
    {
        return path;
    }
    if let Ok(path) = ACTIVE_TRANSACTION
        .try_with(|transaction| transaction.root.join(lpm_lockfile::LOCKFILE_NAME))
    {
        return path;
    }
    lpm_lockfile::Lockfile::locate_path_for_project(project_dir)
        .unwrap_or_else(|_| project_dir.join(lpm_lockfile::LOCKFILE_NAME))
}

fn read_standalone_lockfile_snapshot(project_dir: &Path) -> Option<ActiveLockfileSnapshot> {
    let local_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let (raw, stamp) = crate::install_state::read_text_regular_file_capped_with_stamp(
        &local_path,
        lpm_common::STATE_FILE_SIZE_CAP_BYTES.max(64 * 1024 * 1024),
    )
    .ok()?;
    let Ok(lockfile) = lpm_lockfile::Lockfile::from_toml_shared(&raw) else {
        return Some(ActiveLockfileSnapshot {
            path: local_path,
            content: Arc::new(String::new()),
            is_workspace_projection: false,
            disk_stamp: None,
        });
    };
    if lockfile.workspace_packages.is_empty() && lockfile.importers.keys().all(|key| key == ".") {
        return Some(ActiveLockfileSnapshot {
            path: local_path,
            content: Arc::new(raw),
            is_workspace_projection: false,
            disk_stamp: Some(stamp),
        });
    }
    None
}

pub fn active_lockfile_content(project_dir: &Path) -> Arc<String> {
    ACTIVE_TARGET
        .try_with(|target| {
            target
                .coordinator
                .projection_content(&target.importer)
                .unwrap_or_default()
        })
        .unwrap_or_else(|_| {
            if let Some(snapshot) = read_standalone_lockfile_snapshot(project_dir) {
                return snapshot.content;
            }
            Arc::new(
                lpm_lockfile::Lockfile::read_for_project(project_dir)
                    .and_then(|project| project.lockfile.to_toml())
                    .unwrap_or_default(),
            )
        })
}

pub(super) struct ActiveLockfileSnapshot {
    pub(super) path: PathBuf,
    pub(super) content: Arc<String>,
    pub(super) is_workspace_projection: bool,
    pub(super) disk_stamp: Option<Option<crate::install_state::SyncNoopFileStamp>>,
}

pub(super) fn release_active_projection_content() {
    let _ = ACTIVE_TARGET.try_with(|target| {
        target
            .coordinator
            .release_projection_content(&target.importer);
    });
}

pub(super) type StreamProjectionFn =
    Box<dyn FnOnce(&mut sha2::Sha256) -> Result<(), lpm_lockfile::LockfileError>>;

pub(super) struct ActiveWorkspaceProjectionHash {
    pub(super) path: PathBuf,
    pub(super) version_ok: bool,
    pub(super) has_dep_node_engines: bool,
    pub(super) uses_root_peer_providers: bool,
    pub(super) stream_projection: StreamProjectionFn,
}

/// When inside a multi-importer workspace target, captures a single immutable
/// snapshot (reusing an already-cached projection string when present, or the
/// staged/existing lockfile otherwise) and returns both its engine flags and a
/// fallible streaming closure that hashes the exact same revision into `Sha256`
/// without allocating a full TOML string on cache misses.
pub(super) fn active_workspace_projection_for_hash() -> Option<ActiveWorkspaceProjectionHash> {
    ACTIVE_TARGET
        .try_with(|target| {
            if !target.coordinator.is_multi_importer() {
                return None;
            }
            let path = target.coordinator.root.join(lpm_lockfile::LOCKFILE_NAME);
            let coordinator = Arc::clone(&target.coordinator);
            let importer = target.importer.clone();

            // Reuse already-materialized cached projection content if present
            // and still current for the active libc verification generation;
            // `version_ok` and `has_dep_node_engines` were captured from the
            // exact same revision as `content`.
            let libc_generation = lpm_lockfile::libc_verification_generation();
            let cached = coordinator
                .projection_content
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(importer.as_ref())
                .filter(|entry| entry.libc_generation == libc_generation)
                .and_then(|entry| {
                    entry
                        .content
                        .as_ref()
                        .map(|c| (Arc::clone(c), entry.version_ok, entry.has_dep_node_engines))
                });
            if let Some((content, version_ok, has_dep_node_engines)) = cached {
                let uses_root_peer_providers =
                    crate::install_state::lock_content_uses_root_peer_providers(&content);
                return Some(ActiveWorkspaceProjectionHash {
                    path,
                    version_ok,
                    has_dep_node_engines,
                    uses_root_peer_providers,
                    stream_projection: Box::new(move |hasher: &mut sha2::Sha256| {
                        use sha2::Digest as _;
                        hasher.update(content.as_bytes());
                        Ok(())
                    }),
                });
            }

            // Snapshot staged lockfile once so flags and streamed bytes come
            // from the exact same immutable revision.
            let staged = coordinator
                .staged
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(importer.as_ref())
                .map(Arc::clone);
            if let Some(lockfile) = staged {
                let version_ok = lockfile.metadata.lockfile_version
                    >= lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES;
                let has_dep_node_engines = version_ok
                    && lockfile
                        .packages
                        .iter()
                        .any(|pkg| pkg.node_engine.is_some());
                let uses_root_peer_providers = !lockfile.ambient_peer_installs.is_empty()
                    || lockfile.importers.get(".").is_some_and(|s| {
                        s.workspace_root_peer_providers_fingerprint.is_some()
                            || !s.ambient_peer_installs.is_empty()
                    });
                return Some(ActiveWorkspaceProjectionHash {
                    path,
                    version_ok,
                    has_dep_node_engines,
                    uses_root_peer_providers,
                    stream_projection: Box::new(move |hasher: &mut sha2::Sha256| {
                        use sha2::Digest as _;
                        lockfile.stream_to_toml(|chunk| {
                            hasher.update(chunk);
                        })
                    }),
                });
            }

            let existing_guard = coordinator.existing_read();
            if let Some(existing) = existing_guard.as_ref() {
                let version_ok = existing.as_lockfile().metadata.lockfile_version
                    >= lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES;
                let has_dep_node_engines = version_ok
                    && existing
                        .importer_packages(&importer)
                        .is_ok_and(|pkgs| pkgs.iter().any(|pkg| pkg.node_engine.is_some()));
                let uses_root_peer_providers = existing
                    .as_lockfile()
                    .importers
                    .get(importer.as_ref())
                    .is_some_and(|s| {
                        s.workspace_root_peer_providers_fingerprint.is_some()
                            || !s.ambient_peer_installs.is_empty()
                    });
                drop(existing_guard);
                return Some(ActiveWorkspaceProjectionHash {
                    path,
                    version_ok,
                    has_dep_node_engines,
                    uses_root_peer_providers,
                    stream_projection: Box::new(move |hasher: &mut sha2::Sha256| {
                        use sha2::Digest as _;
                        let existing_guard = coordinator.existing_read();
                        let existing = existing_guard.as_ref().ok_or_else(|| {
                            lpm_lockfile::LockfileError::NotFound(
                                "workspace lockfile does not exist".to_string(),
                            )
                        })?;
                        #[cfg(test)]
                        coordinator
                            .projection_materializations
                            .fetch_add(1, Ordering::Relaxed);
                        existing.stream_projected_importer_toml(&importer, |chunk| {
                            hasher.update(chunk);
                        })
                    }),
                });
            }
            None
        })
        .ok()
        .flatten()
}

pub(super) fn active_lockfile_snapshot(project_dir: &Path) -> ActiveLockfileSnapshot {
    if let Ok(snapshot) = ACTIVE_TARGET.try_with(|target| ActiveLockfileSnapshot {
        path: target.coordinator.root.join(lpm_lockfile::LOCKFILE_NAME),
        content: target
            .coordinator
            .projection_content(&target.importer)
            .unwrap_or_default(),
        is_workspace_projection: target.coordinator.is_multi_importer(),
        disk_stamp: None,
    }) {
        return snapshot;
    }
    let transaction_path = ACTIVE_TRANSACTION
        .try_with(|transaction| transaction.root.join(lpm_lockfile::LOCKFILE_NAME))
        .ok();
    if transaction_path.is_none()
        && let Some(snapshot) = read_standalone_lockfile_snapshot(project_dir)
    {
        return snapshot;
    }
    let project = lpm_lockfile::Lockfile::read_for_project(project_dir);
    let path = transaction_path.unwrap_or_else(|| {
        project.as_ref().map_or_else(
            |_| project_dir.join(lpm_lockfile::LOCKFILE_NAME),
            |project| project.path.clone(),
        )
    });
    let content = project
        .and_then(|project| project.lockfile.to_toml())
        .unwrap_or_default();
    ActiveLockfileSnapshot {
        path,
        content: Arc::new(content),
        is_workspace_projection: false,
        disk_stamp: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_REGISTRY_SOURCE: &str = "registry+https://registry.npmjs.org";

    fn exact_package(name: &str, version: &str, graph_path: &str) -> lpm_lockfile::LockedPackage {
        lpm_lockfile::LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                name,
                version,
                TEST_REGISTRY_SOURCE,
                graph_path,
            )),
            name: name.to_string(),
            version: version.to_string(),
            source: Some(TEST_REGISTRY_SOURCE.to_string()),
            ..lpm_lockfile::LockedPackage::default()
        }
    }

    fn add_exact_root(
        lockfile: &mut lpm_lockfile::Lockfile,
        local_name: &str,
        requested: &str,
        package: lpm_lockfile::LockedPackage,
    ) {
        let instance_id = package.instance_id.expect("exact fixture package id");
        let package_name = package.name.clone();
        let version = package.version.clone();
        let source = package.source.clone();
        lockfile.add_package(package);
        lockfile
            .importers
            .entry(".".to_string())
            .or_default()
            .dependencies
            .insert(local_name.to_string(), requested.to_string());
        lockfile.root_resolutions.insert(
            local_name.to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: package_name,
                version,
                source,
            },
        );
    }

    fn coordinator_with_existing_projection() -> (tempfile::TempDir, WorkspaceLockfileCoordinator) {
        let directory = tempfile::tempdir().expect("create workspace directory");
        let mut standalone = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut standalone,
            "axois",
            "^1.0.0",
            exact_package("dependency", "1.0.0", "root/dependency"),
        );
        let mut union = lpm_lockfile::Lockfile::new();
        union
            .absorb_importer(".", standalone)
            .expect("build workspace union");
        union
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("write workspace union");
        let coordinator =
            WorkspaceLockfileCoordinator::new(directory.path(), &[]).expect("load workspace union");
        (directory, coordinator)
    }

    #[test]
    fn lockfile_snapshot_refreshes_standalone_content_after_rewrite() {
        let (directory, _coordinator) = coordinator_with_existing_projection();
        let first = active_lockfile_snapshot(directory.path());
        let mut replacement = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut replacement,
            "replacement",
            "2.0.0",
            exact_package("replacement", "2.0.0", "root/replacement"),
        );
        replacement.write_to_file(&first.path).unwrap();

        let next = active_lockfile_snapshot(directory.path());
        assert_eq!(next.path, first.path);
        assert_ne!(next.content, first.content);
        assert_eq!(
            lpm_lockfile::Lockfile::from_toml(&next.content)
                .unwrap()
                .packages[0]
                .name,
            "replacement"
        );
    }

    #[tokio::test]
    async fn an_installs_trust_snapshot_is_written_only_once_its_workspace_transaction_succeeds() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member = root.join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        let snapshot = member.join(".lpm").join("trust-snapshot.json");
        let install = || {
            crate::trust_snapshot::scope_install(async {
                crate::trust_snapshot::stage_install_snapshot(
                    &member,
                    crate::trust_snapshot::TrustSnapshot::capture_current(
                        &lpm_workspace::TrustedDependencies::default(),
                    ),
                )
            })
        };

        let failed =
            scope_workspace_mutation_if_present(&root, std::slice::from_ref(&member), async {
                install().await?;
                Err::<(), _>(LpmError::Workspace("a later step failed".into()))
            })
            .await;
        assert!(failed.is_err());
        assert!(!snapshot.exists(), "a failed transaction writes nothing");

        scope_workspace_mutation_if_present(&root, std::slice::from_ref(&member), install())
            .await
            .unwrap();
        assert!(snapshot.exists());
    }

    #[tokio::test]
    async fn lockfile_snapshot_uses_staged_workspace_projection_and_root_path() {
        let (directory, coordinator) = coordinator_with_existing_projection();
        let mut staged = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut staged,
            "replacement",
            "2.0.0",
            exact_package("replacement", "2.0.0", "root/replacement"),
        );
        coordinator.stage(".", staged.clone());
        let snapshot = scope(Arc::new(coordinator), Arc::from("."), async {
            active_lockfile_snapshot(&directory.path().join("member"))
        })
        .await;

        assert_eq!(
            snapshot.path,
            directory.path().join(lpm_lockfile::LOCKFILE_NAME)
        );
        assert_eq!(
            lpm_lockfile::Lockfile::from_toml(&snapshot.content).unwrap(),
            staged
        );
    }

    #[tokio::test]
    async fn lockfile_snapshot_uses_transaction_path_with_fresh_project_content() {
        let (directory, _) = coordinator_with_existing_projection();
        let (transaction_root, coordinator) = coordinator_with_existing_projection();
        let expected = active_lockfile_content(directory.path());
        let snapshot = ACTIVE_TRANSACTION
            .scope(
                WorkspaceLockfileTransaction {
                    root: transaction_root.path().to_path_buf(),
                    coordinator: Arc::new(coordinator),
                    manifest_transactions: StagedManifestTransactions::default(),
                },
                async { active_lockfile_snapshot(directory.path()) },
            )
            .await;
        assert_eq!(snapshot.content, expected);
        assert_eq!(
            snapshot.path,
            transaction_root.path().join(lpm_lockfile::LOCKFILE_NAME)
        );
    }

    #[tokio::test]
    async fn lockfile_snapshot_target_takes_precedence_over_transaction() {
        let (target_root, target) = coordinator_with_existing_projection();
        let (transaction_root, transaction) = coordinator_with_existing_projection();
        let snapshot = ACTIVE_TRANSACTION
            .scope(
                WorkspaceLockfileTransaction {
                    root: transaction_root.path().to_path_buf(),
                    coordinator: Arc::new(transaction),
                    manifest_transactions: StagedManifestTransactions::default(),
                },
                scope(Arc::new(target), Arc::from("."), async {
                    active_lockfile_snapshot(transaction_root.path())
                }),
            )
            .await;
        assert_eq!(
            snapshot.path,
            target_root.path().join(lpm_lockfile::LOCKFILE_NAME)
        );
        assert_eq!(
            snapshot.content,
            active_lockfile_content(target_root.path())
        );
    }

    #[test]
    fn lockfile_snapshot_uses_owning_workspace_path_and_member_projection() {
        let directory = tempfile::tempdir().unwrap();
        let member = directory.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        let mut projection = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut projection,
            "member-dep",
            "1.0.0",
            exact_package("member-dep", "1.0.0", "root/member-dep"),
        );
        let mut union = lpm_lockfile::Lockfile::new();
        union
            .absorb_importer("packages/app", projection.clone())
            .unwrap();
        let path = directory.path().join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&path).unwrap();
        let snapshot = active_lockfile_snapshot(&member);
        assert_eq!(snapshot.path, path);
        assert_eq!(
            lpm_lockfile::Lockfile::from_toml(&snapshot.content).unwrap(),
            projection
        );
    }

    #[test]
    fn lockfile_snapshot_missing_lock_uses_empty_content_and_project_path() {
        let directory = tempfile::tempdir().unwrap();
        let snapshot = active_lockfile_snapshot(directory.path());
        assert!(snapshot.content.is_empty());
        assert_eq!(
            snapshot.path,
            directory.path().join(lpm_lockfile::LOCKFILE_NAME)
        );
    }

    #[test]
    fn lockfile_snapshot_malformed_lock_uses_empty_content_and_project_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(lpm_lockfile::LOCKFILE_NAME);
        std::fs::write(&path, "invalid = [").unwrap();
        let snapshot = active_lockfile_snapshot(directory.path());
        assert!(snapshot.content.is_empty());
        assert_eq!(snapshot.path, path);
    }

    #[test]
    fn coordinator_reuses_immutable_projection_metadata_after_first_materialization() {
        let (_directory, coordinator) = coordinator_with_existing_projection();

        coordinator
            .projection_metadata_shared(".")
            .expect("first projection");
        coordinator
            .projection_metadata_shared(".")
            .expect("second projection");

        assert_eq!(coordinator.projection_materialization_count(), 1);
    }

    #[test]
    fn preloaded_projection_metadata_is_reused_by_subsequent_readers() {
        let (_directory, coordinator) = coordinator_with_existing_projection();

        coordinator
            .preload_existing_projection_metadata(&["."])
            .expect("preload projection");
        coordinator
            .projection_metadata_shared(".")
            .expect("first shared reader");
        coordinator
            .projection_metadata_shared(".")
            .expect("second shared reader");

        assert_eq!(coordinator.projection_materialization_count(), 1);
    }

    #[test]
    fn package_row_view_uses_metadata_projection_without_owned_package_clones() {
        let (_directory, coordinator) = coordinator_with_existing_projection();

        let observed = coordinator
            .with_projection_packages(".", |metadata, packages| {
                (metadata.packages.len(), packages[0].name.clone())
            })
            .expect("inspect package rows");

        assert_eq!(observed, (0, "dependency".to_string()));
    }

    #[test]
    fn owned_projection_remains_complete_after_metadata_is_cached() {
        let (_directory, coordinator) = coordinator_with_existing_projection();
        coordinator
            .projection_metadata_shared(".")
            .expect("cache projection metadata");

        let projection = coordinator.projection(".").expect("materialize projection");

        assert_eq!(projection.packages[0].name, "dependency");
    }

    #[test]
    fn staged_projection_takes_precedence_over_cached_existing_projection() {
        let (_directory, coordinator) = coordinator_with_existing_projection();
        coordinator
            .projection(".")
            .expect("cache existing projection");
        let mut staged = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut staged,
            "replacement",
            "2.0.0",
            exact_package("replacement", "2.0.0", "root/replacement"),
        );
        coordinator.stage(".", staged.clone());

        assert_eq!(coordinator.projection(".").unwrap(), staged);
    }

    fn migrated_workspace(directory: &std::path::Path) -> WorkspaceLockfileCoordinator {
        let (lockfile, _) =
            lpm_migrate::normalize::to_lockfile(vec![lpm_migrate::MigratedPackage {
                lockfile_key: None,
                name: "corp-utils".to_owned(),
                version: "1.0.0".to_owned(),
                resolved: Some(
                    "https://registry.npmjs.org/corp-utils/-/corp-utils-1.0.0.tgz".to_owned(),
                ),
                integrity: None,
                dependencies: Vec::new(),
                is_optional: false,
                is_dev: false,
                published_as: None,
                fetched_from: lpm_migrate::FetchedFrom::Registry,
            }])
            .unwrap();
        lockfile
            .write_all(&directory.join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        WorkspaceLockfileCoordinator::new(
            directory,
            &[("packages/app".to_owned(), directory.join("packages/app"))],
        )
        .unwrap()
    }

    #[test]
    fn a_commit_that_stages_nothing_leaves_a_migrated_lockfile_alone() {
        let directory = tempfile::tempdir().unwrap();
        let coordinator = migrated_workspace(directory.path());
        assert!(!coordinator.commit(&[]).unwrap());
    }

    #[tokio::test]
    async fn migrated_workspace_exposes_staging_packages_to_existing_workspace_lookup() {
        let directory = tempfile::tempdir().unwrap();
        let coordinator = Arc::new(migrated_workspace(directory.path()));
        let fallback = directory.path().join(lpm_lockfile::LOCKFILE_NAME);
        let versions = ACTIVE_TARGET
            .scope(
                WorkspaceLockfileTarget {
                    coordinator: Arc::clone(&coordinator),
                    importer: Arc::from("packages/app"),
                },
                async {
                    assert!(has_migrated_staging());
                    with_existing_workspace_packages(&fallback, |packages| {
                        packages
                            .iter()
                            .map(|pkg| (pkg.name.clone(), pkg.version.clone()))
                            .collect::<Vec<_>>()
                    })
                },
            )
            .await;
        assert_eq!(
            versions,
            Some(vec![("corp-utils".to_owned(), "1.0.0".to_owned())])
        );
    }

    #[test]
    fn a_commit_that_skips_a_member_does_not_replace_a_migrated_lockfile() {
        let directory = tempfile::tempdir().unwrap();
        let coordinator = migrated_workspace(directory.path());
        coordinator.stage(
            ".",
            lpm_lockfile::Lockfile::new_with_resolver("greedy-fusion"),
        );
        let error = coordinator
            .commit(&[".".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("packages/app") && error.contains("--recursive"),
            "{error}"
        );
        assert!(
            std::fs::read_to_string(directory.path().join(lpm_lockfile::LOCKFILE_NAME))
                .unwrap()
                .contains("resolved-with = \"migrate\"")
        );
    }

    #[test]
    fn a_commit_that_stages_nothing_still_drops_a_locked_url_with_a_query() {
        let directory = tempfile::tempdir().unwrap();
        let mut standalone = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut standalone,
            "dependency",
            "^1.0.0",
            lpm_lockfile::LockedPackage {
                tarball: Some(
                    "https://registry.example/dependency/-/dependency-1.0.0.tgz?sig=abc".to_owned(),
                ),
                ..exact_package("dependency", "1.0.0", "root/dependency")
            },
        );
        let mut union = lpm_lockfile::Lockfile::new();
        union.absorb_importer(".", standalone).unwrap();
        let path = directory.path().join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&path).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("sig=abc"));
        let coordinator = WorkspaceLockfileCoordinator::new(directory.path(), &[]).unwrap();

        assert!(coordinator.commit(&[".".to_owned()]).unwrap());

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(!written.contains("sig=abc"), "{written}");
    }

    #[test]
    fn unchanged_commit_reuses_validated_union_without_materializing_importers() {
        let (_directory, coordinator) = coordinator_with_existing_projection();

        assert!(coordinator.commit(&[".".to_string()]).unwrap());

        assert_eq!(coordinator.projection_materialization_count(), 0);
    }

    #[test]
    fn unchanged_commit_rejects_a_required_importer_missing_from_the_union() {
        let (_directory, coordinator) = coordinator_with_existing_projection();

        let error = coordinator
            .commit(&["packages/missing".to_string()])
            .expect_err("missing required importer must fail");

        assert!(
            error
                .to_string()
                .contains("without producing a lockfile projection")
        );
        assert_eq!(error.error_code(), "internal", "{error}");
    }

    #[test]
    fn unchanged_commit_prunes_importers_that_are_no_longer_workspace_members() {
        let directory = tempfile::tempdir().expect("create workspace directory");
        let mut union = lpm_lockfile::Lockfile::new();
        for importer in [".", "packages/removed"] {
            let mut standalone = lpm_lockfile::Lockfile::new();
            let name = if importer == "." {
                "dependency-root"
            } else {
                "dependency-removed"
            };
            add_exact_root(
                &mut standalone,
                name,
                "1.0.0",
                exact_package(name, "1.0.0", &format!("{importer}/{name}")),
            );
            union
                .absorb_importer(importer, standalone)
                .expect("build workspace union");
        }
        union
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("write workspace union");
        let coordinator =
            WorkspaceLockfileCoordinator::new(directory.path(), &[]).expect("load workspace union");

        assert!(coordinator.commit(&[".".to_string()]).unwrap());

        let committed = lpm_lockfile::ValidatedLockfile::read_fast(
            &directory.path().join(lpm_lockfile::LOCKFILE_NAME),
        )
        .expect("read committed workspace union");
        assert!(
            !committed
                .as_lockfile()
                .importers
                .contains_key("packages/removed")
        );
    }

    #[test]
    fn changed_commit_reuses_untouched_union_rows_without_materializing_importers() {
        let directory = tempfile::tempdir().expect("create workspace directory");
        let importers = ["packages/first", "packages/second"];
        let mut union = lpm_lockfile::Lockfile::new();
        for (index, importer) in importers.iter().enumerate() {
            let mut standalone = lpm_lockfile::Lockfile::new();
            let name = format!("dependency-{index}");
            add_exact_root(
                &mut standalone,
                &name,
                "1.0.0",
                exact_package(&name, "1.0.0", &format!("{importer}/{name}")),
            );
            union
                .absorb_importer(importer, standalone)
                .expect("build workspace union");
        }
        union
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("write workspace union");
        let legacy_importers = importers
            .iter()
            .map(|importer| (importer.to_string(), directory.path().join(importer)))
            .collect::<Vec<_>>();
        let coordinator = WorkspaceLockfileCoordinator::new(directory.path(), &legacy_importers)
            .expect("load workspace union");
        let mut replacement = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut replacement,
            "replacement",
            "2.0.0",
            exact_package("replacement", "2.0.0", "packages/first/replacement"),
        );
        coordinator.stage("packages/first", replacement);

        coordinator
            .commit(&["packages/first".to_string()])
            .expect("commit changed importer");

        assert_eq!(coordinator.projection_materialization_count(), 0);
    }

    #[test]
    fn current_projections_upgrade_v12_workspace_union_to_exact_instance_graph() {
        let directory = tempfile::tempdir().expect("create workspace directory");
        let importers = [".", "packages/app"];
        let source = "registry+https://registry.npmjs.org";
        let mut union = lpm_lockfile::Lockfile::new();
        for (index, importer) in importers.iter().enumerate() {
            let mut legacy = lpm_lockfile::Lockfile::new();
            legacy.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
            legacy
                .importers
                .insert(".".to_string(), lpm_lockfile::ImporterSnapshot::default());
            legacy.add_package(lpm_lockfile::LockedPackage {
                name: format!("legacy-{index}"),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                ..lpm_lockfile::LockedPackage::default()
            });
            union
                .absorb_importer(importer, legacy)
                .expect("build legacy workspace union");
        }
        union
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("write legacy workspace union");

        let legacy_importers = vec![(
            "packages/app".to_string(),
            directory.path().join("packages/app"),
        )];
        let coordinator = WorkspaceLockfileCoordinator::new(directory.path(), &legacy_importers)
            .expect("load legacy workspace union");
        for (index, importer) in importers.iter().enumerate() {
            let parent_name = format!("parent-{index}");
            let child_name = format!("child-{index}");
            let parent_id = lpm_common::PackageInstanceId::derive(
                &parent_name,
                "1.0.0",
                source,
                &format!("{importer}/parent"),
            );
            let child_id = lpm_common::PackageInstanceId::derive(
                &child_name,
                "1.0.0",
                source,
                &format!("{importer}/parent/child"),
            );
            let mut projection = lpm_lockfile::Lockfile::new();
            add_exact_root(
                &mut projection,
                &parent_name,
                "1.0.0",
                lpm_lockfile::LockedPackage {
                    instance_id: Some(parent_id),
                    name: parent_name.clone(),
                    version: "1.0.0".to_string(),
                    source: Some(source.to_string()),
                    dependencies: vec![format!("{child_name}@1.0.0")],
                    dependency_targets: [(child_name.clone(), child_id)].into(),
                    ..lpm_lockfile::LockedPackage::default()
                },
            );
            projection.add_package(lpm_lockfile::LockedPackage {
                instance_id: Some(child_id),
                name: child_name.clone(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                ..lpm_lockfile::LockedPackage::default()
            });
            coordinator.stage(importer, projection);
        }

        coordinator
            .commit(&importers.map(str::to_string))
            .expect("commit exact workspace projections");

        let committed = lpm_lockfile::ValidatedLockfile::read_fast(
            &directory.path().join(lpm_lockfile::LOCKFILE_NAME),
        )
        .expect("read upgraded workspace union");
        assert_eq!(
            committed.as_lockfile().metadata.lockfile_version,
            lpm_lockfile::LOCKFILE_VERSION,
        );
        for importer in importers {
            let projection = committed.project_importer(importer).unwrap();
            assert!(
                projection
                    .packages
                    .iter()
                    .all(|package| package.instance_id.is_some())
            );
            assert!(
                projection
                    .packages
                    .iter()
                    .any(|package| !package.dependency_targets.is_empty())
            );
            assert!(
                projection
                    .root_resolutions
                    .values()
                    .all(|root| root.instance_id.is_some())
            );
        }
    }

    #[test]
    fn partial_v13_workspace_upgrade_fails_without_rewriting_v12_union() {
        let directory = tempfile::tempdir().expect("create workspace directory");
        let source = "registry+https://registry.npmjs.org";
        let mut union = lpm_lockfile::Lockfile::new();
        for importer in [".", "packages/app"] {
            let mut legacy = lpm_lockfile::Lockfile::new();
            legacy.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
            legacy
                .importers
                .insert(".".to_string(), lpm_lockfile::ImporterSnapshot::default());
            legacy.add_package(lpm_lockfile::LockedPackage {
                name: format!("legacy-{}", importer.replace(['.', '/'], "root")),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                ..lpm_lockfile::LockedPackage::default()
            });
            union.absorb_importer(importer, legacy).unwrap();
        }
        let lockfile_path = directory.path().join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&lockfile_path).unwrap();
        let before = std::fs::read(&lockfile_path).unwrap();

        let legacy_importers = vec![(
            "packages/app".to_string(),
            directory.path().join("packages/app"),
        )];
        let coordinator =
            WorkspaceLockfileCoordinator::new(directory.path(), &legacy_importers).unwrap();
        let instance_id = lpm_common::PackageInstanceId::derive(
            "current-root",
            "1.0.0",
            source,
            "root/current-root",
        );
        let mut current = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut current,
            "current-root",
            "1.0.0",
            lpm_lockfile::LockedPackage {
                instance_id: Some(instance_id),
                name: "current-root".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                ..lpm_lockfile::LockedPackage::default()
            },
        );
        coordinator.stage(".", current);

        let error = coordinator
            .commit(&[".".to_string()])
            .expect_err("partial exact-graph migration must fail");

        assert!(error.to_string().contains("packages/app"));
        assert!(error.to_string().contains("--recursive"));
        assert_eq!(std::fs::read(&lockfile_path).unwrap(), before);
    }

    #[tokio::test]
    async fn active_lockfile_content_materializes_each_importer_once() {
        let (directory, coordinator) = coordinator_with_existing_projection();
        let coordinator = Arc::new(coordinator);

        scope(Arc::clone(&coordinator), Arc::<str>::from("."), async {
            for _ in 0..3 {
                assert!(!active_lockfile_content(directory.path()).is_empty());
            }
        })
        .await;

        assert_eq!(coordinator.projection_materialization_count(), 1);
    }

    #[tokio::test]
    async fn staging_an_importer_invalidates_its_cached_lockfile_content() {
        let (directory, coordinator) = coordinator_with_existing_projection();
        let coordinator = Arc::new(coordinator);
        let before = scope(Arc::clone(&coordinator), Arc::<str>::from("."), async {
            active_lockfile_content(directory.path())
        })
        .await;
        let mut staged = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut staged,
            "replacement",
            "2.0.0",
            exact_package("replacement", "2.0.0", "root/replacement"),
        );
        coordinator.stage(".", staged);

        let after = scope(Arc::clone(&coordinator), Arc::<str>::from("."), async {
            active_lockfile_content(directory.path())
        })
        .await;

        assert_ne!(after, before);
        assert!(after.contains("replacement"));
    }

    #[tokio::test]
    async fn typosquat_guard_reuses_active_projection_after_union_lockfile_changes() {
        let (directory, coordinator) = coordinator_with_existing_projection();
        coordinator
            .projection_metadata_shared(".")
            .expect("preload importer metadata");
        std::fs::write(
            directory.path().join(lpm_lockfile::LOCKFILE_NAME),
            "invalid lockfile",
        )
        .expect("replace union lockfile after coordinator load");
        let coordinator = Arc::new(coordinator);

        let locked = scope(Arc::clone(&coordinator), Arc::<str>::from("."), async {
            crate::typosquat_guard::locked_direct_names(directory.path())
        })
        .await;

        assert!(locked.contains("axois"));
        assert_eq!(coordinator.projection_materialization_count(), 1);
    }

    #[tokio::test]
    async fn staging_one_importer_keeps_other_importers_cached_lockfile_content_warm() {
        let directory = tempfile::tempdir().expect("create workspace directory");
        let mut union = lpm_lockfile::Lockfile::new();
        for (importer, dep) in [(".", "root-dep"), ("packages/app", "app-dep")] {
            let mut standalone = lpm_lockfile::Lockfile::new();
            add_exact_root(
                &mut standalone,
                dep,
                "1.0.0",
                exact_package(dep, "1.0.0", &format!("{importer}/{dep}")),
            );
            union.absorb_importer(importer, standalone).unwrap();
        }
        union
            .write_to_file(&directory.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        let legacy_importers = vec![(
            "packages/app".to_string(),
            directory.path().join("packages/app"),
        )];
        let coordinator = Arc::new(
            WorkspaceLockfileCoordinator::new(directory.path(), &legacy_importers).unwrap(),
        );

        let root_before = scope(Arc::clone(&coordinator), Arc::<str>::from("."), async {
            active_lockfile_content(directory.path())
        })
        .await;
        let app_before = scope(
            Arc::clone(&coordinator),
            Arc::<str>::from("packages/app"),
            async { active_lockfile_content(&directory.path().join("packages/app")) },
        )
        .await;
        assert_eq!(coordinator.projection_materialization_count(), 2);

        let mut replacement = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut replacement,
            "app-dep",
            "2.0.0",
            exact_package("app-dep", "2.0.0", "packages/app/app-dep@2"),
        );
        coordinator.stage("packages/app", replacement);

        let root_after = scope(Arc::clone(&coordinator), Arc::<str>::from("."), async {
            active_lockfile_content(directory.path())
        })
        .await;
        let app_after = scope(
            Arc::clone(&coordinator),
            Arc::<str>::from("packages/app"),
            async { active_lockfile_content(&directory.path().join("packages/app")) },
        )
        .await;

        assert!(Arc::ptr_eq(&root_before, &root_after));
        assert_eq!(coordinator.projection_materialization_count(), 2);
        assert_ne!(app_before, app_after);
        assert!(app_after.contains("2.0.0"));
    }

    #[test]
    fn frozen_workspace_commit_refuses_legacy_migration_and_obsolete_importers_without_mutating_lockfile()
     {
        // Case 1: obsolete importer present in frozen root lpm.lock must error without rewriting.
        let dir = tempfile::tempdir().unwrap();
        let mut union = lpm_lockfile::Lockfile::new();
        for (importer, dep) in [(".", "root-dep"), ("packages/removed", "old-dep")] {
            let mut standalone = lpm_lockfile::Lockfile::new();
            add_exact_root(
                &mut standalone,
                dep,
                "1.0.0",
                exact_package(dep, "1.0.0", &format!("{importer}/{dep}")),
            );
            union.absorb_importer(importer, standalone).unwrap();
        }
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&lockfile_path).unwrap();
        let bytes_before = std::fs::read(&lockfile_path).unwrap();

        let coordinator = WorkspaceLockfileCoordinator::new(dir.path(), &[]).unwrap();
        coordinator.mark_frozen();
        let err = coordinator
            .commit(&[".".to_string()])
            .expect_err("frozen commit must refuse obsolete importer pruning");
        assert!(
            err.to_string().contains("removed importer"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&lockfile_path).unwrap(),
            bytes_before,
            "frozen commit must leave lpm.lock byte-for-byte intact"
        );

        // Case 2: legacy member lockfile requiring migration must error without touching files.
        let dir2 = tempfile::tempdir().unwrap();
        let member_dir = dir2.path().join("packages/app");
        std::fs::create_dir_all(&member_dir).unwrap();
        let mut member_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut member_lock,
            "app-dep",
            "1.0.0",
            exact_package("app-dep", "1.0.0", "app-dep@1"),
        );
        let member_lock_path = member_dir.join(lpm_lockfile::LOCKFILE_NAME);
        member_lock.write_to_file(&member_lock_path).unwrap();
        let legacy_importers = vec![("packages/app".to_string(), member_dir)];
        let coord2 = WorkspaceLockfileCoordinator::new(dir2.path(), &legacy_importers).unwrap();
        coord2.mark_frozen();
        let err2 = coord2
            .commit(&[".".to_string(), "packages/app".to_string()])
            .expect_err("frozen commit must refuse legacy lockfile migration");
        assert!(
            err2.to_string().contains("legacy member lockfiles"),
            "unexpected error: {err2}"
        );
        assert!(
            member_lock_path.exists(),
            "frozen mode must never delete legacy member lockfile"
        );
        assert!(
            !dir2.path().join(lpm_lockfile::LOCKFILE_NAME).exists(),
            "frozen mode must never create a root lockfile during migration refusal"
        );
    }

    #[test]
    fn frozen_commit_accepts_unchanged_staged_projection_with_legacy_tarball_hints() {
        let dir = tempfile::tempdir().unwrap();
        let member_dir = dir.path().join("packages/a");
        std::fs::create_dir_all(&member_dir).unwrap();

        let mut pkg_with_query = exact_package("private-pkg", "1.0.0", "private-pkg@1");
        pkg_with_query.tarball =
            Some("https://registry.example.test/private-pkg.tgz?sig=legacy-token".to_string());
        let mut member_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(&mut member_lock, "private-pkg", "1.0.0", pkg_with_query);

        let root_lock = lpm_lockfile::Lockfile::new();
        let mut union = lpm_lockfile::Lockfile::new();
        union.absorb_importer(".", root_lock.clone()).unwrap();
        union.absorb_importer("packages/a", member_lock).unwrap();
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&lockfile_path).unwrap();
        let bytes_before = std::fs::read(&lockfile_path).unwrap();

        let legacy_importers = vec![("packages/a".to_string(), member_dir)];
        let coordinator = WorkspaceLockfileCoordinator::new(dir.path(), &legacy_importers).unwrap();
        coordinator.mark_frozen();
        coordinator.validate_frozen_preflight().unwrap();
        // Stage an unchanged dependency-free root projection while `packages/a` holds a legacy URL hint.
        coordinator.stage(".", root_lock);
        let written = coordinator
            .commit(&[".".to_string(), "packages/a".to_string()])
            .expect("frozen commit must accept unchanged staged projection alongside legacy hints");
        assert!(!written, "frozen commit must not rewrite lpm.lock");
        assert_eq!(
            std::fs::read(&lockfile_path).unwrap(),
            bytes_before,
            "frozen commit must preserve lpm.lock byte-for-byte"
        );
    }

    /// A union lockfile with a root and `packages/a`, frozen, with `packages/a`
    /// as a legacy importer; returns the coordinator, the lockfile path and
    /// its bytes.
    fn frozen_union_with_one_member(
        dir: &std::path::Path,
    ) -> (WorkspaceLockfileCoordinator, std::path::PathBuf, Vec<u8>) {
        union_with_one_member(dir, true)
    }

    fn union_with_one_member(
        dir: &std::path::Path,
        frozen: bool,
    ) -> (WorkspaceLockfileCoordinator, std::path::PathBuf, Vec<u8>) {
        let member_dir = dir.join("packages/a");
        std::fs::create_dir_all(&member_dir).unwrap();
        let mut member_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut member_lock,
            "member-pkg",
            "1.0.0",
            exact_package("member-pkg", "1.0.0", "member-pkg@1"),
        );
        let mut union = lpm_lockfile::Lockfile::new();
        union
            .absorb_importer(".", lpm_lockfile::Lockfile::new())
            .unwrap();
        union.absorb_importer("packages/a", member_lock).unwrap();
        let lockfile_path = dir.join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&lockfile_path).unwrap();
        let bytes = std::fs::read(&lockfile_path).unwrap();
        let legacy_importers = vec![("packages/a".to_string(), member_dir)];
        let coordinator = WorkspaceLockfileCoordinator::new(dir, &legacy_importers).unwrap();
        if frozen {
            coordinator.mark_frozen();
            coordinator.validate_frozen_preflight().unwrap();
        }
        (coordinator, lockfile_path, bytes)
    }

    fn projection_on_disk(
        lockfile_path: &std::path::Path,
        importer: &str,
    ) -> lpm_lockfile::Lockfile {
        lpm_lockfile::ValidatedLockfile::read_fast(lockfile_path)
            .unwrap()
            .project_importer(importer)
            .unwrap()
    }

    fn changed_projection(
        lockfile_path: &std::path::Path,
        importer: &str,
    ) -> lpm_lockfile::Lockfile {
        let mut changed = projection_on_disk(lockfile_path, importer);
        changed.packages[0].tarball =
            Some("https://registry.example.test/member-pkg-elsewhere.tgz".to_string());
        changed
    }

    #[test]
    fn frozen_commit_accepts_a_member_staged_as_the_lockfile_already_projects_it() {
        let dir = tempfile::tempdir().unwrap();
        let (coordinator, lockfile_path, bytes_before) = frozen_union_with_one_member(dir.path());

        coordinator.stage(
            "packages/a",
            projection_on_disk(&lockfile_path, "packages/a"),
        );
        let written = coordinator
            .commit(&[".".to_string(), "packages/a".to_string()])
            .expect("an unchanged projection passes frozen mode");

        assert!(!written);
        assert_eq!(std::fs::read(&lockfile_path).unwrap(), bytes_before);
    }

    #[test]
    fn frozen_commit_rejects_a_member_staged_with_a_changed_projection() {
        let dir = tempfile::tempdir().unwrap();
        let (coordinator, lockfile_path, bytes_before) = frozen_union_with_one_member(dir.path());

        coordinator.stage(
            "packages/a",
            changed_projection(&lockfile_path, "packages/a"),
        );
        let error = coordinator
            .commit(&[".".to_string(), "packages/a".to_string()])
            .expect_err("a changed projection can't pass frozen mode");

        assert!(error.to_string().contains("out of date"), "{error}");
        assert_eq!(std::fs::read(&lockfile_path).unwrap(), bytes_before);
    }

    #[test]
    fn frozen_commit_rejects_a_changed_member_staged_beside_an_unchanged_one() {
        let dir = tempfile::tempdir().unwrap();
        let (coordinator, lockfile_path, _) = frozen_union_with_one_member(dir.path());

        coordinator.stage(".", projection_on_disk(&lockfile_path, "."));
        coordinator.stage(
            "packages/a",
            changed_projection(&lockfile_path, "packages/a"),
        );
        let error = coordinator
            .commit(&[".".to_string(), "packages/a".to_string()])
            .expect_err("one changed projection is enough to fail frozen mode");

        assert!(error.to_string().contains("out of date"), "{error}");
    }

    #[test]
    fn commit_of_an_unchanged_member_keeps_the_lockfile_and_records_its_sync_flags() {
        let dir = tempfile::tempdir().unwrap();
        let (coordinator, lockfile_path, bytes_before) = union_with_one_member(dir.path(), false);

        coordinator.stage(
            "packages/a",
            projection_on_disk(&lockfile_path, "packages/a"),
        );
        let committed = coordinator
            .commit(&[".".to_string(), "packages/a".to_string()])
            .expect("an unchanged projection commits");

        assert!(committed);
        assert_eq!(std::fs::read(&lockfile_path).unwrap(), bytes_before);
        assert!(
            coordinator
                .committed_sync_noop_flags
                .lock()
                .unwrap()
                .is_some(),
            "the unchanged lockfile's sync flags are recorded as if it had been rebuilt"
        );
    }

    #[test]
    fn commit_of_a_changed_member_rewrites_the_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        let (coordinator, lockfile_path, bytes_before) = union_with_one_member(dir.path(), false);

        coordinator.stage(
            "packages/a",
            changed_projection(&lockfile_path, "packages/a"),
        );
        coordinator
            .commit(&[".".to_string(), "packages/a".to_string()])
            .expect("a changed projection commits");

        assert_ne!(std::fs::read(&lockfile_path).unwrap(), bytes_before);
    }

    #[test]
    fn a_frozen_install_refuses_to_turn_a_standalone_lockfile_into_a_union() {
        let dir = tempfile::tempdir().unwrap();
        let mut standalone = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut standalone,
            "root-pkg",
            "1.0.0",
            exact_package("root-pkg", "1.0.0", "root-pkg@1"),
        );
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        standalone.write_to_file(&lockfile_path).unwrap();
        let coordinator = WorkspaceLockfileCoordinator::new(dir.path(), &[]).unwrap();
        coordinator.mark_frozen();
        let on_disk = lpm_lockfile::ValidatedLockfile::read_fast(&lockfile_path).unwrap();

        coordinator.stage(".", on_disk.as_lockfile().clone());
        let staged = coordinator.staged.lock().unwrap().clone();
        let exact = coordinator.validate_frozen_commit_locked(
            &[".".to_string()],
            &staged,
            &std::collections::BTreeSet::new(),
        );

        assert!(
            !on_disk.projects_importer_as(".", on_disk.as_lockfile()),
            "a standalone layout never takes the shortcut"
        );
        let error =
            exact.expect_err("a frozen install can't turn a standalone layout into a union");
        assert!(error.to_string().contains("migration"), "{error}");
    }

    #[test]
    fn unique_replay_packages_for_prefetch_deduplicates_and_orders_large_packages_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut union = lpm_lockfile::Lockfile::new();

        let sri = |seed: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                seed,
            )
            .to_string()
        };

        let mut small = exact_package("small-pkg", "1.0.0", "small-pkg@1");
        small.integrity = Some(sri(b"small"));
        small.tarball = Some("https://registry.npmjs.org/small-pkg/-/small-pkg-1.0.0.tgz".into());
        small.unpacked_size = std::num::NonZeroU64::new(4096);

        let mut huge = exact_package("huge-pkg", "2.0.0", "huge-pkg@2");
        huge.integrity = Some(sri(b"huge"));
        huge.tarball = Some("https://registry.npmjs.org/huge-pkg/-/huge-pkg-2.0.0.tgz".into());
        huge.unpacked_size = std::num::NonZeroU64::new(90 * 1024 * 1024);

        let mut engine_gated = exact_package("engine-pkg", "1.0.0", "engine-pkg@1");
        engine_gated.integrity = Some(sri(b"engine"));
        engine_gated.tarball =
            Some("https://registry.npmjs.org/engine-pkg/-/engine-pkg-1.0.0.tgz".into());
        engine_gated.unpacked_size = std::num::NonZeroU64::new(40 * 1024 * 1024);
        engine_gated.node_engine = Some(">=18".into());

        let mut sha1_only = exact_package("sha1-pkg", "1.0.0", "sha1-pkg@1");
        sha1_only.integrity = Some(
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha1,
                b"sha1",
            )
            .to_string(),
        );
        sha1_only.tarball = Some("https://registry.npmjs.org/sha1-pkg/-/sha1-pkg-1.0.0.tgz".into());

        let mut app_a = lpm_lockfile::Lockfile::new();
        add_exact_root(&mut app_a, "small-pkg", "1.0.0", small.clone());
        add_exact_root(&mut app_a, "huge-pkg", "2.0.0", huge.clone());
        add_exact_root(&mut app_a, "engine-pkg", "1.0.0", engine_gated);
        add_exact_root(&mut app_a, "sha1-pkg", "1.0.0", sha1_only);

        let mut app_b = lpm_lockfile::Lockfile::new();
        add_exact_root(&mut app_b, "small-pkg", "1.0.0", small);
        add_exact_root(&mut app_b, "huge-pkg", "2.0.0", huge);

        union.absorb_importer("apps/a", app_a).unwrap();
        union.absorb_importer("apps/b", app_b).unwrap();
        union
            .write_to_file(&dir.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let coordinator = WorkspaceLockfileCoordinator::new(dir.path(), &[]).unwrap();
        let client = lpm_registry::RegistryClient::new();
        let routes =
            lpm_registry::route::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let gate_stats = super::super::GateStats::default();
        let dependency_engine_policy = crate::engine_check::prepare_dependency_policy_in_context(
            dir.path(),
            dir.path(),
            true,
            true,
            crate::engine_check::NodeVersionReuse::recorded(None),
        )
        .unwrap();
        let prefetched = coordinator.unique_replay_packages_for_prefetch(
            &client,
            &routes,
            &gate_stats,
            &dependency_engine_policy,
            None,
        );
        let names: Vec<&str> = prefetched.iter().map(|pkg| pkg.name.as_str()).collect();
        assert_eq!(names, vec!["huge-pkg", "engine-pkg", "small-pkg"]);
    }

    #[test]
    fn staged_projection_shared_reuses_arc_and_release_evicts_cached_toml() {
        let dir = tempfile::tempdir().unwrap();
        let member_dir = dir.path().join("packages/a");
        std::fs::create_dir_all(&member_dir).unwrap();
        let mut member_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut member_lock,
            "demo",
            "1.0.0",
            exact_package("demo", "1.0.0", "demo@1"),
        );

        let legacy_importers = vec![("packages/a".to_string(), member_dir)];
        let coordinator = WorkspaceLockfileCoordinator::new(dir.path(), &legacy_importers).unwrap();
        coordinator.stage("packages/a", member_lock);

        let first = coordinator.projection_shared("packages/a").unwrap();
        let second = coordinator.projection_shared("packages/a").unwrap();
        assert!(
            Arc::ptr_eq(&first, &second),
            "repeated staged projection_shared reads must reuse the same Arc without cloning"
        );

        let toml_before = coordinator.projection_content("packages/a").unwrap();
        assert!(
            coordinator
                .projection_content
                .lock()
                .unwrap()
                .get("packages/a")
                .and_then(|entry| entry.content.as_ref())
                .is_some()
        );
        coordinator.release_projection_content("packages/a");
        assert!(
            coordinator
                .projection_content
                .lock()
                .unwrap()
                .get("packages/a")
                .and_then(|entry| entry.content.as_ref())
                .is_none(),
            "release_projection_content must drop cached TOML bytes"
        );
        let toml_after = coordinator.projection_content("packages/a").unwrap();
        assert_eq!(toml_before.as_ref(), toml_after.as_ref());
    }

    #[tokio::test]
    async fn release_active_projection_content_evicts_cached_toml_for_scoped_importer() {
        let dir = tempfile::tempdir().unwrap();
        let member_dir = dir.path().join("packages/a");
        std::fs::create_dir_all(&member_dir).unwrap();
        let mut member_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut member_lock,
            "demo",
            "1.0.0",
            exact_package("demo", "1.0.0", "demo@1"),
        );

        let legacy_importers = vec![("packages/a".to_string(), member_dir.clone())];
        let coordinator =
            Arc::new(WorkspaceLockfileCoordinator::new(dir.path(), &legacy_importers).unwrap());
        coordinator.stage("packages/a", member_lock);

        scope(Arc::clone(&coordinator), Arc::from("packages/a"), async {
            let snapshot = active_lockfile_snapshot(&member_dir);
            assert!(!snapshot.content.is_empty());
            drop(snapshot);
            release_active_projection_content();
        })
        .await;

        assert!(
            coordinator
                .projection_content
                .lock()
                .unwrap()
                .get("packages/a")
                .and_then(|entry| entry.content.as_ref())
                .is_none(),
            "release_active_projection_content must clear cached projection bytes"
        );
    }

    #[test]
    fn workspace_warm_probe_skips_engine_constrained_optional_and_detects_missing_objects() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_dir = tempfile::tempdir().unwrap();
        let store_paths = lpm_store::v2::StoreV2Paths::from_lpm_root(
            &lpm_common::LpmRoot::from_dir(lpm_dir.path()),
        );
        let sri = |tag: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                tag,
            )
            .to_string()
        };
        let seed_object = |sri: &str, name: &str, version: &str| {
            let dir = store_paths.object_dir(sri).unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("package.json"),
                format!(r#"{{"name":"{name}","version":"{version}"}}"#),
            )
            .unwrap();
        };
        let sri_opt = sri(b"optional-engine");
        let sri_req = sri(b"required-dep");
        let sri_extra = sri(b"extra-dep");
        seed_object(&sri_opt, "opt-big", "1.0.0");

        let mut opt_pkg = exact_package("opt-big", "1.0.0", "opt-big@1");
        opt_pkg.integrity = Some(sri_opt);
        opt_pkg.optional = true;
        opt_pkg.node_engine = Some(">=99".to_string());
        opt_pkg.unpacked_size = std::num::NonZeroU64::new(16 * 1024 * 1024);

        let mut req_pkg = exact_package("req-dep", "1.0.0", "req-dep@1");
        req_pkg.integrity = Some(sri_req.clone());

        let mut extra_pkg = exact_package("extra-dep", "1.0.0", "extra-dep@1");
        extra_pkg.integrity = Some(sri_extra.clone());

        let mut lockfile = lpm_lockfile::Lockfile::new();
        add_exact_root(&mut lockfile, "opt-big", "1.0.0", opt_pkg);
        add_exact_root(&mut lockfile, "req-dep", "1.0.0", req_pkg);
        add_exact_root(&mut lockfile, "extra-dep", "1.0.0", extra_pkg);
        lockfile
            .write_all(&dir.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let coordinator = WorkspaceLockfileCoordinator::new(dir.path(), &[]).unwrap();
        assert!(
            !coordinator.probe_top_replay_candidates_present_in_store_v2(&store_paths),
            "cached optional engine-constrained package must not mask uncached required packages"
        );

        seed_object(&sri_req, "req-dep", "1.0.0");
        assert!(
            !coordinator.probe_top_replay_candidates_present_in_store_v2(&store_paths),
            "missing eligible package must still return false"
        );

        // Object carrying another package's identity must not satisfy the warm probe.
        seed_object(&sri_extra, "other-pkg", "9.9.9");
        assert!(
            !coordinator.probe_top_replay_candidates_present_in_store_v2(&store_paths),
            "mismatched package identity must not satisfy warm probe"
        );

        seed_object(&sri_extra, "extra-dep", "1.0.0");
        assert!(coordinator.probe_top_replay_candidates_present_in_store_v2(&store_paths));
    }

    #[test]
    fn fused_link_specs_for_prefetch_returns_empty_for_project_local_virtual_store() {
        let dir = tempfile::tempdir().unwrap();
        let lpm_dir = tempfile::tempdir().unwrap();
        let member_dir = dir.path().join("packages/app");
        std::fs::create_dir_all(&member_dir).unwrap();
        let lpm_root = lpm_common::LpmRoot::from_dir(lpm_dir.path());
        let store = lpm_store::PackageStore::from_root(&lpm_root);
        let store_v2 = lpm_store::v2::Store::from_lpm_root_with_policies(
            &lpm_root,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
        );
        if !store_v2.uses_direct_link_rename() {
            return;
        }
        let sri = |tag: &[u8]| {
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                tag,
            )
            .to_string()
        };
        let sri_parent = sri(b"esbuild-parent");
        let sri_incompat = sri(b"esbuild-win32-only");
        let sri_prisma = sri(b"prisma-client-unshared");

        let mut incompat = exact_package("esbuild-other-os", "1.0.0", "esbuild-other-os@1");
        incompat.integrity = Some(sri_incompat);
        incompat.optional = true;
        incompat.os = vec!["nonexistent-os-xyz".to_string()];
        let incompat_id = incompat.instance_id.unwrap();

        let mut parent = exact_package("esbuild-parent", "1.0.0", "esbuild-parent@1");
        parent.integrity = Some(sri_parent);
        parent
            .dependencies
            .push("esbuild-other-os@1.0.0".to_string());
        parent
            .optional_dependencies
            .push("esbuild-other-os".to_string());
        parent
            .dependency_targets
            .insert("esbuild-other-os".to_string(), incompat_id);

        let mut prisma = exact_package("@prisma/client", "5.0.0", "prisma-client@5");
        prisma.integrity = Some(sri_prisma);

        let mut lockfile = lpm_lockfile::Lockfile::new();
        add_exact_root(&mut lockfile, "esbuild-parent", "1.0.0", parent);
        lockfile.add_package(incompat);
        add_exact_root(&mut lockfile, "@prisma/client", "5.0.0", prisma);
        lockfile
            .write_all(&dir.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let coordinator = WorkspaceLockfileCoordinator::new(dir.path(), &[]).unwrap();
        let client = lpm_registry::RegistryClient::new();
        let route_table =
            lpm_registry::route::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let gate_stats = crate::install::GateStats::default();
        let engine_policy = crate::engine_check::DependencyEnginePolicy::for_test_recorded_node(
            dir.path(),
            "22.0.0",
        );
        let key_cache = lpm_linker::v2::GraphKeyCache::default();
        let specs = coordinator.fused_link_specs_for_prefetch(
            &client,
            &route_table,
            &store,
            &gate_stats,
            &engine_policy,
            &store_v2,
            lpm_linker::LinkerMode::Isolated,
            lpm_linker::VirtualStoreMode::Local,
            &key_cache,
            &[(".".to_string(), member_dir)],
        );

        assert!(
            specs.is_empty(),
            "project-local virtual stores materialize via per-project cloning rather than global direct-link-rename"
        );
    }

    #[tokio::test]
    async fn workspace_source_delivery_does_not_publish_lockfile_when_staged_manifest_guard_fails()
    {
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"@ws/app"}"#).unwrap();

        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        let initial_lockfile = lpm_lockfile::Lockfile::new();
        initial_lockfile.write_all(&lockfile_path).unwrap();
        let bytes_before = std::fs::read(&lockfile_path).unwrap();

        let tracked = member.join("tracked.txt");
        let err = scope_member_source_delivery(&member, async {
            let mut tx =
                crate::manifest_tx::ManifestTransaction::snapshot_install_state(&[], &[], &[])
                    .unwrap();
            tx.snapshot_optional_path(&tracked).unwrap();
            std::fs::write(&tracked, "from-target-1").unwrap();
            tx.restore_only_if_current(&tracked).unwrap();
            commit_manifest_transaction_checked(tx)?;

            // Stage a lockfile projection update, then externally mutate the
            // guarded file before the batch commits.
            let mut updated = lpm_lockfile::Lockfile::new();
            add_exact_root(
                &mut updated,
                "staged-dep",
                "1.0.0",
                exact_package("staged-dep", "1.0.0", "staged-dep@1"),
            );
            assert!(stage(&updated));
            std::fs::write(&tracked, "concurrent-edit").unwrap();
            Ok::<_, LpmError>(())
        })
        .await
        .expect_err("guard mismatch must abort workspace commit");

        assert!(
            err.to_string().contains("changed during the transaction"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&lockfile_path).unwrap(),
            bytes_before,
            "workspace lpm.lock must remain untouched when manifest guard fails"
        );
        assert_eq!(
            std::fs::read_to_string(&tracked).unwrap(),
            "concurrent-edit",
            "concurrent user edit must be preserved on rollback"
        );
    }

    #[tokio::test]
    async fn workspace_source_delivery_rolls_back_manifests_when_lockfile_changes_concurrently() {
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        let member_pkg = member.join("package.json");
        let original_pkg = r#"{"name":"@ws/app"}"#;
        std::fs::write(&member_pkg, original_pkg).unwrap();

        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        let initial_lockfile = lpm_lockfile::Lockfile::new();
        initial_lockfile.write_all(&lockfile_path).unwrap();

        let err = scope_member_source_delivery(&member, async {
            let mut tx =
                crate::manifest_tx::ManifestTransaction::snapshot_install_state(&[], &[], &[])
                    .unwrap();
            tx.snapshot_optional_path(&member_pkg).unwrap();
            std::fs::write(
                &member_pkg,
                r#"{"name":"@ws/app","dependencies":{"staged-dep":"^1.0.0"}}"#,
            )
            .unwrap();
            tx.restore_only_if_current(&member_pkg).unwrap();
            commit_manifest_transaction_checked(tx)?;

            let mut updated = lpm_lockfile::Lockfile::new();
            add_exact_root(
                &mut updated,
                "staged-dep",
                "1.0.0",
                exact_package("staged-dep", "1.0.0", "staged-dep@1"),
            );
            assert!(stage(&updated));

            // Simulate an external edit to the workspace lockfile before commit.
            let mut concurrent = std::fs::read(&lockfile_path).unwrap();
            concurrent.extend_from_slice(b"\n# external lockfile edit\n");
            std::fs::write(&lockfile_path, &concurrent).unwrap();
            Ok::<_, LpmError>(())
        })
        .await
        .expect_err("concurrent workspace lockfile edit must abort commit");

        assert!(
            err.to_string().contains("changed during the transaction"),
            "unexpected error: {err}"
        );
        assert!(
            std::fs::read_to_string(&lockfile_path)
                .unwrap()
                .contains("# external lockfile edit"),
            "concurrent edit to workspace lpm.lock must be preserved"
        );
        assert_eq!(
            std::fs::read_to_string(&member_pkg).unwrap(),
            original_pkg,
            "staged member package.json must roll back when lockfile commit fails"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn workspace_source_delivery_supports_symlinked_lockfile_and_detects_target_edits() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let member = ws.join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            ws.join("package.json"),
            r#"{"name":"ws","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"@ws/app"}"#).unwrap();

        let real_lock = dir.path().join("real.lock");
        let lockfile_link = ws.join(lpm_lockfile::LOCKFILE_NAME);
        lpm_lockfile::Lockfile::new().write_all(&real_lock).unwrap();
        std::os::unix::fs::symlink(&real_lock, &lockfile_link).unwrap();

        // Unchanged symlinked root lockfile succeeds cleanly.
        scope_member_source_delivery(&member, async { Ok::<_, LpmError>(()) })
            .await
            .expect("symlinked root lpm.lock should be accepted");

        // Concurrent edit to the symlink target before commit is rejected.
        let err = scope_member_source_delivery(&member, async {
            let mut updated = lpm_lockfile::Lockfile::new();
            add_exact_root(
                &mut updated,
                "staged-dep",
                "1.0.0",
                exact_package("staged-dep", "1.0.0", "staged-dep@1"),
            );
            assert!(stage(&updated));
            let mut concurrent = std::fs::read(&real_lock).unwrap();
            concurrent.extend_from_slice(b"\n# target edited\n");
            std::fs::write(&real_lock, &concurrent).unwrap();
            Ok::<_, LpmError>(())
        })
        .await
        .expect_err("concurrent edit to symlink target must abort commit");
        assert!(
            err.to_string().contains("changed during the transaction"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn workspace_commit_fails_before_mutating_lockfile_when_obsolete_lockb_is_directory() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        lpm_lockfile::Lockfile::new()
            .write_all(&lockfile_path)
            .unwrap();
        let bytes_before = std::fs::read(&lockfile_path).unwrap();
        std::fs::create_dir(dir.path().join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME)).unwrap();

        let fp = capture_workspace_lockfile_fingerprint(dir.path(), false).unwrap();
        let coordinator = WorkspaceLockfileCoordinator::new_with_conflict_repair_and_guard(
            dir.path(),
            &[],
            false,
            false,
            Some(fp),
        )
        .unwrap();
        let mut updated = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut updated,
            "staged-dep",
            "1.0.0",
            exact_package("staged-dep", "1.0.0", "staged-dep@1"),
        );
        coordinator.stage(".", updated);

        assert!(coordinator.commit(&[".".to_string()]).is_err());
        assert_eq!(
            std::fs::read(&lockfile_path).unwrap(),
            bytes_before,
            "lpm.lock must remain unchanged when removing obsolete lpm.lockb fails"
        );
    }

    #[test]
    fn workspace_pre_read_fingerprint_catches_edit_between_capture_and_parse() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        lpm_lockfile::Lockfile::new()
            .write_all(&lockfile_path)
            .unwrap();

        // Capture baseline BEFORE an external writer modifies lpm.lock.
        let fp = capture_workspace_lockfile_fingerprint(dir.path(), true).unwrap();
        let mut concurrent = std::fs::read(&lockfile_path).unwrap();
        concurrent.extend_from_slice(b"\n# edited before parse\n");
        std::fs::write(&lockfile_path, &concurrent).unwrap();

        let coordinator = WorkspaceLockfileCoordinator::new_with_conflict_repair_and_guard(
            dir.path(),
            &[],
            true,
            false,
            Some(fp),
        )
        .unwrap();
        let mut updated = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut updated,
            "staged-dep",
            "1.0.0",
            exact_package("staged-dep", "1.0.0", "staged-dep@1"),
        );
        coordinator.stage(".", updated);

        let err = coordinator
            .commit(&[".".to_string()])
            .expect_err("edit after pre-read fingerprint must be rejected");
        assert!(
            err.to_string().contains("changed during the transaction"),
            "unexpected error: {err}"
        );
        assert!(
            std::fs::read_to_string(&lockfile_path)
                .unwrap()
                .contains("# edited before parse")
        );
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_preserves_symlinked_root_lockfile_target_in_member_or_lockb() {
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        let member_lock = member.join(lpm_lockfile::LOCKFILE_NAME);
        let root_lock = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        lpm_lockfile::Lockfile::new()
            .write_all(&member_lock)
            .unwrap();
        std::os::unix::fs::symlink(&member_lock, &root_lock).unwrap();

        remove_member_lockfiles(
            dir.path(),
            None,
            &[("packages/app".to_string(), member.clone())],
        );
        assert!(
            member_lock.exists(),
            "member lockfile targeted by root lpm.lock symlink must not be deleted"
        );

        // Even after a mutable rewrite replaces root `lpm.lock` with a regular file,
        // passing the coordinator's captured initial symlink target still preserves it.
        let coordinator = WorkspaceLockfileCoordinator::new_with_conflict_repair_and_guard(
            dir.path(),
            &[("packages/app".to_string(), member.clone())],
            true,
            false,
            None,
        )
        .unwrap();
        let mut updated = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut updated,
            "staged-dep",
            "1.0.0",
            exact_package("staged-dep", "1.0.0", "staged-dep@1"),
        );
        coordinator.stage("packages/app", updated);
        coordinator.commit(&["packages/app".to_string()]).unwrap();
        assert!(
            !std::fs::symlink_metadata(&root_lock)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        remove_member_lockfiles(
            dir.path(),
            coordinator.initial_root_symlink_target(),
            &[("packages/app".to_string(), member)],
        );
        assert!(
            member_lock.exists(),
            "member lockfile targeted by root symlink must survive lockfile rewrite cleanup"
        );

        let dir2 = tempfile::tempdir().unwrap();
        let lockb = dir2
            .path()
            .join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
        let root_lock2 = dir2.path().join(lpm_lockfile::LOCKFILE_NAME);
        lpm_lockfile::Lockfile::new().write_to_file(&lockb).unwrap();
        std::os::unix::fs::symlink(&lockb, &root_lock2).unwrap();

        lpm_lockfile::remove_obsolete_binary_lockfile(&root_lock2).unwrap();
        assert!(
            lockb.exists(),
            "lpm.lockb targeted by root lpm.lock symlink must not be deleted"
        );
    }

    #[test]
    fn targeted_install_refuses_to_strip_conflict_markers_for_uncovered_diverged_importer() {
        let dir = tempfile::tempdir().unwrap();
        let app_a = dir.path().join("packages/a");
        let app_b = dir.path().join("packages/b");
        std::fs::create_dir_all(&app_a).unwrap();
        std::fs::create_dir_all(&app_b).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            app_a.join("package.json"),
            r#"{"name":"a","version":"1.0.0","dependencies":{"ms":"^2.1.3"}}"#,
        )
        .unwrap();
        std::fs::write(
            app_b.join("package.json"),
            r#"{"name":"b","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}"#,
        )
        .unwrap();

        let mut a_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut a_lock,
            "ms",
            "^2.1.3",
            exact_package("ms", "2.1.3", "id-ms"),
        );
        let mut b_ours_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut b_ours_lock,
            "lodash",
            "^4.17.20",
            exact_package("lodash", "4.17.20", "id-lodash-20"),
        );
        let mut b_theirs_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut b_theirs_lock,
            "lodash",
            "^4.17.21",
            exact_package("lodash", "4.17.21", "id-lodash-21"),
        );

        let mut ours = lpm_lockfile::Lockfile::new();
        ours.absorb_importer("packages/a", a_lock.clone()).unwrap();
        ours.absorb_importer("packages/b", b_ours_lock).unwrap();

        let mut theirs = lpm_lockfile::Lockfile::new();
        theirs.absorb_importer("packages/a", a_lock).unwrap();
        theirs.absorb_importer("packages/b", b_theirs_lock).unwrap();

        let conflicted_lock = format!(
            "<<<<<<< HEAD\n{}\n=======\n{}\n>>>>>>> feature\n",
            ours.to_toml().unwrap(),
            theirs.to_toml().unwrap(),
        );
        let root_lock = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        std::fs::write(&root_lock, conflicted_lock).unwrap();

        let legacy_importers = vec![
            ("packages/a".to_string(), app_a),
            ("packages/b".to_string(), app_b),
        ];
        let coordinator = WorkspaceLockfileCoordinator::new_with_conflict_repair_and_guard(
            dir.path(),
            &legacy_importers,
            true,
            false,
            None,
        )
        .unwrap();
        let preflight_err = coordinator
            .validate_conflict_targets(std::iter::once("packages/a"))
            .expect_err(
                "targeted preflight omitting conflicted packages/b must fail before install",
            );
        assert!(
            preflight_err.to_string().contains("packages/b"),
            "preflight error should name packages/b, got: {preflight_err}"
        );
        let mut staged_a = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut staged_a,
            "ms",
            "2.1.3",
            exact_package("ms", "2.1.3", "id-ms"),
        );
        coordinator.stage("packages/a", staged_a);

        let err = coordinator
            .commit(&["packages/a".to_string()])
            .expect_err("targeted commit omitting conflicted importer packages/b must fail");
        assert!(
            err.to_string().contains("packages/b"),
            "error should name uncovered conflicted importer packages/b, got: {err}"
        );
        let on_disk = std::fs::read_to_string(&root_lock).unwrap();
        assert!(
            lpm_lockfile::has_git_conflict_markers(&on_disk),
            "refused targeted install must preserve git conflict markers in lpm.lock"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn scope_workspace_mutation_preflights_conflicts_before_running_inner_install_and_emits_json_notice_when_covered()
     {
        let dir = tempfile::tempdir().unwrap();
        let app_a = dir.path().join("packages/a");
        let app_b = dir.path().join("packages/b");
        std::fs::create_dir_all(&app_a).unwrap();
        std::fs::create_dir_all(&app_b).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            app_a.join("package.json"),
            r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#,
        )
        .unwrap();
        std::fs::write(
            app_b.join("package.json"),
            r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"chalk":"4.1.2"}}"#,
        )
        .unwrap();

        let mut a_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut a_lock,
            "ms",
            "2.1.3",
            exact_package("ms", "2.1.3", "id-ms"),
        );
        let mut b_ours = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut b_ours,
            "chalk",
            "4.1.2",
            exact_package("chalk", "4.1.2", "id-chalk-4"),
        );
        let mut b_theirs = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut b_theirs,
            "chalk",
            "5.0.0",
            exact_package("chalk", "5.0.0", "id-chalk-5"),
        );

        let mut ours = lpm_lockfile::Lockfile::new();
        ours.absorb_importer("packages/a", a_lock.clone()).unwrap();
        ours.absorb_importer("packages/b", b_ours).unwrap();

        let mut theirs = lpm_lockfile::Lockfile::new();
        theirs
            .absorb_importer("packages/a", a_lock.clone())
            .unwrap();
        theirs.absorb_importer("packages/b", b_theirs).unwrap();

        let conflicted = format!(
            "<<<<<<< HEAD\n{}\n=======\n{}\n>>>>>>> feature\n",
            ours.to_toml().unwrap(),
            theirs.to_toml().unwrap(),
        );
        let root_lock = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        std::fs::write(&root_lock, &conflicted).unwrap();

        // Targeting only `packages/a` must refuse BEFORE running the inner future and emit no warning.
        super::super::report_capture::clear_pending_structured_warnings();
        let inner_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let inner_ran_flag = Arc::clone(&inner_ran);
        let err = scope_workspace_mutation_with_json(
            &app_a,
            std::slice::from_ref(&app_a),
            true,
            async move {
                inner_ran_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<(), LpmError>(())
            },
        )
        .await
        .expect_err("targeted workspace mutation omitting conflicted packages/b must fail");
        assert!(
            err.to_string().contains("packages/b"),
            "error should name uncovered conflicted importer packages/b: {err}"
        );
        assert!(
            !inner_ran.load(std::sync::atomic::Ordering::SeqCst),
            "inner install future must not execute when conflict preflight refuses"
        );
        let mut refused_report = serde_json::json!({});
        super::super::report_capture::attach_security_warnings(&mut refused_report);
        super::super::report_capture::attach_pending_structured_warnings(&mut refused_report);
        assert!(
            refused_report.get("warning_details").is_none(),
            "refused conflict preflight must not emit lockfile_conflict_repaired warning: {refused_report:#}"
        );

        // When conflicted `packages/b` IS covered in JSON mode, `lockfile_conflict_repaired` is emitted.
        super::super::report_capture::clear_pending_structured_warnings();
        let mut b_resolved = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut b_resolved,
            "chalk",
            "5.0.0",
            exact_package("chalk", "5.0.0", "id-chalk-5"),
        );
        scope_workspace_mutation_if_present_with_json(
            dir.path(),
            &[app_a.clone(), app_b.clone()],
            true,
            async move {
                ACTIVE_TRANSACTION.with(|tx| tx.coordinator.stage("packages/b", b_resolved));
                Ok::<(), LpmError>(())
            },
        )
        .await
        .expect("covered workspace mutation should pass conflict preflight and commit");
        let mut covered_report = serde_json::json!({});
        super::super::report_capture::attach_security_warnings(&mut covered_report);
        super::super::report_capture::attach_pending_structured_warnings(&mut covered_report);
        assert!(
            covered_report["warning_details"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|item| item["code"].as_str() == Some("lockfile_conflict_repaired"))
                }),
            "covered JSON workspace mutation must emit lockfile_conflict_repaired: {covered_report:#}"
        );
    }

    #[test]
    fn standalone_member_resolves_root_patch_base_dir_while_undeclared_subdir_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let member = root.join("packages/app");
        let undeclared = root.join("tools/extra");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(&undeclared).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","workspaces":["packages/*"],"lpm":{"patchedDependencies":{"foo@1.0.0":{"path":"patches/foo@1.0.0.patch","originalIntegrity":"sha512-AAA"}}}}"#,
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            undeclared.join("package.json"),
            r#"{"name":"extra","version":"1.0.0"}"#,
        )
        .unwrap();

        assert_eq!(patch_base_dir(&member, "foo@1.0.0"), root);
        assert!(is_workspace_root_patch_deferred(&member, "foo@1.0.0"));
        assert_eq!(patch_base_dir(&undeclared, "foo@1.0.0"), undeclared);
        assert!(!is_workspace_root_patch_deferred(&undeclared, "foo@1.0.0"));
    }

    #[test]
    fn drop_existing_for_warm_replay_commits_cleanly_and_refuses_capture_or_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app_a = root.join("packages/a");
        std::fs::create_dir_all(&app_a).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            app_a.join("package.json"),
            r#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut a_lock = lpm_lockfile::Lockfile::new();
        add_exact_root(
            &mut a_lock,
            "chalk",
            "5.0.0",
            exact_package("chalk", "5.0.0", "id-chalk-5"),
        );

        let mut union = lpm_lockfile::Lockfile::new();
        union
            .absorb_importer(".", lpm_lockfile::Lockfile::new())
            .unwrap();
        union.absorb_importer("packages/a", a_lock.clone()).unwrap();
        let lock_path = root.join(lpm_lockfile::LOCKFILE_NAME);
        union.write_to_file(&lock_path).unwrap();

        // 1. Clean warm replay with capture=false drops existing and commits cleanly.
        let coord =
            WorkspaceLockfileCoordinator::new(root, &[("packages/a".to_string(), app_a.clone())])
                .unwrap();
        assert!(
            !coord.drop_existing_for_warm_replay(true),
            "must refuse to drop existing lockfile when capture is requested"
        );
        assert!(
            coord.drop_existing_for_warm_replay(false),
            "clean read-only warm replay must drop existing lockfile"
        );
        let required = vec![".".to_string(), "packages/a".to_string()];
        let outcome = coord
            .commit_with_capture(&required, WorkspaceCommitMode::WriteOnly)
            .expect("commit after warm-replay drop must succeed");
        assert!(outcome.committed);
        assert!(!outcome.wrote_lockfile);

        // 2. Capture mode retains existing so WriteAndCapture returns the captured lockfile.
        let capture_coord =
            WorkspaceLockfileCoordinator::new(root, &[("packages/a".to_string(), app_a.clone())])
                .unwrap();
        assert!(!capture_coord.drop_existing_for_warm_replay(true));
        let capture_outcome = capture_coord
            .commit_with_capture(&required, WorkspaceCommitMode::WriteAndCapture)
            .expect("capture commit must succeed");
        assert!(capture_outcome.committed);
        assert!(
            capture_outcome.captured.is_some(),
            "WriteAndCapture must return the retained lockfile"
        );

        // 3. When lockfile contains an obsolete removed member, refuse drop and prune on commit.
        let mut with_removed = lpm_lockfile::Lockfile::new();
        with_removed
            .absorb_importer(".", lpm_lockfile::Lockfile::new())
            .unwrap();
        with_removed
            .absorb_importer("packages/a", a_lock.clone())
            .unwrap();
        with_removed
            .absorb_importer("packages/removed", a_lock)
            .unwrap();
        with_removed.write_to_file(&lock_path).unwrap();

        let prune_coord =
            WorkspaceLockfileCoordinator::new(root, &[("packages/a".to_string(), app_a.clone())])
                .unwrap();
        assert!(
            !prune_coord.drop_existing_for_warm_replay(false),
            "must refuse to drop existing lockfile when obsolete importers require pruning"
        );
        let prune_outcome = prune_coord
            .commit_with_capture(&required, WorkspaceCommitMode::WriteOnly)
            .expect("commit must prune removed member cleanly");
        assert!(prune_outcome.committed);
        assert!(prune_outcome.wrote_lockfile);
        let pruned = lpm_lockfile::Lockfile::read_from_file(&lock_path).unwrap();
        assert!(
            !pruned.importers.contains_key("packages/removed"),
            "obsolete removed importer must be pruned from lpm.lock"
        );

        // 4. When lockfile holds an unrecordable tarball hint, refuse drop so commit rewrites it.
        let mut unrecordable = lpm_lockfile::Lockfile::new();
        unrecordable
            .absorb_importer(".", lpm_lockfile::Lockfile::new())
            .unwrap();
        let mut unrec_pkg = exact_package("chalk", "5.0.0", "id-chalk-5");
        unrec_pkg.tarball = Some("https://user:pass@example.com/chalk.tgz".to_string());
        let mut unrec_a = lpm_lockfile::Lockfile::new();
        add_exact_root(&mut unrec_a, "chalk", "5.0.0", unrec_pkg);
        unrecordable.absorb_importer("packages/a", unrec_a).unwrap();
        unrecordable.write_to_file(&lock_path).unwrap();

        let unrec_coord =
            WorkspaceLockfileCoordinator::new(root, &[("packages/a".to_string(), app_a)]).unwrap();
        assert!(
            !unrec_coord.drop_existing_for_warm_replay(false),
            "must refuse to drop existing lockfile when holds_unrecordable is true"
        );
    }
}
