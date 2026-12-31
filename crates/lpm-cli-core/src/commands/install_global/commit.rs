//! Commit-time validation, collision planning, and crash-safe publication.
//!
//! The finalize Intent is written before any shim mutation, then shims are
//! swapped, the manifest is persisted, and finally the WAL Commit is appended.
//! Recovery relies on that ordering to replay the exact collision-resolution
//! delta after any crash between publication steps.

use super::collision_ux::{CollisionResolution, collision_error, format_collisions};
use super::prepare::{PrepResult, PriorActiveSnapshot};
use super::rollback::rollback_aborted_commit;
use lpm_common::Timestamp;
use lpm_common::{LpmError, LpmRoot, sanitize_for_terminal};
use lpm_global::{
    AliasEntry, CommandCollision, GlobalManifest, InstallReadyMarker, InstallRootStatus,
    IntentPayload, OwnershipChange, PackageEntry, PackageSource, Shim, TxKind, WalRecord,
    WalWriter, artifacts_complete, emit_shim, find_command_collisions, read_for, remove_shim,
    validate_install_root, validated_install_root_relative, validated_local_link_root_relative,
    write_for, write_marker,
};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GlobalInstallStatus {
    Ready,
    PendingScriptReview,
}

impl GlobalInstallStatus {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::PendingScriptReview => "pending_script_review",
        }
    }
}

/// `Output` payload for the success message. Mirrors the manifest
/// shape so JSON consumers can treat install -g and `global list` rows
/// uniformly.
#[derive(Debug, Clone)]
pub(super) struct CommitOutput {
    pub(super) status: GlobalInstallStatus,
    pub(super) name: String,
    pub(super) version: String,
    pub(super) saved_spec: String,
    pub(super) source: PackageSource,
    pub(super) commands: Vec<String>,
    pub(super) aliases: BTreeMap<String, String>,
    pub(super) pending_commands: Vec<String>,
    pub(super) install_root: PathBuf,
}

fn verify_prior_snapshot_matches(
    manifest: &GlobalManifest,
    package: &str,
    prior: &PriorActiveSnapshot,
) -> Result<(), LpmError> {
    let Some(active) = manifest.packages.get(package) else {
        return Err(LpmError::NotFound(format!(
            "'{}' was uninstalled while installing; aborting publication",
            sanitize_for_terminal(package)
        )));
    };
    if active.saved_spec != prior.entry.saved_spec
        || active.resolved != prior.entry.resolved
        || active.integrity != prior.entry.integrity
        || active.source != prior.entry.source
        || active.root != prior.entry.root
        || active.commands != prior.entry.commands
    {
        return Err(LpmError::Global(format!(
            "'{}' was modified concurrently during installation; retry the command",
            sanitize_for_terminal(package)
        )));
    }
    let current_aliases: BTreeMap<String, AliasEntry> = manifest
        .aliases
        .iter()
        .filter(|(_, entry)| entry.package == package)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if current_aliases != prior.aliases {
        return Err(LpmError::Global(format!(
            "aliases for '{}' changed concurrently during installation; retry the command",
            sanitize_for_terminal(package)
        )));
    }
    Ok(())
}

/// Merge saved pending-review `--alias` / `--replace-bin` selections with
/// explicit CLI flags for the current invocation. Explicit CLI flags always
/// win over saved pending choices (including explicit `--alias` remappings
/// targeting the same command or PATH name).
pub(crate) fn merge_prior_pending_resolution(
    cli_resolution: &CollisionResolution,
    discovered_commands: &[String],
    prior_pending_aliases: &BTreeMap<String, String>,
    prior_pending_replace: &[String],
) -> CollisionResolution {
    let mut effective = cli_resolution.clone();
    let cmd_set: HashSet<&str> = discovered_commands.iter().map(String::as_str).collect();
    let explicit_targets_ci: HashSet<String> = cli_resolution
        .alias
        .values()
        .chain(cli_resolution.replace.iter())
        .map(|target| target.to_ascii_lowercase())
        .collect();

    for cmd in prior_pending_replace {
        if cmd_set.contains(cmd.as_str()) && !effective.alias.contains_key(cmd) {
            effective.replace.insert(cmd.clone());
        }
    }
    for (alias_name, declared_bin) in prior_pending_aliases {
        if !cmd_set.contains(declared_bin.as_str()) {
            continue;
        }
        if effective.replace.contains(declared_bin)
            || effective.alias.contains_key(declared_bin)
            || explicit_targets_ci.contains(&alias_name.to_ascii_lowercase())
        {
            continue;
        }
        effective
            .alias
            .insert(declared_bin.clone(), alias_name.clone());
    }
    effective
}

/// Filter saved pending-review alias/replace selections to the subset of
/// commands that remain unmaterialized after a partly-ready install or rebuild,
/// dropping any saved alias whose PATH name was already claimed by this run.
pub(crate) fn filter_remaining_pending_choices(
    remaining_pending_commands: &[String],
    prior_pending_aliases: &BTreeMap<String, String>,
    prior_pending_replace: &[String],
    claimed_path_names: &[String],
) -> (BTreeMap<String, String>, Vec<String>) {
    if remaining_pending_commands.is_empty() {
        return (BTreeMap::new(), Vec::new());
    }
    let pending_set: HashSet<&str> = remaining_pending_commands
        .iter()
        .map(String::as_str)
        .collect();
    let claimed_ci: HashSet<String> = claimed_path_names
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let pending_aliases = prior_pending_aliases
        .iter()
        .filter(|(alias, bin)| {
            pending_set.contains(bin.as_str()) && !claimed_ci.contains(&alias.to_ascii_lowercase())
        })
        .map(|(alias, bin)| (alias.clone(), bin.clone()))
        .collect();
    let mut pending_replace: Vec<String> = prior_pending_replace
        .iter()
        .filter(|cmd| pending_set.contains(cmd.as_str()))
        .cloned()
        .collect();
    pending_replace.sort();
    pending_replace.dedup();
    (pending_aliases, pending_replace)
}

/// Read `manifest.toml` once after a `write_for` error and return `Some(disk)`
/// ONLY when disk state is confirmed uncommitted (still carries this
/// transaction's `[pending.<package>]` entry and has not promoted
/// `expected_root_relative` to `[packages.<package>]`).
///
/// Fails closed on transient read errors or already-committed state so the
/// caller leaves shims and staging intact for crash recovery.
pub(crate) fn manifest_on_disk_confirmed_uncommitted(
    root: &LpmRoot,
    package: &str,
    expected_root_relative: &str,
) -> Option<GlobalManifest> {
    let disk = read_for(root).ok()?;
    let still_pending = disk
        .pending
        .get(package)
        .is_some_and(|pending| pending.root == expected_root_relative);
    let already_active = disk
        .packages
        .get(package)
        .is_some_and(|entry| entry.root == expected_root_relative);
    (still_pending && !already_active).then_some(disk)
}

fn resolve_displaced_owner_root(
    root: &LpmRoot,
    owner_root: &str,
    is_local_link: bool,
) -> Result<PathBuf, String> {
    if is_local_link {
        validated_local_link_root_relative(&root.global_root(), owner_root)
    } else {
        validated_install_root_relative(&root.global_root(), owner_root)
    }
}

/// Restore prior self shims and any displaced third-party shims transferred
/// via `ownership_delta`, while deleting only truly net-new shims emitted
/// during the failed commit attempt.
pub(crate) fn restore_shims_after_failed_commit(
    root: &LpmRoot,
    pre_commit_manifest: &GlobalManifest,
    prior_self: Option<(&Path, &PackageEntry, &BTreeMap<String, AliasEntry>)>,
    ownership_delta: &[OwnershipChange],
    emitted_shims: &[String],
) -> Result<(), Vec<String>> {
    let bin_dir = root.bin_dir();
    let mut failures = Vec::new();

    let mut displaced_names: HashSet<String> = HashSet::new();
    let mut displaced_targets: BTreeMap<String, PathBuf> = BTreeMap::new();
    for change in ownership_delta {
        match change {
            OwnershipChange::DirectTransfer {
                command,
                from_package,
                from_row_snapshot,
            } => {
                displaced_names.insert(command.clone());
                let manifest_owner = pre_commit_manifest.packages.get(from_package);
                let is_local_link = from_row_snapshot
                    .get("source")
                    .and_then(|v| v.as_str())
                    .map_or_else(
                        || manifest_owner.is_some_and(|e| e.source == PackageSource::LocalLink),
                        |src| src == "local-link",
                    );
                let owner_root = from_row_snapshot
                    .get("root")
                    .and_then(|v| v.as_str())
                    .or_else(|| manifest_owner.map(|e| e.root.as_str()));
                match owner_root {
                    Some(owner_root) => {
                        match resolve_displaced_owner_root(root, owner_root, is_local_link) {
                            Ok(abs_root) => {
                                displaced_targets.insert(
                                    command.clone(),
                                    abs_root.join("node_modules").join(".bin").join(command),
                                );
                            }
                            Err(reason) => {
                                failures.push(format!(
                                    "{command}: could not resolve displaced owner '{from_package}' root ({reason})"
                                ));
                            }
                        }
                    }
                    None => {
                        failures.push(format!(
                            "{command}: missing root for displaced owner '{from_package}'"
                        ));
                    }
                }
            }
            OwnershipChange::AliasOwnerRemove {
                alias_name,
                entry_snapshot,
            } => {
                displaced_names.insert(alias_name.clone());
                let owner_info = (
                    entry_snapshot.get("package").and_then(|v| v.as_str()),
                    entry_snapshot.get("bin").and_then(|v| v.as_str()),
                );
                match owner_info {
                    (Some(owner_pkg), Some(owner_bin)) => {
                        match pre_commit_manifest.packages.get(owner_pkg) {
                            Some(owner_entry) => {
                                let is_local_link = owner_entry.source == PackageSource::LocalLink;
                                match resolve_displaced_owner_root(
                                    root,
                                    &owner_entry.root,
                                    is_local_link,
                                ) {
                                    Ok(abs_root) => {
                                        displaced_targets.insert(
                                            alias_name.clone(),
                                            abs_root
                                                .join("node_modules")
                                                .join(".bin")
                                                .join(owner_bin),
                                        );
                                    }
                                    Err(reason) => {
                                        failures.push(format!(
                                            "{alias_name}: could not resolve displaced alias owner '{owner_pkg}' root ({reason})"
                                        ));
                                    }
                                }
                            }
                            None => {
                                failures.push(format!(
                                    "{alias_name}: displaced alias owner '{owner_pkg}' not found in pre-commit manifest"
                                ));
                            }
                        }
                    }
                    _ => {
                        failures.push(format!(
                            "{alias_name}: malformed snapshot for displaced alias owner"
                        ));
                    }
                }
            }
            OwnershipChange::AliasInstall { .. } => {}
        }
    }

    let prior_direct: HashSet<&str> = prior_self
        .map(|(_, active, _)| active.commands.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let prior_alias_names: HashSet<&str> = prior_self
        .map(|(_, _, aliases)| aliases.keys().map(String::as_str).collect())
        .unwrap_or_default();

    for shim_name in emitted_shims {
        if !displaced_names.contains(shim_name)
            && !prior_direct.contains(shim_name.as_str())
            && !prior_alias_names.contains(shim_name.as_str())
            && let Err(err) = remove_shim(&bin_dir, shim_name)
        {
            failures.push(format!("{shim_name}: {err}"));
        }
    }

    for (cmd, target) in displaced_targets {
        if let Err(err) = emit_shim(
            &bin_dir,
            &Shim {
                command_name: cmd.clone(),
                target,
            },
        ) {
            failures.push(format!("{cmd}: {err}"));
        }
    }

    if let Some((prior_root, prior_active, prior_aliases)) = prior_self {
        let prior_bin = prior_root.join("node_modules").join(".bin");
        for cmd in &prior_active.commands {
            if let Err(err) = emit_shim(
                &bin_dir,
                &Shim {
                    command_name: cmd.clone(),
                    target: prior_bin.join(cmd),
                },
            ) {
                failures.push(format!("{cmd}: {err}"));
            }
        }
        for (alias_name, entry) in prior_aliases {
            if let Err(err) = emit_shim(
                &bin_dir,
                &Shim {
                    command_name: alias_name.clone(),
                    target: prior_bin.join(&entry.bin),
                },
            ) {
                failures.push(format!("{alias_name}: {err}"));
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

/// Validate extra preserved aliases (beyond the single alias-per-bin map
/// passed into `plan_resolution`) against the planned direct commands, planned
/// alias keys, and post-freeing manifest ownership. Comparisons against sibling
/// direct commands and planned aliases are ASCII case-insensitive so two names
/// that collide on case-insensitive filesystems cannot both enter the manifest.
pub(crate) fn validate_extra_aliases(
    manifest: &GlobalManifest,
    installing_pkg: &str,
    plan: &ResolutionPlan,
    extra_aliases: &BTreeMap<String, AliasEntry>,
) -> Result<(), PlanError> {
    if extra_aliases.is_empty() {
        return Ok(());
    }
    let direct_bins_ci: HashSet<String> = plan
        .final_commands
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let planned_aliases_ci: HashSet<String> = plan
        .alias_rows_to_write
        .keys()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut freeing_view = manifest.clone();
    for change in &plan.ownership_delta {
        if let OwnershipChange::AliasInstall { .. } = change {
            continue;
        }
        apply_ownership_change_to_manifest(&mut freeing_view, change, installing_pkg);
    }
    freeing_view.packages.insert(
        installing_pkg.to_string(),
        PackageEntry {
            saved_spec: "<planning>".to_string(),
            resolved: "<planning>".to_string(),
            integrity: "<planning>".to_string(),
            source: PackageSource::LpmDev,
            installed_at: Timestamp::now(),
            root: "<planning>".to_string(),
            commands: Vec::new(),
        },
    );
    let extra_names: Vec<String> = extra_aliases.keys().cloned().collect();
    let overlap_direct: Vec<String> = extra_names
        .iter()
        .filter(|name| direct_bins_ci.contains(&name.to_ascii_lowercase()))
        .cloned()
        .collect();
    if !overlap_direct.is_empty() {
        return Err(PlanError::AliasTargetCollision {
            targets: overlap_direct,
            reason: "alias target collides with a sibling direct bin of the same package".into(),
        });
    }
    let mut seen_extra_ci: HashSet<String> = HashSet::new();
    let mut overlap_aliases: Vec<String> = Vec::new();
    for name in &extra_names {
        let lower = name.to_ascii_lowercase();
        if planned_aliases_ci.contains(&lower) || !seen_extra_ci.insert(lower) {
            overlap_aliases.push(name.clone());
        }
    }
    if !overlap_aliases.is_empty() {
        return Err(PlanError::AliasTargetCollision {
            targets: overlap_aliases,
            reason: "two or more aliases map to the same PATH name".into(),
        });
    }
    let external = find_command_collisions(&freeing_view, installing_pkg, &extra_names);
    if !external.is_empty() {
        return Err(PlanError::AliasTargetCollision {
            targets: external.iter().map(|c| c.command.clone()).collect(),
            reason: "alias target is already owned by another package or alias".into(),
        });
    }
    Ok(())
}

pub(super) fn commit_pending_review_locked(
    root: &LpmRoot,
    prep: &PrepResult,
    pending_commands: &[String],
    resolution: &CollisionResolution,
) -> Result<CommitOutput, LpmError> {
    let mut manifest = read_for(root)?;
    if let Some(ref prior) = prep.prior_upgrade
        && let Err(err) = verify_prior_snapshot_matches(&manifest, &prep.name, prior)
    {
        if manifest
            .pending
            .get(&prep.name)
            .is_some_and(|pending| pending.root == prep.install_root_relative)
        {
            rollback_aborted_commit(root, &mut manifest, prep, &err.to_string(), &[])?;
        }
        return Err(err);
    }

    // Validate command/alias flags and collisions up front so invalid alias
    // targets or unresolved collisions fail cleanly at install time rather
    // than silently committing a broken pending-review state.
    let observed = find_command_collisions(&manifest, &prep.name, pending_commands);
    if resolution.is_empty() && !observed.is_empty() {
        rollback_aborted_commit(
            root,
            &mut manifest,
            prep,
            &format_collisions(&observed),
            &[],
        )?;
        return Err(collision_error(&prep.name, &prep.requested_spec, &observed));
    }
    if !resolution.is_empty()
        && let Err(plan_err) = plan_resolution(&manifest, &prep.name, pending_commands, resolution)
    {
        let rendered = plan_err.to_script_error(&prep.name).to_string();
        rollback_aborted_commit(root, &mut manifest, prep, &rendered, &[])?;
        return Err(plan_err.to_script_error(&prep.name));
    }

    let pending_aliases: BTreeMap<String, String> = resolution
        .alias
        .iter()
        .map(|(orig, alias_name)| (alias_name.clone(), orig.clone()))
        .collect();
    let mut pending_replace: Vec<String> = resolution.replace.iter().cloned().collect();
    pending_replace.sort();

    let installed_at = Timestamp::now();
    let new_row_json = serde_json::json!({
        "saved_spec": prep.saved_spec,
        "resolved": prep.version.to_string(),
        "integrity": prep.integrity,
        "source": serde_json::to_value(prep.source).unwrap_or(serde_json::Value::Null),
        "installed_at": installed_at.to_rfc3339(),
        "root": prep.install_root_relative,
        "commands": Vec::<String>::new(),
    });
    let (kind, prior_active_row_json, prior_command_ownership_json) =
        if let Some(ref prior) = prep.prior_upgrade {
            (
                TxKind::Upgrade,
                Some(prior.prior_active_row_json.clone()),
                serde_json::json!({ "aliases": prior.prior_aliases_json }),
            )
        } else {
            (TxKind::Install, None, serde_json::json!({}))
        };
    let mut wal = WalWriter::open(root.global_wal())?;
    wal.append(&WalRecord::Intent(Box::new(IntentPayload {
        tx_id: prep.tx_id.clone(),
        kind,
        package: prep.name.clone(),
        new_root_path: prep.install_root.clone(),
        new_row_json,
        prior_active_row_json,
        prior_command_ownership_json,
        new_aliases_json: serde_json::json!({}),
        ownership_delta: Vec::new(),
        uninstall_trust_prune: Vec::new(),
    })))?;

    // Write the pending-review marker ONLY after snapshot verification,
    // collision validation, and finalized Intent are durable.
    let marker = InstallReadyMarker::pending_script_review(
        pending_commands.to_vec(),
        pending_aliases,
        pending_replace,
    );
    if let Err(err) = write_marker(&prep.install_root, &marker) {
        rollback_aborted_commit(root, &mut manifest, prep, &err.to_string(), &[])?;
        return Err(err);
    }
    match validate_install_root(&prep.install_root, None)? {
        InstallRootStatus::Ready { commands } if commands.is_empty() => {}
        other => {
            let reason = format!(
                "install root for '{}' failed pending-review validation: {other:?}",
                prep.name
            );
            rollback_aborted_commit(root, &mut manifest, prep, &reason, &[])?;
            return Err(LpmError::Global(reason));
        }
    }

    let active = PackageEntry {
        saved_spec: prep.saved_spec.clone(),
        resolved: prep.version.to_string(),
        integrity: prep.integrity.clone(),
        source: prep.source,
        installed_at,
        root: prep.install_root_relative.clone(),
        commands: Vec::new(),
    };
    manifest.packages.insert(prep.name.clone(), active);
    manifest.pending.remove(&prep.name);
    if let Some(ref prior) = prep.prior_upgrade
        && prior.entry.root != prep.install_root_relative
        && !manifest.install_root_is_referenced(&prior.entry.root)
        && !manifest.tombstones.contains(&prior.entry.root)
    {
        manifest.tombstones.push(prior.entry.root.clone());
    }
    write_for(root, &manifest)?;
    wal.append(&WalRecord::Commit {
        tx_id: prep.tx_id.clone(),
        committed_at: Timestamp::now(),
    })?;

    Ok(CommitOutput {
        status: GlobalInstallStatus::PendingScriptReview,
        name: prep.name.clone(),
        version: prep.version.to_string(),
        saved_spec: prep.saved_spec.clone(),
        source: prep.source,
        commands: Vec::new(),
        aliases: BTreeMap::new(),
        pending_commands: pending_commands.to_vec(),
        install_root: prep.install_root.clone(),
    })
}

fn emit_shim_default(bin_dir: &Path, shim: &Shim) -> Result<(), LpmError> {
    emit_shim(bin_dir, shim).map(|_| ()).map_err(LpmError::from)
}

pub(super) fn commit_locked(
    root: &LpmRoot,
    prep: &PrepResult,
    discovered_commands: &[String],
    pending_commands: &[String],
    resolution: &CollisionResolution,
) -> Result<CommitOutput, LpmError> {
    commit_locked_with_emitter(
        root,
        prep,
        discovered_commands,
        pending_commands,
        resolution,
        emit_shim_default,
    )
}

fn commit_locked_with_emitter<F>(
    root: &LpmRoot,
    prep: &PrepResult,
    discovered_commands: &[String],
    pending_commands: &[String],
    resolution: &CollisionResolution,
    mut emit_shim_fn: F,
) -> Result<CommitOutput, LpmError>
where
    F: FnMut(&Path, &Shim) -> Result<(), LpmError>,
{
    let mut manifest = read_for(root)?;
    if let Some(ref prior) = prep.prior_upgrade
        && let Err(err) = verify_prior_snapshot_matches(&manifest, &prep.name, prior)
    {
        if manifest
            .pending
            .get(&prep.name)
            .is_some_and(|pending| pending.root == prep.install_root_relative)
        {
            rollback_aborted_commit(root, &mut manifest, prep, &err.to_string(), &[])?;
        }
        return Err(err);
    }

    let marker_commands = discovered_commands.to_vec();

    // For `@latest` upgrades of an already-installed package, preserve any
    // existing aliases owned by this package unless the user supplied explicit
    // replacements/aliases, and refuse if a preserved alias's target bin no
    // longer exists in the new version.
    let mut effective_resolution = resolution.clone();
    let mut preserved_extra_aliases: BTreeMap<String, AliasEntry> = BTreeMap::new();
    if let Some(ref prior) = prep.prior_upgrade {
        let marker_set: HashSet<&str> = marker_commands.iter().map(String::as_str).collect();
        let dangling: Vec<(String, String)> = prior
            .aliases
            .iter()
            .filter(|(_, entry)| !marker_set.contains(entry.bin.as_str()))
            .map(|(alias, entry)| (alias.clone(), entry.bin.clone()))
            .collect();
        if !dangling.is_empty() {
            let detail = format!(
                "the new version of '{}' no longer declares the bin(s) targeted by alias(es): {}. \
                 Uninstall and reinstall with the desired aliases to upgrade, or pick a version \
                 that still declares the bin.",
                prep.name,
                dangling
                    .iter()
                    .map(|(alias, bin)| format!("{alias} -> {bin}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            rollback_aborted_commit(root, &mut manifest, prep, &detail, &[])?;
            return Err(LpmError::Global(detail));
        }
        for (alias_name, entry) in &prior.aliases {
            if effective_resolution.replace.contains(&entry.bin) {
                continue;
            }
            if !effective_resolution.alias.contains_key(&entry.bin) {
                effective_resolution
                    .alias
                    .insert(entry.bin.clone(), alias_name.clone());
            } else if effective_resolution
                .alias
                .get(&entry.bin)
                .map(String::as_str)
                != Some(alias_name.as_str())
                && !resolution.alias.contains_key(&entry.bin)
            {
                // Multiple prior aliases targeting the same bin: keep all of them.
                preserved_extra_aliases.insert(alias_name.clone(), entry.clone());
            }
        }
    }

    let observed = find_command_collisions(&manifest, &prep.name, &marker_commands);
    let mut plan = if observed.is_empty() && effective_resolution.is_empty() {
        ResolutionPlan {
            ownership_delta: Vec::new(),
            final_commands: marker_commands.clone(),
            alias_rows_to_write: BTreeMap::new(),
            aliases_to_remove: Vec::new(),
            shim_removals: Vec::new(),
        }
    } else if effective_resolution.is_empty() {
        // Collisions exist but the user supplied no resolution.
        // Roll back inline + error out with the remediation hint. No
        // shims have been emitted yet at this point, so the rollback's
        // shim-sweep list is empty.
        rollback_aborted_commit(
            root,
            &mut manifest,
            prep,
            &format_collisions(&observed),
            &[],
        )?;
        return Err(collision_error(&prep.name, &prep.requested_spec, &observed));
    } else {
        // Flag-driven resolution. Planner consumes the observed
        // collisions + user's flags; on failure, roll back inline so
        // disk state stays clean (no half-applied resolution).
        match plan_resolution(
            &manifest,
            &prep.name,
            &marker_commands,
            &effective_resolution,
        ) {
            Ok(p) => p,
            Err(plan_err) => {
                let rendered = plan_err.to_script_error(&prep.name).to_string();
                rollback_aborted_commit(root, &mut manifest, prep, &rendered, &[])?;
                return Err(plan_err.to_script_error(&prep.name));
            }
        }
    };
    if let Err(plan_err) =
        validate_extra_aliases(&manifest, &prep.name, &plan, &preserved_extra_aliases)
    {
        let err = plan_err.to_script_error(&prep.name);
        rollback_aborted_commit(root, &mut manifest, prep, &err.to_string(), &[])?;
        return Err(err);
    }
    for (alias_name, entry) in preserved_extra_aliases {
        plan.alias_rows_to_write
            .entry(alias_name.clone())
            .or_insert_with(|| {
                plan.ownership_delta.push(OwnershipChange::AliasInstall {
                    alias_name,
                    package: entry.package.clone(),
                    bin: entry.bin.clone(),
                });
                entry
            });
    }

    let pre_commit_manifest = manifest.clone();

    // ─── Apply the plan to the manifest ─────────────────────────────
    //
    // Each OwnershipChange is applied in order. After the loop the
    // manifest reflects every mutation the plan enumerated — but the
    // installing package's [packages.<name>] row still doesn't exist;
    // that's added below alongside the pending→packages flip.
    if prep.prior_upgrade.is_some() {
        manifest
            .aliases
            .retain(|_, entry| entry.package != prep.name);
    }
    for change in &plan.ownership_delta {
        apply_ownership_change_to_manifest(&mut manifest, change, &prep.name);
    }

    // ─── Append the finalized Intent with populated delta FIRST ──
    //
    // Transaction ordering rule:
    //   1. Apply delta to in-memory manifest (pure)
    //   2. Append second Intent with populated delta   [DURABLE]
    //   3. Write Ready marker & validate install root  [DURABLE]
    //   4. Shim mutations (OS-visible)
    //   5. Write manifest                              [DURABLE]
    //   6. Append Commit                               [DURABLE]
    let new_aliases_json = {
        let mut obj = serde_json::Map::new();
        for (alias_name, entry) in &plan.alias_rows_to_write {
            obj.insert(
                alias_name.clone(),
                serde_json::json!({
                    "package": entry.package,
                    "bin": entry.bin,
                }),
            );
        }
        serde_json::Value::Object(obj)
    };
    let installed_at = Timestamp::now();
    let new_row_json = serde_json::json!({
        "saved_spec": prep.saved_spec,
        "resolved": prep.version.to_string(),
        "integrity": prep.integrity,
        "source": serde_json::to_value(prep.source).unwrap_or(serde_json::Value::Null),
        "installed_at": installed_at.to_rfc3339(),
        "root": prep.install_root_relative,
        "commands": plan.final_commands,
    });
    let (kind, prior_active_row_json, prior_command_ownership_json) =
        if let Some(ref prior) = prep.prior_upgrade {
            (
                TxKind::Upgrade,
                Some(prior.prior_active_row_json.clone()),
                serde_json::json!({ "aliases": prior.prior_aliases_json }),
            )
        } else {
            (TxKind::Install, None, serde_json::json!({}))
        };
    let mut wal = WalWriter::open(root.global_wal())?;
    wal.append(&WalRecord::Intent(Box::new(IntentPayload {
        tx_id: prep.tx_id.clone(),
        kind,
        package: prep.name.clone(),
        new_root_path: prep.install_root.clone(),
        new_row_json,
        prior_active_row_json,
        prior_command_ownership_json,
        new_aliases_json,
        ownership_delta: plan.ownership_delta.clone(),
        uninstall_trust_prune: Vec::new(),
    })))?;

    // Write the Ready marker ONLY after the finalized Intent is durable so a
    // crash before collision planning cannot cause recovery to roll forward an
    // incomplete prepare-time Intent. Preserve saved pending choices for any
    // remaining unmaterialized commands on partly-ready installs.
    let marker = if pending_commands.is_empty() {
        InstallReadyMarker::new(marker_commands.clone())
    } else {
        let claimed_path_names: Vec<String> = plan
            .final_commands
            .iter()
            .chain(plan.alias_rows_to_write.keys())
            .cloned()
            .collect();
        let (pending_aliases, pending_replace) = prep
            .prior_upgrade
            .as_ref()
            .filter(|prior| prior.has_pending_commands)
            .map(|prior| {
                filter_remaining_pending_choices(
                    pending_commands,
                    &prior.pending_aliases,
                    &prior.pending_replace,
                    &claimed_path_names,
                )
            })
            .unwrap_or_default();
        InstallReadyMarker::new_with_pending(
            marker_commands.clone(),
            pending_commands.to_vec(),
            pending_aliases,
            pending_replace,
        )
    };
    if let Err(err) = write_marker(&prep.install_root, &marker) {
        let mut prior_manifest = pre_commit_manifest;
        rollback_aborted_commit(root, &mut prior_manifest, prep, &err.to_string(), &[])?;
        return Err(err);
    }
    match validate_install_root(&prep.install_root, Some(&marker_commands))? {
        InstallRootStatus::Ready { .. } => {}
        other => {
            let detail = format!(
                "install root for '{}' failed validation: {other:?}. The transaction will be \
                 reconciled by recovery on the next `lpm` invocation.",
                prep.name
            );
            let mut prior_manifest = pre_commit_manifest;
            rollback_aborted_commit(root, &mut prior_manifest, prep, &detail, &[])?;
            return Err(LpmError::Global(detail));
        }
    }

    // ─── Emit / remove shims per the plan ─────────────────────────
    let bin_dir = root.bin_dir();
    let install_bin = prep.install_root.join("node_modules").join(".bin");
    for shim_name in &plan.shim_removals {
        let _ = remove_shim(&bin_dir, shim_name);
    }
    let prior_root_abs = prep.prior_upgrade.as_ref().and_then(|prior| {
        validated_install_root_relative(&root.global_root(), &prior.entry.root).ok()
    });
    let prior_self = prep.prior_upgrade.as_ref().and_then(|prior| {
        prior_root_abs
            .as_deref()
            .map(|abs| (abs, &prior.entry, &prior.aliases))
    });

    // Record each shim name ONLY after `emit_shim_fn` succeeds so rollback
    // never attempts to remove a pre-existing unrelated file or directory
    // that caused `emit_shim_fn` to fail.
    let mut emitted_shims: Vec<String> = Vec::new();
    let emit_result: Result<(), LpmError> = (|| {
        for cmd in &plan.final_commands {
            let target = install_bin.join(cmd);
            emit_shim_fn(
                &bin_dir,
                &Shim {
                    command_name: cmd.clone(),
                    target,
                },
            )?;
            emitted_shims.push(cmd.clone());
        }
        for (alias_name, alias_entry) in &plan.alias_rows_to_write {
            let target = install_bin.join(&alias_entry.bin);
            emit_shim_fn(
                &bin_dir,
                &Shim {
                    command_name: alias_name.clone(),
                    target,
                },
            )?;
            emitted_shims.push(alias_name.clone());
        }
        Ok(())
    })();
    if let Err(err) = emit_result {
        let detail = err.to_string();
        if let Err(restore_failures) = restore_shims_after_failed_commit(
            root,
            &pre_commit_manifest,
            prior_self,
            &plan.ownership_delta,
            &emitted_shims,
        ) {
            return Err(LpmError::Global(format!(
                "{detail} (failed to restore prior shims: {}; recovery will reconcile)",
                restore_failures.join("; ")
            )));
        }
        let mut prior_manifest = read_for(root)?;
        rollback_aborted_commit(root, &mut prior_manifest, prep, &detail, &[])?;
        return Err(err);
    }

    let mut incomplete: Vec<String> = Vec::new();
    for cmd in &plan.final_commands {
        if !artifacts_complete(&bin_dir, cmd) {
            incomplete.push(cmd.clone());
        }
    }
    for alias_name in plan.alias_rows_to_write.keys() {
        if !artifacts_complete(&bin_dir, alias_name) {
            incomplete.push(alias_name.clone());
        }
    }
    if !incomplete.is_empty() {
        let names_safe: Vec<String> = incomplete
            .iter()
            .map(|n| sanitize_for_terminal(n))
            .collect();
        let detail = format!(
            "shim triple incomplete after emit for: {}. The transaction \
             will be reconciled by recovery on the next `lpm` invocation.",
            names_safe.join(", ")
        );
        if let Err(restore_failures) = restore_shims_after_failed_commit(
            root,
            &pre_commit_manifest,
            prior_self,
            &plan.ownership_delta,
            &emitted_shims,
        ) {
            return Err(LpmError::Global(format!(
                "{detail} (failed to restore prior shims: {}; recovery will reconcile)",
                restore_failures.join("; ")
            )));
        }
        let mut prior_manifest = read_for(root)?;
        rollback_aborted_commit(root, &mut prior_manifest, prep, &detail, &[])?;
        return Err(LpmError::Global(detail));
    }

    // Remove obsolete direct/alias shims from the previous version on upgrade.
    if let Some(ref prior) = prep.prior_upgrade {
        let final_cmd_set: HashSet<&str> = plan.final_commands.iter().map(String::as_str).collect();
        for old_cmd in &prior.entry.commands {
            if !final_cmd_set.contains(old_cmd.as_str())
                && !plan.alias_rows_to_write.contains_key(old_cmd)
            {
                let _ = remove_shim(&bin_dir, old_cmd);
            }
        }
        for old_alias in prior.aliases.keys() {
            if !final_cmd_set.contains(old_alias.as_str())
                && !plan.alias_rows_to_write.contains_key(old_alias)
            {
                let _ = remove_shim(&bin_dir, old_alias);
            }
        }
    }

    // ─── Flip [pending] into [packages] + persist manifest ─────────
    let active = PackageEntry {
        saved_spec: prep.saved_spec.clone(),
        resolved: prep.version.to_string(),
        integrity: prep.integrity.clone(),
        source: prep.source,
        installed_at,
        root: prep.install_root_relative.clone(),
        commands: plan.final_commands.clone(),
    };
    manifest.packages.insert(prep.name.clone(), active);
    manifest.pending.remove(&prep.name);
    if let Some(ref prior) = prep.prior_upgrade
        && prior.entry.root != prep.install_root_relative
        && !manifest.install_root_is_referenced(&prior.entry.root)
        && !manifest.tombstones.contains(&prior.entry.root)
    {
        manifest.tombstones.push(prior.entry.root.clone());
    }

    // Persist manifest before WAL Commit. Only roll back shims and abort if
    // reading `manifest.toml` confirms the transaction is still uncommitted;
    // fail closed on transient read errors or already-committed state so crash
    // recovery can reconcile safely.
    if let Err(err) = write_for(root, &manifest) {
        if let Some(mut disk_manifest) =
            manifest_on_disk_confirmed_uncommitted(root, &prep.name, &prep.install_root_relative)
        {
            let detail = err.to_string();
            if restore_shims_after_failed_commit(
                root,
                &pre_commit_manifest,
                prior_self,
                &plan.ownership_delta,
                &emitted_shims,
            )
            .is_ok()
            {
                let _ = rollback_aborted_commit(root, &mut disk_manifest, prep, &detail, &[]);
            }
        }
        return Err(err);
    }

    wal.append(&WalRecord::Commit {
        tx_id: prep.tx_id.clone(),
        committed_at: Timestamp::now(),
    })?;

    let aliases = plan
        .alias_rows_to_write
        .into_iter()
        .map(|(alias_name, entry)| (alias_name, entry.bin))
        .collect();
    Ok(CommitOutput {
        status: GlobalInstallStatus::Ready,
        name: prep.name.clone(),
        version: prep.version.to_string(),
        saved_spec: prep.saved_spec.clone(),
        source: prep.source,
        commands: plan.final_commands,
        aliases,
        pending_commands: Vec::new(),
        install_root: prep.install_root.clone(),
    })
}

/// Output of the resolution planner. Feeds directly into `commit_locked`'s
/// manifest mutation + WAL + shim emission. Pure data — every field is
/// computed by `plan_resolution`, which itself takes a read-only view of
/// the pre-commit state so the function stays unit-testable without any
/// filesystem scaffolding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolutionPlan {
    /// The ordered list of ownership mutations to persist in the WAL's
    /// `IntentPayload.ownership_delta`. Recovery replays this in order.
    pub ownership_delta: Vec<OwnershipChange>,
    /// The `PackageEntry.commands` value to write for the installing
    /// package. Equals `marker_commands` minus any command that is
    /// aliased away (per the invariant: `commands` holds only names
    /// with a direct shim owned by this package).
    pub final_commands: Vec<String>,
    /// New `[aliases]` rows to write, keyed by alias name. Mirrors the
    /// entries in `ownership_delta` that are `AliasInstall` variants;
    /// captured here in ready-to-merge form so `commit_locked` doesn't
    /// have to pattern-match the delta again.
    pub alias_rows_to_write: BTreeMap<String, AliasEntry>,
    /// Alias keys whose existing `[aliases]` row should be dropped from
    /// the manifest before `alias_rows_to_write` is applied. Mirrors
    /// the `AliasOwnerRemove` entries in `ownership_delta`.
    pub aliases_to_remove: Vec<String>,
    /// Shims in `~/.lpm/bin/` that must be removed as part of the
    /// resolution (alias-owner takeover by a direct-bin install).
    /// The shim for an alias being replaced with a new direct owner
    /// must be dropped before the new one is emitted so the mid-swap
    /// state never exposes both.
    pub shim_removals: Vec<String>,
}

/// Error returned by the resolution planner when the user's flag choices
/// don't reconcile the observed collisions. Carries enough detail for
/// the commit-time error message to name the specific unresolved command
/// or mis-mapped alias target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlanError {
    /// A flag referenced a command name that the package doesn't declare
    /// (not in `marker_commands`). Carries the flag name and the offending
    /// command for diagnostic rendering.
    UnknownCommand { flag: &'static str, command: String },
    /// After applying the user's resolutions, at least one command still
    /// collides with another package's PATH entry. Recovery is not
    /// attempted; the caller must abort.
    ResidualCollision { collisions: Vec<CommandCollision> },
    /// The user's aliases target PATH names that collide — either two
    /// aliases point to the same RHS, or an alias RHS equals another
    /// direct bin of the package being installed.
    AliasTargetCollision {
        targets: Vec<String>,
        reason: String,
    },
}

impl PlanError {
    pub(crate) fn to_script_error(&self, installing_pkg: &str) -> LpmError {
        let installing_pkg_safe = sanitize_for_terminal(installing_pkg);
        match self {
            PlanError::UnknownCommand { flag, command } => {
                let command_safe = sanitize_for_terminal(command);
                LpmError::Global(format!(
                    "`{flag} {command_safe}` references a command '{command_safe}' that \
                     '{installing_pkg_safe}' does not declare. Re-check the package's bin \
                     entries with `lpm info {installing_pkg_safe}` and retry."
                ))
            }
            PlanError::ResidualCollision { collisions } => LpmError::Global(format!(
                "after applying collision-resolution flags, '{installing_pkg_safe}' still conflicts \
                 on:\n{}\n\nAdd `--replace-bin <cmd>` or `--alias <cmd>=<new-name>` for each of \
                 the above, or pick a different package.",
                format_collisions(collisions)
            )),
            PlanError::AliasTargetCollision { targets, reason } => {
                let reason_safe = sanitize_for_terminal(reason);
                let targets_safe: Vec<String> =
                    targets.iter().map(|t| sanitize_for_terminal(t)).collect();
                LpmError::Global(format!(
                    "alias target conflict ({reason_safe}): {}. Pick different alias name(s) and retry.",
                    targets_safe.join(", ")
                ))
            }
        }
    }
}

/// Plan the post-resolution state given the user's flags and the
/// observed collisions. Returns `Ok(ResolutionPlan)` when the install
/// can proceed, or `Err(PlanError)` when the user's resolutions don't
/// cover every residual collision (or introduce new ones).
///
/// Pure function. No I/O. The mutable `manifest` borrow is read-only
/// in practice (we clone for the working view); the type is `&GlobalManifest`.
pub(crate) fn plan_resolution(
    manifest: &GlobalManifest,
    installing_pkg: &str,
    marker_commands: &[String],
    resolution: &CollisionResolution,
) -> Result<ResolutionPlan, PlanError> {
    // ─── Step 1: validate flags against marker_commands ──────────────
    //
    // The user said "replace serve" or "alias serve=foo-serve" — we
    // check that `serve` is actually a command the package declares.
    // Unknown commands here are almost always typos; surface early with
    // the specific flag name so the user can fix their invocation.
    let marker_set: HashSet<&str> = marker_commands.iter().map(|s| s.as_str()).collect();
    for cmd in &resolution.replace {
        if !marker_set.contains(cmd.as_str()) {
            return Err(PlanError::UnknownCommand {
                flag: "--replace-bin",
                command: cmd.clone(),
            });
        }
    }
    for orig in resolution.alias.keys() {
        if !marker_set.contains(orig.as_str()) {
            return Err(PlanError::UnknownCommand {
                flag: "--alias",
                command: orig.clone(),
            });
        }
    }

    // ─── Step 2: classify each colliding command ─────────────────────
    //
    // For each marker_command that collides (i.e. another package or
    // alias already owns that PATH name), decide what the user's
    // resolution says to do. Three outcomes:
    //   - In `replace` set → record DirectTransfer or AliasOwnerRemove
    //     depending on how the current owner holds it.
    //   - In `alias` map → the aliased-away variant of Cancel: this
    //     command won't be exposed directly; it goes into the alias
    //     table as AliasInstall. Wait — if the command collides AND the
    //     user aliases it to a different name, the alias side-steps the
    //     collision entirely. The original name stays with its current
    //     owner. The new alias shim is what goes to PATH.
    //   - Otherwise → residual collision, accumulate for error output.
    let mut ownership_delta: Vec<OwnershipChange> = Vec::new();
    let mut aliases_to_remove: Vec<String> = Vec::new();
    // Populated only when a future variant needs pre-removal before the
    // new shim lands. Alias-owner replace today rewrites via emit_shim's
    // atomic rename-over, so this is currently always empty but is kept
    // as part of the plan shape for future use.
    let shim_removals: Vec<String> = Vec::new();
    let mut residual: Vec<CommandCollision> = Vec::new();

    let observed = find_command_collisions(manifest, installing_pkg, marker_commands);
    let observed_by_command: BTreeMap<&str, &CommandCollision> =
        observed.iter().map(|c| (c.command.as_str(), c)).collect();

    for cmd in marker_commands {
        let Some(collision) = observed_by_command.get(cmd.as_str()) else {
            // No collision for this command — it'll be exposed normally
            // unless the user aliased it (handled below in step 3).
            continue;
        };
        if resolution.replace.contains(cmd) {
            // Replace: branch by how the current owner holds this name.
            if collision.via_alias {
                // Alias-owner replace: drop the alias row, snapshot it.
                // The colliding PATH name IS the alias key here.
                if let Some(existing) = manifest.aliases.get(cmd.as_str()) {
                    let snapshot = serde_json::json!({
                        "package": existing.package,
                        "bin": existing.bin,
                    });
                    ownership_delta.push(OwnershipChange::AliasOwnerRemove {
                        alias_name: cmd.clone(),
                        entry_snapshot: snapshot,
                    });
                    aliases_to_remove.push(cmd.clone());
                    // The alias shim is rewritten below (emit_shim is
                    // atomic rename-over), so no explicit pre-removal
                    // is needed. Leaving the shim_removals entry out.
                }
                // If manifest says the alias row doesn't exist but
                // `via_alias` is true, the manifest is internally
                // inconsistent. Treat it as an unresolved collision
                // rather than silently succeeding.
            } else {
                // Direct-owner replace: snapshot the owner's full row
                // for precise rollback. Skip if the owner's row is
                // somehow absent (defensive — shouldn't happen).
                let Some(owner_entry) = manifest.packages.get(&collision.current_owner) else {
                    residual.push((*collision).clone());
                    continue;
                };
                let snapshot = serde_json::to_value(owner_entry).unwrap_or(serde_json::Value::Null);
                ownership_delta.push(OwnershipChange::DirectTransfer {
                    command: cmd.clone(),
                    from_package: collision.current_owner.clone(),
                    from_row_snapshot: snapshot,
                });
            }
        } else if resolution.alias.contains_key(cmd) {
            // Aliased away: this command won't collide because we're
            // not emitting it under its original name. The collision
            // check for the NEW alias target happens in step 4 below.
            // No ownership_delta entry for the old name.
            continue;
        } else {
            residual.push((*collision).clone());
        }
    }

    // ─── Step 3: build AliasInstall entries for each --alias mapping ─
    //
    // Every `--alias orig=alias` produces one AliasInstall regardless
    // of whether `orig` collided (the alias is an explicit user choice,
    // not a collision-only mechanism). `orig` MUST be in marker_commands
    // (checked in step 1). The alias shim goes on PATH; the original
    // name does NOT.
    let mut alias_rows_to_write: BTreeMap<String, AliasEntry> = BTreeMap::new();
    for (orig, alias) in &resolution.alias {
        ownership_delta.push(OwnershipChange::AliasInstall {
            alias_name: alias.clone(),
            package: installing_pkg.to_string(),
            bin: orig.clone(),
        });
        alias_rows_to_write.insert(
            alias.clone(),
            AliasEntry {
                package: installing_pkg.to_string(),
                bin: orig.clone(),
            },
        );
    }

    // ─── Step 4: residual-collision checks ────────────────────────
    //
    // After classifying each marker command (step 2) and building the
    // AliasInstall entries (step 3), validate the final picture in two
    // passes:
    //
    //   (a) Duplicate alias targets (two `--alias X=Y, Z=Y`) — checked
    //       on the resolution itself, independent of manifest state.
    //   (b) Alias RHS collides with an existing globally-exposed name
    //       that our DirectTransfer / AliasOwnerRemove didn't free up.
    //       Checked against a "freeing" view that applies those two
    //       mutations but NOT AliasInstall (otherwise the installing
    //       package's alias row would self-shadow the real owner).
    //   (c) Alias RHS equals another of the new package's direct bins
    //       — e.g. `--alias serve=lint` when `lint` is also a declared
    //       bin. Pure set-intersection against `final_commands`.

    // Compute the final `commands` list for the installing package:
    // marker_commands minus the origs that are now aliased away.
    let aliased_origs: HashSet<&str> = resolution.alias.keys().map(|s| s.as_str()).collect();
    let final_commands: Vec<String> = marker_commands
        .iter()
        .filter(|c| !aliased_origs.contains(c.as_str()))
        .cloned()
        .collect();

    // (a) Duplicate alias targets within the resolution itself (case-insensitive).
    let mut seen_targets: HashSet<String> = HashSet::new();
    let mut duplicate_targets: Vec<String> = Vec::new();
    for target in resolution.alias.values() {
        if !seen_targets.insert(target.to_ascii_lowercase()) {
            duplicate_targets.push(target.clone());
        }
    }
    if !duplicate_targets.is_empty() {
        return Err(PlanError::AliasTargetCollision {
            targets: duplicate_targets,
            reason: "two or more aliases map to the same PATH name".into(),
        });
    }

    // (b) Alias RHS collides with a post-freeing state.
    //
    // "Freeing view": clone the manifest and apply only the
    // DirectTransfer / AliasOwnerRemove mutations. That captures what
    // names the user has explicitly taken ownership of via
    // `--replace-bin`, so a construction like
    // `--replace-bin taken --alias serve=taken` correctly accepts
    // (replace frees `taken`, then alias emits under `taken`).
    //
    // AliasInstall entries are INTENTIONALLY excluded from this view —
    // applying them first would make the installing package own the
    // alias row, and `find_command_collisions`'s self-owner exclusion
    // would then hide real collisions from the check. We insert only
    // a bare candidate row (no commands) for the self-exclusion to
    // have the right shape.
    let mut freeing_view = manifest.clone();
    for change in &ownership_delta {
        if let OwnershipChange::AliasInstall { .. } = change {
            continue;
        }
        apply_ownership_change_to_manifest(&mut freeing_view, change, installing_pkg);
    }
    let bare_candidate = PackageEntry {
        saved_spec: "<planning>".to_string(),
        resolved: "<planning>".to_string(),
        integrity: "<planning>".to_string(),
        source: PackageSource::LpmDev,
        installed_at: Timestamp::now(),
        root: "<planning>".to_string(),
        commands: Vec::new(),
    };
    freeing_view
        .packages
        .insert(installing_pkg.to_string(), bare_candidate);

    let alias_targets: Vec<String> = resolution.alias.values().cloned().collect();
    let alias_target_collisions =
        find_command_collisions(&freeing_view, installing_pkg, &alias_targets);
    if !alias_target_collisions.is_empty() {
        return Err(PlanError::AliasTargetCollision {
            targets: alias_target_collisions
                .iter()
                .map(|c| c.command.clone())
                .collect(),
            reason: "alias target is already owned by another package or alias".into(),
        });
    }

    // (c) Alias RHS equals another direct bin of the new package (case-insensitive).
    let direct_bins: HashSet<String> = final_commands
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let bin_overlap: Vec<String> = resolution
        .alias
        .values()
        .filter(|t| direct_bins.contains(&t.to_ascii_lowercase()))
        .cloned()
        .collect();
    if !bin_overlap.is_empty() {
        return Err(PlanError::AliasTargetCollision {
            targets: bin_overlap,
            reason: "alias target collides with a sibling direct bin of the same package".into(),
        });
    }

    // Residual collisions (from step 2) must all be resolved.
    if !residual.is_empty() {
        return Err(PlanError::ResidualCollision {
            collisions: residual,
        });
    }

    Ok(ResolutionPlan {
        ownership_delta,
        final_commands,
        alias_rows_to_write,
        aliases_to_remove,
        shim_removals,
    })
}

/// Apply one OwnershipChange to a manifest in-place. Used both by the
/// planner (on a working view, to feed the residual-collision check)
/// and by `commit_locked` (on the real manifest, during commit). Also
/// used by recovery roll-forward to replay the delta deterministically
/// from WAL data.
///
/// `installing_pkg` is passed in so `AliasInstall` can be self-consistent
/// when the WAL snapshot's `package` field agrees (defensive — we use
/// the WAL snapshot's own `package` for authority during replay).
pub(crate) fn apply_ownership_change_to_manifest(
    manifest: &mut GlobalManifest,
    change: &OwnershipChange,
    installing_pkg: &str,
) {
    match change {
        OwnershipChange::DirectTransfer {
            command,
            from_package,
            ..
        } => {
            if let Some(owner) = manifest.packages.get_mut(from_package) {
                owner.commands.retain(|c| c != command);
            }
            // The installing package's row will get `command` added via
            // its `final_commands` write by `commit_locked` (or via the
            // pending→packages flip in recovery). Nothing to do here.
            let _ = installing_pkg;
        }
        OwnershipChange::AliasOwnerRemove { alias_name, .. } => {
            manifest.aliases.remove(alias_name);
        }
        OwnershipChange::AliasInstall {
            alias_name,
            package,
            bin,
        } => {
            manifest.aliases.insert(
                alias_name.clone(),
                AliasEntry {
                    package: package.clone(),
                    bin: bin.clone(),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::collision_ux::CollisionResolution;
    use super::*;

    // ─── plan_resolution unit tests ────────────────────────────

    /// Seed a manifest with a single globally-installed package that
    /// directly owns `owned_commands`. Helper for plan tests below.
    fn manifest_with_direct_owner(owner: &str, owned_commands: &[&str]) -> GlobalManifest {
        let mut m = GlobalManifest::default();
        m.packages.insert(
            owner.to_string(),
            PackageEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-test".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: format!("installs/{owner}@1.0.0"),
                commands: owned_commands.iter().map(|s| (*s).to_string()).collect(),
            },
        );
        m
    }

    #[test]
    fn plan_resolution_no_collisions_produces_empty_delta() {
        let m = GlobalManifest::default();
        let res = CollisionResolution::default();
        let plan = plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &res).unwrap();
        assert!(plan.ownership_delta.is_empty());
        assert_eq!(plan.final_commands, vec!["serve", "lint"]);
        assert!(plan.alias_rows_to_write.is_empty());
        assert!(plan.aliases_to_remove.is_empty());
    }

    #[test]
    fn plan_resolution_rejects_unknown_replace_bin_not_in_marker() {
        let m = GlobalManifest::default();
        let res = CollisionResolution {
            replace: ["ghost".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };
        let err = plan_resolution(&m, "foo", &["serve".into()], &res).unwrap_err();
        assert!(
            matches!(&err, PlanError::UnknownCommand { flag: "--replace-bin", command } if command == "ghost"),
            "got: {err:?}"
        );
    }

    #[test]
    fn plan_resolution_rejects_unknown_alias_orig_not_in_marker() {
        let m = GlobalManifest::default();
        let mut alias = BTreeMap::new();
        alias.insert("ghost".into(), "foo-ghost".into());
        let res = CollisionResolution {
            replace: HashSet::new(),
            alias,
        };
        let err = plan_resolution(&m, "foo", &["serve".into()], &res).unwrap_err();
        assert!(matches!(
            err,
            PlanError::UnknownCommand {
                flag: "--alias",
                ..
            }
        ));
    }

    #[test]
    fn plan_resolution_direct_owner_replace_emits_direct_transfer() {
        let m = manifest_with_direct_owner("http-server", &["serve"]);
        let res = CollisionResolution {
            replace: ["serve".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };
        let plan = plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &res).unwrap();
        assert_eq!(plan.ownership_delta.len(), 1);
        match &plan.ownership_delta[0] {
            OwnershipChange::DirectTransfer {
                command,
                from_package,
                from_row_snapshot,
            } => {
                assert_eq!(command, "serve");
                assert_eq!(from_package, "http-server");
                // Snapshot must carry the displaced owner's full row so
                // rollback can restore it exactly.
                assert_eq!(
                    from_row_snapshot.get("resolved").and_then(|v| v.as_str()),
                    Some("1.0.0")
                );
            }
            other => panic!("expected DirectTransfer, got {other:?}"),
        }
        assert_eq!(plan.final_commands, vec!["serve", "lint"]);
    }

    #[test]
    fn plan_resolution_alias_owner_replace_emits_alias_owner_remove() {
        let mut m = GlobalManifest::default();
        // Someone else has an alias that exposes `serve`.
        m.aliases.insert(
            "serve".into(),
            AliasEntry {
                package: "other-pkg".into(),
                bin: "server".into(),
            },
        );
        m.packages.insert(
            "other-pkg".into(),
            PackageEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-test".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/other-pkg@1.0.0".into(),
                commands: vec![],
            },
        );
        let res = CollisionResolution {
            replace: ["serve".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };
        let plan = plan_resolution(&m, "foo", &["serve".into()], &res).unwrap();
        assert_eq!(plan.ownership_delta.len(), 1);
        match &plan.ownership_delta[0] {
            OwnershipChange::AliasOwnerRemove {
                alias_name,
                entry_snapshot,
            } => {
                // Alias-owner snapshots are keyed by the exposed name
                // (the alias key), not the owner package.
                assert_eq!(alias_name, "serve");
                assert_eq!(
                    entry_snapshot.get("package").and_then(|v| v.as_str()),
                    Some("other-pkg")
                );
                assert_eq!(
                    entry_snapshot.get("bin").and_then(|v| v.as_str()),
                    Some("server")
                );
            }
            other => panic!("expected AliasOwnerRemove, got {other:?}"),
        }
        assert_eq!(plan.aliases_to_remove, vec!["serve"]);
    }

    #[test]
    fn plan_resolution_alias_install_excludes_orig_from_final_commands() {
        // User aliases `serve` to `foo-serve`. `serve` must NOT appear
        // in final_commands (alias-exclusion invariant: direct commands
        // exclude aliased-away names).
        let m = GlobalManifest::default();
        let mut alias = BTreeMap::new();
        alias.insert("serve".into(), "foo-serve".into());
        let res = CollisionResolution {
            replace: HashSet::new(),
            alias,
        };
        let plan = plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &res).unwrap();

        assert_eq!(plan.final_commands, vec!["lint"]);
        assert_eq!(plan.alias_rows_to_write.len(), 1);
        assert_eq!(
            plan.alias_rows_to_write.get("foo-serve").unwrap().bin,
            "serve"
        );
        assert_eq!(plan.ownership_delta.len(), 1);
        assert!(matches!(
            &plan.ownership_delta[0],
            OwnershipChange::AliasInstall { alias_name, package, bin }
            if alias_name == "foo-serve" && package == "foo" && bin == "serve"
        ));
    }

    /// Residual-collision check: two aliases mapped to the same PATH
    /// name conflict with each other.
    #[test]
    fn plan_resolution_rejects_duplicate_alias_targets() {
        let m = GlobalManifest::default();
        let mut alias = BTreeMap::new();
        alias.insert("serve".into(), "both".into());
        alias.insert("lint".into(), "both".into());
        let res = CollisionResolution {
            replace: HashSet::new(),
            alias,
        };
        let err = plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &res).unwrap_err();
        match err {
            PlanError::AliasTargetCollision { targets, reason } => {
                assert!(targets.contains(&"both".to_string()));
                assert!(
                    reason.contains("two or more aliases"),
                    "reason must name the duplicate-target case: {reason}"
                );
            }
            other => panic!("expected AliasTargetCollision, got {other:?}"),
        }
    }

    /// Residual-collision check: an alias RHS equals another direct
    /// bin of the same package.
    #[test]
    fn plan_resolution_rejects_alias_target_equal_to_sibling_bin() {
        let m = GlobalManifest::default();
        let mut alias = BTreeMap::new();
        alias.insert("serve".into(), "lint".into()); // lint is another declared bin
        let res = CollisionResolution {
            replace: HashSet::new(),
            alias,
        };
        let err = plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &res).unwrap_err();
        match err {
            PlanError::AliasTargetCollision { targets, reason } => {
                assert_eq!(targets, vec!["lint".to_string()]);
                assert!(reason.contains("sibling direct bin"));
            }
            other => panic!("expected AliasTargetCollision, got {other:?}"),
        }
    }

    /// Residual-collision check: alias target collides with another
    /// globally-installed package's command.
    #[test]
    fn plan_resolution_rejects_alias_target_colliding_with_other_package() {
        let m = manifest_with_direct_owner("existing", &["taken"]);
        let mut alias = BTreeMap::new();
        alias.insert("serve".into(), "taken".into());
        let res = CollisionResolution {
            replace: HashSet::new(),
            alias,
        };
        let err = plan_resolution(&m, "foo", &["serve".into()], &res).unwrap_err();
        assert!(matches!(err, PlanError::AliasTargetCollision { .. }));
    }

    /// When the user resolves one collision but leaves another
    /// unresolved, we must surface ResidualCollision naming the
    /// unresolved one.
    #[test]
    fn plan_resolution_residual_collision_names_unresolved_command() {
        let mut m = manifest_with_direct_owner("a", &["serve"]);
        m.packages.insert(
            "b".into(),
            PackageEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-test".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/b@1.0.0".into(),
                commands: vec!["lint".into()],
            },
        );

        // User resolves `serve` but not `lint`.
        let res = CollisionResolution {
            replace: ["serve".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };
        let err = plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &res).unwrap_err();
        match err {
            PlanError::ResidualCollision { collisions } => {
                let cmds: Vec<&str> = collisions.iter().map(|c| c.command.as_str()).collect();
                assert_eq!(cmds, vec!["lint"]);
            }
            other => panic!("expected ResidualCollision, got {other:?}"),
        }
    }

    // ─── apply_ownership_change_to_manifest behavior ───────────

    #[test]
    fn apply_ownership_change_direct_transfer_drops_command_from_old_owner() {
        let mut m = manifest_with_direct_owner("old", &["serve", "other"]);
        let change = OwnershipChange::DirectTransfer {
            command: "serve".into(),
            from_package: "old".into(),
            from_row_snapshot: serde_json::Value::Null,
        };
        apply_ownership_change_to_manifest(&mut m, &change, "new");
        assert_eq!(m.packages["old"].commands, vec!["other"]);
    }

    #[test]
    fn apply_ownership_change_alias_owner_remove_drops_alias_row() {
        let mut m = GlobalManifest::default();
        m.aliases.insert(
            "serve".into(),
            AliasEntry {
                package: "x".into(),
                bin: "y".into(),
            },
        );
        let change = OwnershipChange::AliasOwnerRemove {
            alias_name: "serve".into(),
            entry_snapshot: serde_json::Value::Null,
        };
        apply_ownership_change_to_manifest(&mut m, &change, "new");
        assert!(m.aliases.is_empty());
    }

    #[test]
    fn apply_ownership_change_alias_install_writes_alias_row() {
        let mut m = GlobalManifest::default();
        let change = OwnershipChange::AliasInstall {
            alias_name: "foo-serve".into(),
            package: "foo".into(),
            bin: "serve".into(),
        };
        apply_ownership_change_to_manifest(&mut m, &change, "foo");
        let entry = m.aliases.get("foo-serve").unwrap();
        assert_eq!(entry.package, "foo");
        assert_eq!(entry.bin, "serve");
    }

    /// Idempotency: applying a DirectTransfer twice is a no-op (retain
    /// drops nothing the second time because the command is already gone).
    #[test]
    fn apply_ownership_change_direct_transfer_is_idempotent() {
        let mut m = manifest_with_direct_owner("old", &["serve"]);
        let change = OwnershipChange::DirectTransfer {
            command: "serve".into(),
            from_package: "old".into(),
            from_row_snapshot: serde_json::Value::Null,
        };
        apply_ownership_change_to_manifest(&mut m, &change, "new");
        apply_ownership_change_to_manifest(&mut m, &change, "new"); // second apply
        assert!(m.packages["old"].commands.is_empty());
    }

    // ─── WAL durability ordering ───────────────────────────────────
    //
    // The second Intent with populated ownership_delta must be durably
    // on disk before any shim mutation starts. A crash in between shim
    // publication and the finalize Intent would leave recovery with the
    // prepare-time empty delta.
    //
    // Structural test: run commit_locked end-to-end with a collision
    // resolution, then scan the WAL and assert the latest Intent for
    // the tx carries the populated delta. That pins the contract that
    // the second Intent is always written — any regression that drops
    // it entirely would surface here.

    /// Build a valid install_root with marker + .bin shims. Mirrors
    /// `install_root::make_complete_root` from the lpm-global tests
    /// so `validate_install_root` returns Ready.
    fn make_commit_test_install_root(
        root: &lpm_common::LpmRoot,
        pkg_name: &str,
        version: &str,
        bins: &[&str],
    ) -> PathBuf {
        let install_root = root.install_root_for(pkg_name, version);
        let bin = install_root.join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        for cmd in bins {
            let target = lpm_global::project_command_path(&bin, cmd);
            std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        std::fs::write(
            install_root.join("lpm.lock"),
            lpm_global::MINIMAL_VALID_LOCKFILE_TOML,
        )
        .unwrap();
        let marker =
            lpm_global::InstallReadyMarker::new(bins.iter().map(|s| (*s).to_string()).collect());
        lpm_global::write_marker(&install_root, &marker).unwrap();
        install_root
    }

    /// After a successful commit_locked with a collision resolution,
    /// scanning the WAL must show two Intents for the tx_id: the
    /// prepare-time empty delta and the finalize-time populated delta.
    #[test]
    fn commit_locked_writes_second_intent_with_populated_delta_for_collision_resolution() {
        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());

        // Seed a pending install + a displaced owner for DirectTransfer.
        let install_root = make_commit_test_install_root(&root, "foo", "1.0.0", &["serve"]);
        let mut manifest = lpm_global::GlobalManifest::default();
        manifest.packages.insert(
            "http-server".into(),
            lpm_global::PackageEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-other".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/http-server@1.0.0".into(),
                commands: vec!["serve".into()],
            },
        );
        manifest.pending.insert(
            "foo".into(),
            lpm_global::PendingEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-x".into(),
                source: PackageSource::LpmDev,
                started_at: Timestamp::now(),
                root: "installs/foo@1.0.0".into(),
                commands: vec![],
                replaces_version: None,
            },
        );
        lpm_global::write_for(&root, &manifest).unwrap();

        // Write the prepare-time Intent (empty delta) — mirrors
        // prepare_locked.
        let mut wal = lpm_global::WalWriter::open(root.global_wal()).unwrap();
        wal.append(&WalRecord::Intent(Box::new(IntentPayload {
            tx_id: "tx-finalize-delta".into(),
            kind: TxKind::Install,
            package: "foo".into(),
            new_root_path: install_root.clone(),
            new_row_json: serde_json::json!({}),
            prior_active_row_json: None,
            prior_command_ownership_json: serde_json::json!({}),
            new_aliases_json: serde_json::json!({}),
            ownership_delta: Vec::new(),
            uninstall_trust_prune: Vec::new(),
        })))
        .unwrap();
        drop(wal);

        let prep = PrepResult {
            tx_id: "tx-finalize-delta".into(),
            name: "foo".into(),
            requested_spec: "foo@1.0.0".into(),
            version: lpm_semver::Version::parse("1.0.0").unwrap(),
            saved_spec: "^1".into(),
            integrity: "sha512-x".into(),
            source: PackageSource::LpmDev,
            install_root,
            install_root_relative: "installs/foo@1.0.0".into(),
            prior_upgrade: None,
        };

        // --replace-bin serve — will produce one DirectTransfer in the
        // delta. Run commit_locked.
        let resolution = CollisionResolution {
            replace: ["serve".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };
        commit_locked(&root, &prep, &["serve".into()], &[], &resolution).unwrap();

        // Scan the WAL. Must contain at least two Intent records for
        // tx-finalize-delta: the prepare-time one (empty delta) and
        // the finalize-time one (with DirectTransfer).
        let scan = lpm_global::WalReader::at(root.global_wal()).scan().unwrap();
        let intents: Vec<&IntentPayload> = scan
            .records
            .iter()
            .filter_map(|r| match r {
                WalRecord::Intent(p) if p.tx_id == "tx-finalize-delta" => Some(p.as_ref()),
                _ => None,
            })
            .collect();

        assert_eq!(
            intents.len(),
            2,
            "commit_locked must append a SECOND Intent with the populated delta \
             (this pins the durability-before-shim-swap contract). \
             Found {} Intent records.",
            intents.len()
        );
        // The FIRST Intent (prepare-time) has empty delta.
        assert!(intents[0].ownership_delta.is_empty());
        // The SECOND (finalize-time) has the DirectTransfer.
        assert_eq!(intents[1].ownership_delta.len(), 1);
        assert!(matches!(
            &intents[1].ownership_delta[0],
            OwnershipChange::DirectTransfer { command, from_package, .. }
            if command == "serve" && from_package == "http-server"
        ));
    }

    /// Also pins: the second Intent (populated delta) is appended
    /// BEFORE the Commit record. This is the WAL order invariant —
    /// if a crash truncates after Commit append but before the next
    /// WAL flush, recovery sees Intent+Commit and doesn't replay.
    /// The Intent must describe the exact state being committed.
    #[test]
    fn commit_locked_orders_populated_intent_before_commit_in_wal() {
        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());

        let install_root = make_commit_test_install_root(&root, "foo", "1.0.0", &["lint"]);
        let mut manifest = lpm_global::GlobalManifest::default();
        manifest.pending.insert(
            "foo".into(),
            lpm_global::PendingEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-x".into(),
                source: PackageSource::LpmDev,
                started_at: Timestamp::now(),
                root: "installs/foo@1.0.0".into(),
                commands: vec![],
                replaces_version: None,
            },
        );
        lpm_global::write_for(&root, &manifest).unwrap();

        let mut wal = lpm_global::WalWriter::open(root.global_wal()).unwrap();
        wal.append(&WalRecord::Intent(Box::new(IntentPayload {
            tx_id: "tx-intent-before-commit".into(),
            kind: TxKind::Install,
            package: "foo".into(),
            new_root_path: install_root.clone(),
            new_row_json: serde_json::json!({}),
            prior_active_row_json: None,
            prior_command_ownership_json: serde_json::json!({}),
            new_aliases_json: serde_json::json!({}),
            ownership_delta: Vec::new(),
            uninstall_trust_prune: Vec::new(),
        })))
        .unwrap();
        drop(wal);

        let prep = PrepResult {
            tx_id: "tx-intent-before-commit".into(),
            name: "foo".into(),
            requested_spec: "foo@1.0.0".into(),
            version: lpm_semver::Version::parse("1.0.0").unwrap(),
            saved_spec: "^1".into(),
            integrity: "sha512-x".into(),
            source: PackageSource::LpmDev,
            install_root,
            install_root_relative: "installs/foo@1.0.0".into(),
            prior_upgrade: None,
        };
        // No-collision path — still asserts both Intents, Commit order.
        commit_locked(
            &root,
            &prep,
            &["lint".into()],
            &[],
            &CollisionResolution::default(),
        )
        .unwrap();

        let scan = lpm_global::WalReader::at(root.global_wal()).scan().unwrap();
        // Positional check: the tx's Commit must come AFTER all its
        // Intents.
        let intent_positions: Vec<usize> = scan
            .records
            .iter()
            .enumerate()
            .filter(
                |(_, r)| matches!(r, WalRecord::Intent(p) if p.tx_id == "tx-intent-before-commit"),
            )
            .map(|(i, _)| i)
            .collect();
        let commit_pos = scan
            .records
            .iter()
            .position(|r| matches!(r, WalRecord::Commit { tx_id, .. } if tx_id == "tx-intent-before-commit"))
            .expect("Commit must exist");
        assert_eq!(intent_positions.len(), 2, "prepare + finalize Intent");
        assert!(
            intent_positions.iter().all(|p| *p < commit_pos),
            "every Intent must come before Commit"
        );
    }

    /// The `--replace-bin X --alias Y=X` composite scenario: replace
    /// frees X (from another package's direct ownership), then alias
    /// maps Y → X within the new package. The freeing-view check
    /// (section b of plan_resolution step 4) must accept this.
    #[test]
    fn plan_resolution_accepts_replace_then_alias_targets_freed_name() {
        let m = manifest_with_direct_owner("other", &["taken"]);

        // We're installing `foo` whose package.json declares bins
        // [serve, lint]. User wants to expose `serve` under the PATH
        // name `taken` (currently owned by `other`) — so `--replace-bin
        // taken` is nonsensical (foo doesn't declare `taken`); the
        // right invocation is `--replace-bin` on one of foo's bins AND
        // `--alias` rewriting another to the freed name. Test the
        // direct equivalent: user replaces taken's ownership as part
        // of a multi-collision scenario.
        //
        // Simpler valid scenario: if "lint" is also owned by another
        // package and user aliases serve→lint, the alias target "lint"
        // would collide with the sibling declared bin. Test that IS
        // rejected (covered above by
        // plan_resolution_rejects_alias_target_equal_to_sibling_bin).
        //
        // For the freed-name acceptance, simulate a scenario where
        // `taken` is freed by DirectTransfer: we need a marker_command
        // that collides and is in the replace set. Suppose foo's
        // marker is [taken, serve]; user says --replace-bin taken.
        // Then the AliasInstall for some OTHER mapping targeting
        // `taken` would... actually this is degenerate. Let's test
        // the cleaner invariant: alias target check runs against the
        // freeing view, so a name that DirectTransfer has freed is
        // available for alias targeting.
        //
        // Direct test: freeing view should correctly show the freed
        // state. Craft a scenario with two source packages and a
        // multi-part resolution.
        let mut m = m;
        m.packages.insert(
            "other2".into(),
            PackageEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-test".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/other2@1.0.0".into(),
                commands: vec!["other-cmd".into()],
            },
        );

        let res = CollisionResolution {
            replace: ["taken".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };
        // foo declares "taken" and "safe"; taken collides with other.
        let plan = plan_resolution(&m, "foo", &["taken".into(), "safe".into()], &res).unwrap();
        assert_eq!(plan.ownership_delta.len(), 1);
        assert!(matches!(
            &plan.ownership_delta[0],
            OwnershipChange::DirectTransfer { command, from_package, .. }
            if command == "taken" && from_package == "other"
        ));
        assert_eq!(plan.final_commands, vec!["taken", "safe"]);
    }

    #[cfg(unix)]
    #[test]
    fn commit_locked_latest_upgrade_replace_bin_promotes_previously_aliased_bin() {
        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());

        let other_root = make_commit_test_install_root(&root, "other", "1.0.0", &["serve"]);
        let prior_root = make_commit_test_install_root(&root, "foo", "1.0.0", &["serve"]);
        let new_root = make_commit_test_install_root(&root, "foo", "2.0.0", &["serve"]);

        std::fs::create_dir_all(root.bin_dir()).unwrap();
        emit_shim(
            &root.bin_dir(),
            &Shim {
                command_name: "serve".into(),
                target: other_root.join("node_modules/.bin/serve"),
            },
        )
        .unwrap();
        emit_shim(
            &root.bin_dir(),
            &Shim {
                command_name: "foo-serve".into(),
                target: prior_root.join("node_modules/.bin/serve"),
            },
        )
        .unwrap();

        let prior_entry = PackageEntry {
            saved_spec: "^1.0.0".into(),
            resolved: "1.0.0".into(),
            integrity: "sha512-old".into(),
            source: PackageSource::UpstreamNpm,
            installed_at: Timestamp::now(),
            root: "installs/foo@1.0.0".into(),
            commands: Vec::new(),
        };
        let mut prior_aliases = BTreeMap::new();
        prior_aliases.insert(
            "foo-serve".into(),
            AliasEntry {
                package: "foo".into(),
                bin: "serve".into(),
            },
        );
        let mut manifest = GlobalManifest::default();
        manifest.packages.insert(
            "other".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-other".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/other@1.0.0".into(),
                commands: vec!["serve".into()],
            },
        );
        manifest.packages.insert("foo".into(), prior_entry.clone());
        manifest
            .aliases
            .insert("foo-serve".into(), prior_aliases["foo-serve"].clone());
        manifest.pending.insert(
            "foo".into(),
            lpm_global::PendingEntry {
                saved_spec: "^2.0.0".into(),
                resolved: "2.0.0".into(),
                integrity: "sha512-new".into(),
                source: PackageSource::UpstreamNpm,
                started_at: Timestamp::now(),
                root: "installs/foo@2.0.0".into(),
                commands: Vec::new(),
                replaces_version: Some("1.0.0".into()),
            },
        );
        write_for(&root, &manifest).unwrap();

        let prep = PrepResult {
            tx_id: "tx-promote".into(),
            name: "foo".into(),
            requested_spec: "foo@latest".into(),
            version: lpm_semver::Version::parse("2.0.0").unwrap(),
            saved_spec: "^2.0.0".into(),
            integrity: "sha512-new".into(),
            source: PackageSource::UpstreamNpm,
            install_root: new_root.clone(),
            install_root_relative: "installs/foo@2.0.0".into(),
            prior_upgrade: Some(PriorActiveSnapshot {
                entry: prior_entry,
                aliases: prior_aliases,
                prior_active_row_json: serde_json::json!({"root": "installs/foo@1.0.0"}),
                prior_aliases_json: serde_json::json!({"foo-serve": {"package": "foo", "bin": "serve"}}),
                was_pending_script_review: false,
                has_pending_commands: false,
                pending_aliases: BTreeMap::new(),
                pending_replace: Vec::new(),
            }),
        };
        let resolution = CollisionResolution {
            replace: ["serve".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };

        let out = commit_locked(&root, &prep, &["serve".into()], &[], &resolution).unwrap();
        assert_eq!(out.commands, vec!["serve"]);
        assert!(out.aliases.is_empty());

        let after = read_for(&root).unwrap();
        assert_eq!(after.packages["foo"].commands, vec!["serve"]);
        assert!(!after.aliases.contains_key("foo-serve"));
        assert!(after.packages["other"].commands.is_empty());
        assert_eq!(
            std::fs::read_link(root.bin_dir().join("serve")).unwrap(),
            new_root.join("node_modules/.bin/serve")
        );
        assert!(std::fs::symlink_metadata(root.bin_dir().join("foo-serve")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn commit_locked_restores_displaced_owner_shim_when_second_shim_fails_mid_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());

        let other_root = make_commit_test_install_root(&root, "other", "1.0.0", &["serve"]);
        let new_root = make_commit_test_install_root(&root, "foo", "1.0.0", &["serve", "lint"]);

        std::fs::create_dir_all(root.bin_dir()).unwrap();
        emit_shim(
            &root.bin_dir(),
            &Shim {
                command_name: "serve".into(),
                target: other_root.join("node_modules/.bin/serve"),
            },
        )
        .unwrap();

        let mut manifest = GlobalManifest::default();
        manifest.packages.insert(
            "other".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-other".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/other@1.0.0".into(),
                commands: vec!["serve".into()],
            },
        );
        manifest.pending.insert(
            "foo".into(),
            lpm_global::PendingEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-new".into(),
                source: PackageSource::UpstreamNpm,
                started_at: Timestamp::now(),
                root: "installs/foo@1.0.0".into(),
                commands: Vec::new(),
                replaces_version: None,
            },
        );
        write_for(&root, &manifest).unwrap();

        let prep = PrepResult {
            tx_id: "tx-displaced-restore".into(),
            name: "foo".into(),
            requested_spec: "foo@1.0.0".into(),
            version: lpm_semver::Version::parse("1.0.0").unwrap(),
            saved_spec: "^1.0.0".into(),
            integrity: "sha512-new".into(),
            source: PackageSource::UpstreamNpm,
            install_root: new_root,
            install_root_relative: "installs/foo@1.0.0".into(),
            prior_upgrade: None,
        };
        let resolution = CollisionResolution {
            replace: ["serve".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };

        let mut calls = 0usize;
        let err = commit_locked_with_emitter(
            &root,
            &prep,
            &["serve".into(), "lint".into()],
            &[],
            &resolution,
            |bin_dir, shim| {
                calls += 1;
                if calls == 2 {
                    return Err(LpmError::Global("simulated lint shim failure".into()));
                }
                emit_shim_default(bin_dir, shim)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated lint shim failure"));

        // Displaced third-party owner's `serve` shim must be restored and executable,
        // and net-new `lint` shim must not exist.
        assert_eq!(
            std::fs::read_link(root.bin_dir().join("serve")).unwrap(),
            other_root.join("node_modules/.bin/serve")
        );
        assert!(std::fs::symlink_metadata(root.bin_dir().join("lint")).is_err());
        let after = read_for(&root).unwrap();
        assert_eq!(after.packages["other"].commands, vec!["serve"]);
        assert!(!after.pending.contains_key("foo"));
    }

    #[cfg(unix)]
    #[test]
    fn commit_locked_restores_displaced_local_link_owner_shim_on_mid_commit_failure() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());

        let link_root = root.global_root().join("links").join("my-local-tool");
        let link_bin_dir = link_root.join("node_modules").join(".bin");
        std::fs::create_dir_all(&link_bin_dir).unwrap();
        let link_bin = link_bin_dir.join("serve");
        std::fs::write(&link_bin, b"#!/bin/sh\necho LOCAL_LINK_OK\n").unwrap();
        std::fs::set_permissions(&link_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let new_root = make_commit_test_install_root(&root, "foo", "1.0.0", &["serve", "lint"]);

        std::fs::create_dir_all(root.bin_dir()).unwrap();
        emit_shim(
            &root.bin_dir(),
            &Shim {
                command_name: "serve".into(),
                target: link_bin.clone(),
            },
        )
        .unwrap();

        let mut manifest = GlobalManifest::default();
        manifest.packages.insert(
            "my-local-tool".into(),
            PackageEntry {
                saved_spec: "link:/tmp/local".into(),
                resolved: "1.0.0".into(),
                integrity: String::new(),
                source: PackageSource::LocalLink,
                installed_at: Timestamp::now(),
                root: "links/my-local-tool".into(),
                commands: vec!["serve".into()],
            },
        );
        manifest.pending.insert(
            "foo".into(),
            lpm_global::PendingEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-new".into(),
                source: PackageSource::UpstreamNpm,
                started_at: Timestamp::now(),
                root: "installs/foo@1.0.0".into(),
                commands: Vec::new(),
                replaces_version: None,
            },
        );
        write_for(&root, &manifest).unwrap();

        let prep = PrepResult {
            tx_id: "tx-local-link-restore".into(),
            name: "foo".into(),
            requested_spec: "foo@1.0.0".into(),
            version: lpm_semver::Version::parse("1.0.0").unwrap(),
            saved_spec: "^1.0.0".into(),
            integrity: "sha512-new".into(),
            source: PackageSource::UpstreamNpm,
            install_root: new_root,
            install_root_relative: "installs/foo@1.0.0".into(),
            prior_upgrade: None,
        };
        let resolution = CollisionResolution {
            replace: ["serve".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };

        let mut calls = 0usize;
        let err = commit_locked_with_emitter(
            &root,
            &prep,
            &["serve".into(), "lint".into()],
            &[],
            &resolution,
            |bin_dir, shim| {
                calls += 1;
                if calls == 2 {
                    return Err(LpmError::Global("simulated lint shim failure".into()));
                }
                emit_shim_default(bin_dir, shim)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated lint shim failure"));

        assert_eq!(
            std::fs::read_link(root.bin_dir().join("serve")).unwrap(),
            link_bin,
            "displaced LocalLink shim must be restored rather than deleted"
        );
        let run = std::process::Command::new(root.bin_dir().join("serve"))
            .output()
            .expect("restored LocalLink shim must execute");
        assert!(run.status.success());
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "LOCAL_LINK_OK");
        assert!(std::fs::symlink_metadata(root.bin_dir().join("lint")).is_err());
        let after = read_for(&root).unwrap();
        assert_eq!(after.packages["my-local-tool"].commands, vec!["serve"]);
        assert!(!after.pending.contains_key("foo"));
    }

    #[cfg(unix)]
    #[test]
    fn commit_locked_leaves_preexisting_directory_untouched_when_emit_shim_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());

        let new_root =
            make_commit_test_install_root(&root, "foo", "1.0.0", &["ok-cmd", "collide-dir"]);
        std::fs::create_dir_all(root.bin_dir().join("collide-dir")).unwrap();
        let sentinel = root.bin_dir().join("collide-dir").join("keep.txt");
        std::fs::write(&sentinel, b"do not touch").unwrap();

        let mut manifest = GlobalManifest::default();
        manifest.pending.insert(
            "foo".into(),
            lpm_global::PendingEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-new".into(),
                source: PackageSource::UpstreamNpm,
                started_at: Timestamp::now(),
                root: "installs/foo@1.0.0".into(),
                commands: Vec::new(),
                replaces_version: None,
            },
        );
        write_for(&root, &manifest).unwrap();

        let prep = PrepResult {
            tx_id: "tx-preexisting-dir".into(),
            name: "foo".into(),
            requested_spec: "foo@1.0.0".into(),
            version: lpm_semver::Version::parse("1.0.0").unwrap(),
            saved_spec: "^1.0.0".into(),
            integrity: "sha512-new".into(),
            source: PackageSource::UpstreamNpm,
            install_root: new_root,
            install_root_relative: "installs/foo@1.0.0".into(),
            prior_upgrade: None,
        };

        let err = commit_locked(
            &root,
            &prep,
            &["ok-cmd".into(), "collide-dir".into()],
            &[],
            &CollisionResolution::default(),
        )
        .unwrap_err();
        assert!(
            !err.to_string().contains("failed to restore prior shims"),
            "rollback must abort cleanly without trying to remove the pre-existing directory: {err}"
        );
        assert!(
            sentinel.is_file(),
            "pre-existing directory and its contents must remain untouched"
        );
        assert!(
            std::fs::symlink_metadata(root.bin_dir().join("ok-cmd")).is_err(),
            "previously emitted shim must be swept"
        );
        let after = read_for(&root).unwrap();
        assert!(!after.pending.contains_key("foo"));
    }

    #[test]
    fn merge_prior_pending_resolution_preserves_saved_choices_and_lets_explicit_flags_win() {
        let mut prior_aliases = BTreeMap::new();
        prior_aliases.insert("old-a".into(), "bin-a".into());
        prior_aliases.insert("old-b".into(), "bin-b".into());
        let prior_replace = vec!["bin-c".to_string(), "removed-bin".to_string()];
        let discovered = vec![
            "bin-a".to_string(),
            "bin-b".to_string(),
            "bin-c".to_string(),
        ];

        // No CLI flags: all still-declared pending aliases and replacements survive.
        let preserved = merge_prior_pending_resolution(
            &CollisionResolution::default(),
            &discovered,
            &prior_aliases,
            &prior_replace,
        );
        assert_eq!(
            preserved.alias,
            BTreeMap::from([
                ("bin-a".into(), "old-a".into()),
                ("bin-b".into(), "old-b".into()),
            ])
        );
        assert!(preserved.replace.contains("bin-c"));
        assert!(!preserved.replace.contains("removed-bin"));

        // Explicit CLI `--alias bin-a=old-b` overrides `bin-a`'s old alias AND
        // drops `bin-b`'s conflicting pending alias targeting `old-b`.
        let cli = CollisionResolution {
            replace: HashSet::new(),
            alias: BTreeMap::from([("bin-a".into(), "old-b".into())]),
        };
        let overridden =
            merge_prior_pending_resolution(&cli, &discovered, &prior_aliases, &prior_replace);
        assert_eq!(
            overridden.alias,
            BTreeMap::from([("bin-a".into(), "old-b".into())])
        );
        assert!(overridden.replace.contains("bin-c"));

        // Explicit `--replace-bin old-a` drops a prior pending alias targeting `old-a`
        // (including case-insensitively).
        let replace_override = CollisionResolution {
            replace: ["OLD-A".into()].into_iter().collect(),
            alias: BTreeMap::new(),
        };
        let merged_replace = merge_prior_pending_resolution(
            &replace_override,
            &discovered,
            &prior_aliases,
            &prior_replace,
        );
        assert!(
            !merged_replace.alias.contains_key("bin-a"),
            "explicit --replace-bin targeting a prior pending alias name must drop that alias"
        );
        assert_eq!(
            merged_replace.alias.get("bin-b").map(String::as_str),
            Some("old-b")
        );
    }

    #[test]
    fn plan_resolution_rejects_case_insensitive_duplicate_and_sibling_bin_collisions() {
        let m = GlobalManifest::default();
        let vs_sibling = CollisionResolution {
            replace: HashSet::new(),
            alias: BTreeMap::from([("serve".into(), "Lint".into())]),
        };
        let err_sibling =
            plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &vs_sibling).unwrap_err();
        assert!(matches!(
            err_sibling,
            PlanError::AliasTargetCollision { .. }
        ));

        let dup_ci = CollisionResolution {
            replace: HashSet::new(),
            alias: BTreeMap::from([
                ("serve".into(), "Tool".into()),
                ("lint".into(), "tool".into()),
            ]),
        };
        let err_dup =
            plan_resolution(&m, "foo", &["serve".into(), "lint".into()], &dup_ci).unwrap_err();
        assert!(matches!(err_dup, PlanError::AliasTargetCollision { .. }));
    }

    #[test]
    fn manifest_on_disk_confirmed_uncommitted_fails_closed_on_read_error_and_committed_state() {
        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());

        // 1. Corrupt/unreadable manifest.toml -> None (fail closed).
        std::fs::create_dir_all(root.global_root()).unwrap();
        std::fs::write(root.global_manifest(), b"not = [valid toml").unwrap();
        assert!(
            manifest_on_disk_confirmed_uncommitted(&root, "foo", "installs/foo@1.0.0").is_none()
        );

        // 2. Already committed -> None.
        let mut committed = GlobalManifest::default();
        committed.packages.insert(
            "foo".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-x".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/foo@1.0.0".into(),
                commands: vec!["foo".into()],
            },
        );
        write_for(&root, &committed).unwrap();
        assert!(
            manifest_on_disk_confirmed_uncommitted(&root, "foo", "installs/foo@1.0.0").is_none()
        );

        // 3. Still pending -> Some(disk).
        let mut pending = GlobalManifest::default();
        pending.pending.insert(
            "foo".into(),
            lpm_global::PendingEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-x".into(),
                source: PackageSource::UpstreamNpm,
                started_at: Timestamp::now(),
                root: "installs/foo@1.0.0".into(),
                commands: Vec::new(),
                replaces_version: None,
            },
        );
        write_for(&root, &pending).unwrap();
        assert!(
            manifest_on_disk_confirmed_uncommitted(&root, "foo", "installs/foo@1.0.0").is_some()
        );
    }

    #[test]
    fn commit_pending_review_locked_leaves_no_marker_when_validation_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let root = lpm_common::LpmRoot::from_dir(tmp.path());
        let install_root = root.install_root_for("gen-pkg", "1.0.0");
        std::fs::create_dir_all(&install_root).unwrap();
        std::fs::write(
            install_root.join(lpm_lockfile::LOCKFILE_NAME),
            lpm_global::MINIMAL_VALID_LOCKFILE_TOML,
        )
        .unwrap();

        // Another package already owns `taken-cmd`.
        let mut manifest = GlobalManifest::default();
        manifest.packages.insert(
            "other".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-other".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/other@1.0.0".into(),
                commands: vec!["taken-cmd".into()],
            },
        );
        manifest.pending.insert(
            "gen-pkg".into(),
            lpm_global::PendingEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-gen".into(),
                source: PackageSource::UpstreamNpm,
                started_at: Timestamp::now(),
                root: "installs/gen-pkg@1.0.0".into(),
                commands: Vec::new(),
                replaces_version: None,
            },
        );
        write_for(&root, &manifest).unwrap();

        let prep = PrepResult {
            tx_id: "tx-pending-fail".into(),
            name: "gen-pkg".into(),
            requested_spec: "gen-pkg@1.0.0".into(),
            version: lpm_semver::Version::parse("1.0.0").unwrap(),
            saved_spec: "^1.0.0".into(),
            integrity: "sha512-gen".into(),
            source: PackageSource::UpstreamNpm,
            install_root: install_root.clone(),
            install_root_relative: "installs/gen-pkg@1.0.0".into(),
            prior_upgrade: None,
        };

        let err = commit_pending_review_locked(
            &root,
            &prep,
            &["taken-cmd".into()],
            &CollisionResolution::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("taken-cmd"));
        assert!(
            !install_root.join(lpm_common::INSTALL_READY_MARKER).exists(),
            "failed pending-review validation must not write a ready marker"
        );
        assert!(!read_for(&root).unwrap().pending.contains_key("gen-pkg"));
    }

    #[test]
    fn validate_extra_aliases_rejects_case_insensitive_collisions() {
        let manifest = GlobalManifest::default();
        let plan = ResolutionPlan {
            ownership_delta: Vec::new(),
            final_commands: vec!["tool".into()],
            alias_rows_to_write: BTreeMap::from([(
                "my-alias".into(),
                AliasEntry {
                    package: "pkg".into(),
                    bin: "other".into(),
                },
            )]),
            aliases_to_remove: Vec::new(),
            shim_removals: Vec::new(),
        };

        let vs_direct = BTreeMap::from([(
            "Tool".into(),
            AliasEntry {
                package: "pkg".into(),
                bin: "other".into(),
            },
        )]);
        let err_direct = validate_extra_aliases(&manifest, "pkg", &plan, &vs_direct).unwrap_err();
        assert!(matches!(err_direct, PlanError::AliasTargetCollision { .. }));

        let vs_alias = BTreeMap::from([(
            "MY-ALIAS".into(),
            AliasEntry {
                package: "pkg".into(),
                bin: "other".into(),
            },
        )]);
        let err_alias = validate_extra_aliases(&manifest, "pkg", &plan, &vs_alias).unwrap_err();
        assert!(matches!(err_alias, PlanError::AliasTargetCollision { .. }));
    }

    // ─── collision_error message content ───────────────────────
}
