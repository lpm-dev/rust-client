//! `lpm global rebuild <origin>` — transactional rebuild of a globally-installed
//! package using its existing lockfile and host-global script approvals.
//!
//! Preserves:
//! - Host-global script approvals (`trusted-dependencies.json` is never pruned)
//! - Installed version, integrity, source, and recorded `saved_spec`
//! - Existing command aliases (and pending aliases/replacements from pending-review installs)
//! - Preceding working installation intact if preparation, script execution, or shim swap fails

use super::super::global_util::{
    GlobalBinClassification, classify_global_bin_commands, load_and_authorize_scoped_global_trust,
    mk_tx_id, synthesize_pkg_json, unapproved_blocked_packages_for_install,
};
use super::super::install_global::{
    CollisionResolution, apply_ownership_change_to_manifest, filter_remaining_pending_choices,
    manifest_on_disk_confirmed_uncommitted, merge_prior_pending_resolution, plan_resolution,
    restore_shims_after_failed_commit, validate_extra_aliases,
};
use crate::{install_ui, output};
use lpm_common::{
    GlobalInstallsDirectory, LpmError, LpmRoot, Timestamp, as_extended_path, sanitize_for_terminal,
    with_exclusive_lock, with_exclusive_lock_async,
};
use lpm_global::{
    AliasEntry, GlobalManifest, InstallReadyMarker, InstallRootStatus, IntentPayload,
    OwnershipChange, PackageEntry, PackageSource, PendingEntry, Shim, TxKind, WalRecord, WalWriter,
    artifacts_complete, emit_shim, find_command_collisions, read_for, read_marker, remove_shim,
    validate_install_root, validated_install_root_relative, write_for, write_marker,
};
use lpm_registry::RegistryClient;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

fn emit_shim_default(bin_dir: &Path, shim: &Shim) -> Result<(), LpmError> {
    emit_shim(bin_dir, shim).map(|_| ()).map_err(LpmError::from)
}

#[derive(Debug, Clone)]
struct PreparedRebuild {
    tx_id: String,
    package: String,
    active: PackageEntry,
    active_root: PathBuf,
    owned_aliases: BTreeMap<String, AliasEntry>,
    has_pending_commands: bool,
    pending_aliases: BTreeMap<String, String>,
    pending_replace: Vec<String>,
    prior_active_row_json: serde_json::Value,
    prior_aliases_json: serde_json::Value,
    staging_root: PathBuf,
    staging_root_relative: String,
}

#[derive(Debug, Clone)]
struct RebuildOutcome {
    package: String,
    version: String,
    saved_spec: String,
    source: PackageSource,
    commands: Vec<String>,
    aliases: BTreeMap<String, String>,
    install_root: PathBuf,
    blocked_packages: Vec<crate::build_state::BlockedPackage>,
}

pub(super) async fn run(
    client: &RegistryClient,
    package: &str,
    strict_sandbox: bool,
    no_sandbox: bool,
    resolution: CollisionResolution,
    json_output: bool,
) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    let authorized_global_trust = load_and_authorize_scoped_global_trust(&root, json_output)?;
    let tx_id = mk_tx_id();
    let inflight_lock = lpm_global::inflight_tx_lock(&root, &tx_id);

    let (outcome, firewall_bypassed) = with_exclusive_lock_async(inflight_lock, async {
        // Prepare under .tx.lock (WAL Intent + [pending]).
        let prepared = with_exclusive_lock(root.global_tx_lock(), || {
            prepare_rebuild_locked(&root, package, &tx_id)
        })?;

        // Stage rebuild outside .tx.lock.
        let stage_outcome = stage_rebuild_install(
            &root,
            client,
            &prepared,
            authorized_global_trust,
            strict_sandbox,
            no_sandbox,
        )
        .await;
        let firewall_bypassed = stage_outcome.firewall_bypassed;
        if let Err(err) = stage_outcome.result {
            abort_rebuild_under_lock(&root, &prepared, &err.to_string())?;
            return Err(err);
        }

        let (materialized, remaining_pending) =
            match classify_global_bin_commands(&root, &prepared.staging_root, &prepared.package) {
                Ok(GlobalBinClassification::Ready {
                    commands,
                    pending_commands,
                    ..
                }) => (commands, pending_commands),
                Ok(GlobalBinClassification::PendingScriptReview {
                    pending_commands,
                    blocked_packages,
                }) => {
                    let pkg_safe = sanitize_for_terminal(&prepared.package);
                    let blocked_names: Vec<String> = blocked_packages
                        .iter()
                        .map(|b| {
                            format!(
                                "{}@{}",
                                sanitize_for_terminal(&b.name),
                                sanitize_for_terminal(&b.version)
                            )
                        })
                        .collect();
                    let pending_names: Vec<String> = pending_commands
                        .iter()
                        .map(|c| sanitize_for_terminal(c))
                        .collect();
                    let reason = format!(
                        "cannot publish '{pkg_safe}': declared command(s) ({}) are still not materialized \
                         because lifecycle scripts remain blocked for: {}. Run `lpm approve-scripts --global` \
                         to approve them, then retry `lpm global rebuild {pkg_safe}`.",
                        pending_names.join(", "),
                        blocked_names.join(", "),
                    );
                    abort_rebuild_under_lock(&root, &prepared, &reason)?;
                    return Err(LpmError::Global(reason));
                }
                Ok(GlobalBinClassification::NoDeclaredBins) => {
                    let reason = format!(
                        "rebuilt package '{}' exposes no bin entries",
                        sanitize_for_terminal(&prepared.package)
                    );
                    abort_rebuild_under_lock(&root, &prepared, &reason)?;
                    return Err(LpmError::Global(reason));
                }
                Ok(GlobalBinClassification::InvalidDeclaredBins { invalid }) => {
                    let detail: Vec<String> = invalid
                        .iter()
                        .map(|(cmd, reason)| format!("{cmd} ({reason})"))
                        .collect();
                    let reason = format!(
                        "rebuilt package '{}' declares only invalid bin entries: {}",
                        sanitize_for_terminal(&prepared.package),
                        detail.join(", ")
                    );
                    abort_rebuild_under_lock(&root, &prepared, &reason)?;
                    return Err(LpmError::Global(reason));
                }
                Ok(GlobalBinClassification::NoMaterializedBins { declared }) => {
                    let names: Vec<String> = declared
                        .iter()
                        .map(|c| sanitize_for_terminal(c))
                        .collect();
                    let reason = format!(
                        "rebuilt package '{}' declared command(s) ({}), none of which materialized as \
                         executable binaries; previous installation was left unchanged",
                        sanitize_for_terminal(&prepared.package),
                        names.join(", ")
                    );
                    abort_rebuild_under_lock(&root, &prepared, &reason)?;
                    return Err(LpmError::Global(reason));
                }
                Err(err) => {
                    abort_rebuild_under_lock(&root, &prepared, &err.to_string())?;
                    return Err(err);
                }
            };

        // Commit under .tx.lock. Write Ready marker only after collision
        // planning and the finalized Intent are durable inside `commit_rebuild_locked`.
        let outcome = with_exclusive_lock(root.global_tx_lock(), || {
            commit_rebuild_locked(
                &root,
                &prepared,
                &materialized,
                &remaining_pending,
                &resolution,
                emit_shim_default,
            )
        })?;
        Ok((outcome, firewall_bypassed))
    })
    .await?;

    super::run_opportunistic_sweep(&root);
    let skills = crate::dependency_skills::reconcile_after_global_change(Some(client)).await;
    print_rebuild_success(&outcome, &firewall_bypassed, &skills, json_output);
    Ok(())
}

fn prepare_rebuild_locked(
    root: &LpmRoot,
    package: &str,
    tx_id: &str,
) -> Result<PreparedRebuild, LpmError> {
    let mut manifest = read_for(root)?;
    let Some(active) = manifest.packages.get(package).cloned() else {
        let package_safe = sanitize_for_terminal(package);
        return Err(LpmError::NotFound(format!(
            "'{package_safe}' is not globally installed. Run `lpm global list` to see what is."
        )));
    };
    if manifest.pending.contains_key(package) {
        let package_safe = sanitize_for_terminal(package);
        return Err(LpmError::Global(format!(
            "'{package_safe}' has an in-flight transaction. Wait for it to finish before rebuilding."
        )));
    }
    if active.source == PackageSource::LocalLink {
        let package_safe = sanitize_for_terminal(package);
        return Err(LpmError::Global(format!(
            "'{package_safe}' is a local global link; rebuild it directly in its local directory."
        )));
    }
    let active_root =
        validated_install_root_relative(&root.global_root(), &active.root).map_err(|reason| {
            LpmError::Global(format!(
                "rebuild of '{}' refused: install-root path {:?} is invalid ({reason})",
                sanitize_for_terminal(package),
                sanitize_for_terminal(&active.root),
            ))
        })?;
    let lockfile_path = as_extended_path(&active_root.join(lpm_lockfile::LOCKFILE_NAME));
    if !lockfile_path.is_file() {
        return Err(LpmError::Global(format!(
            "global installation for '{}' is missing {}; reinstall or run `lpm global update {}`",
            sanitize_for_terminal(package),
            lpm_lockfile::LOCKFILE_NAME,
            sanitize_for_terminal(package),
        )));
    }
    lpm_lockfile::Lockfile::read_fast(&lockfile_path).map_err(|e| {
        LpmError::Global(format!(
            "global installation lockfile for '{}' is unreadable: {e}",
            sanitize_for_terminal(package),
        ))
    })?;

    let owned_aliases: BTreeMap<String, AliasEntry> = manifest
        .aliases
        .iter()
        .filter(|(_, entry)| entry.package == package)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let pending_marker = read_marker(&active_root)
        .ok()
        .flatten()
        .filter(InstallReadyMarker::has_pending_commands);
    let has_pending_commands = pending_marker.is_some();
    let (pending_aliases, pending_replace) = pending_marker
        .map(|marker| (marker.pending_aliases, marker.pending_replace))
        .unwrap_or_default();

    let prior_active_row_json = snapshot_package_entry(&active);
    let prior_aliases_json = snapshot_aliases(&owned_aliases);

    let (staging_root, staging_root_relative) = create_staging_root(root, package, &active, tx_id)?;

    // Persist WAL Intent + `[pending.<package>]` BEFORE staging or touching
    // any live shim so crash recovery rolls back cleanly instead of hitting
    // Case C orphan cleanup and leaving dangling shims.
    let started_at = Timestamp::now();
    let new_row_json = serde_json::json!({
        "saved_spec": active.saved_spec,
        "resolved": active.resolved,
        "integrity": active.integrity,
        "source": serde_json::to_value(active.source).unwrap_or(serde_json::Value::Null),
        "installed_at": active.installed_at.to_rfc3339(),
        "started_at": started_at.to_rfc3339(),
        "root": staging_root_relative,
        "commands": Vec::<String>::new(),
        "replaces_version": active.resolved,
    });
    let mut wal = WalWriter::open(root.global_wal())?;
    wal.append(&WalRecord::Intent(Box::new(IntentPayload {
        tx_id: tx_id.to_string(),
        kind: TxKind::Upgrade,
        package: package.to_string(),
        new_root_path: staging_root.clone(),
        new_row_json,
        prior_active_row_json: Some(prior_active_row_json.clone()),
        prior_command_ownership_json: serde_json::json!({
            "aliases": prior_aliases_json,
        }),
        new_aliases_json: prior_aliases_json.clone(),
        ownership_delta: Vec::new(),
        uninstall_trust_prune: Vec::new(),
    })))?;

    manifest.pending.insert(
        package.to_string(),
        PendingEntry {
            saved_spec: active.saved_spec.clone(),
            resolved: active.resolved.clone(),
            integrity: active.integrity.clone(),
            source: active.source,
            started_at,
            root: staging_root_relative.clone(),
            commands: Vec::new(),
            replaces_version: Some(active.resolved.clone()),
        },
    );
    write_for(root, &manifest)?;

    Ok(PreparedRebuild {
        tx_id: tx_id.to_string(),
        package: package.to_string(),
        active,
        active_root,
        owned_aliases,
        has_pending_commands,
        pending_aliases,
        pending_replace,
        prior_active_row_json,
        prior_aliases_json,
        staging_root,
        staging_root_relative,
    })
}

fn snapshot_package_entry(entry: &PackageEntry) -> serde_json::Value {
    serde_json::json!({
        "saved_spec": entry.saved_spec,
        "resolved": entry.resolved,
        "integrity": entry.integrity,
        "source": serde_json::to_value(entry.source).unwrap_or(serde_json::Value::Null),
        "installed_at": entry.installed_at.to_rfc3339(),
        "root": entry.root,
        "commands": entry.commands,
    })
}

fn snapshot_aliases(aliases: &BTreeMap<String, AliasEntry>) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    for (name, entry) in aliases {
        obj.insert(
            name.clone(),
            serde_json::json!({
                "package": entry.package,
                "bin": entry.bin,
            }),
        );
    }
    serde_json::Value::Object(obj)
}

fn create_staging_root(
    root: &LpmRoot,
    package: &str,
    active: &PackageEntry,
    tx_id: &str,
) -> Result<(PathBuf, String), LpmError> {
    let base_root = root.install_root_for(package, &active.resolved);
    let base_leaf = base_root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| LpmError::Global("global install root has no valid leaf name".into()))?;
    let staging_leaf = format!("{base_leaf}-r-{tx_id}");
    let staging_root = root.global_installs().join(&staging_leaf);
    lpm_common::check_install_path_budget(&staging_root)?;
    GlobalInstallsDirectory::open_or_create(root)?
        .open_or_create_install(std::ffi::OsStr::new(&staging_leaf))?;
    Ok((staging_root, format!("installs/{staging_leaf}")))
}

async fn stage_rebuild_install(
    root: &LpmRoot,
    client: &RegistryClient,
    prepared: &PreparedRebuild,
    authorized_global_trust: lpm_workspace::TrustedDependencies,
    strict_sandbox: bool,
    no_sandbox: bool,
) -> crate::commands::install::InstallOutcome<()> {
    let firewall_bypass_report =
        std::sync::Arc::new(crate::commands::install::FirewallBypassReport::default());
    let result = stage_rebuild_install_inner(
        root,
        client,
        prepared,
        authorized_global_trust,
        strict_sandbox,
        no_sandbox,
        &firewall_bypass_report,
    )
    .await;
    crate::commands::install::InstallOutcome {
        result,
        firewall_bypassed: firewall_bypass_report.take(),
    }
}

async fn stage_rebuild_install_inner(
    root: &LpmRoot,
    client: &RegistryClient,
    prepared: &PreparedRebuild,
    authorized_global_trust: lpm_workspace::TrustedDependencies,
    strict_sandbox: bool,
    no_sandbox: bool,
    firewall_bypass_report: &std::sync::Arc<crate::commands::install::FirewallBypassReport>,
) -> Result<(), LpmError> {
    let staging_leaf = prepared.staging_root.file_name().ok_or_else(|| {
        LpmError::Global(format!(
            "rebuild staging root has no final path component: {}",
            prepared.staging_root.display()
        ))
    })?;
    let installs = GlobalInstallsDirectory::open_or_create(root)?;
    let install_directory = installs.open_or_create_install(staging_leaf)?;

    let pkg_json_value =
        synthesize_pkg_json("@lpm-global", &prepared.package, &prepared.active.resolved);
    let pkg_json_body = serde_json::to_string_pretty(&pkg_json_value)
        .map_err(|e| LpmError::Internal(format!("serializing synthetic package.json: {e}")))?;
    install_directory
        .as_dir()
        .write("package.json", pkg_json_body.as_bytes())?;

    // Copy the existing immutable lockfile so rebuild uses the exact installed
    // versions and integrity hashes without re-resolving from the registry.
    let src_lock = as_extended_path(&prepared.active_root.join(lpm_lockfile::LOCKFILE_NAME));
    let lock_bytes = lpm_common::read_file_capped(&src_lock, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        .map_err(|e| {
            LpmError::Global(format!(
                "failed to read existing lockfile at {}: {e}",
                src_lock.display()
            ))
        })?;
    install_directory
        .as_dir()
        .write(lpm_lockfile::LOCKFILE_NAME, &lock_bytes)?;

    let registry = client.clone_with_metadata_memory_cache();
    // Always suppress inner project-shaped stdout so project-oriented hints
    // (`lpm approve-scripts` / `lpm rebuild <pkg>`) never leak from global rebuild.
    let _stdout_gag = crate::output::suppress_stdout(true)
        .map_err(|reason| LpmError::Io(std::io::Error::other(reason)))?;

    let install_future = crate::commands::install::run_with_options_with_lpm_root(
        &registry,
        &prepared.staging_root,
        true, // json_output: suppresses project-oriented terminal hints inside rebuild
        false,
        crate::commands::install::FrozenLockfileMode::Always,
        false,
        false,
        false,
        false,
        None,
        None,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        true, // no_security_summary
        true, // auto_build: run all approved lifecycle scripts in the sandbox
        None,
        None,
        None,
        // Enforce deny-by-default regardless of `~/.lpm/config.toml` so ONLY
        // explicitly approved global lifecycle scripts execute during rebuild.
        Some(crate::script_policy_config::ScriptPolicy::Deny),
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::resolve_verify_policy_no_cli(),
        crate::commands::install::InstallOmitPolicy::default(),
        strict_sandbox,
        no_sandbox,
        false,
        false,
        false,
        &[],
        true,
        false,
        Some(
            crate::commands::install::InstallCallerContext::reporting_firewall_bypasses(
                std::sync::Arc::clone(firewall_bypass_report),
            ),
        ),
        LpmRoot::from_env()?,
    );

    crate::trust_snapshot::scope_install(lpm_cli_install::global_trust_scope::scope_global_trust(
        &prepared.staging_root,
        authorized_global_trust,
        install_future,
    ))
    .await?
    .into_result(lpm_common::PoolAttributionRetry::SameCommand)
}

fn active_matches_snapshot(
    manifest: &GlobalManifest,
    active: &PackageEntry,
    prepared: &PreparedRebuild,
) -> Result<(), String> {
    if active.resolved != prepared.active.resolved {
        return Err(format!(
            "installed version changed from {} to {}",
            prepared.active.resolved, active.resolved
        ));
    }
    if active.integrity != prepared.active.integrity {
        return Err("installed integrity changed".into());
    }
    if active.root != prepared.active.root {
        return Err(format!(
            "install root changed from {} to {}",
            prepared.active.root, active.root
        ));
    }
    if active.saved_spec != prepared.active.saved_spec {
        return Err(format!(
            "saved spec changed from {} to {}",
            prepared.active.saved_spec, active.saved_spec
        ));
    }
    if active.commands != prepared.active.commands {
        return Err("exposed commands changed".into());
    }
    let current_aliases: BTreeMap<String, AliasEntry> = manifest
        .aliases
        .iter()
        .filter(|(_, entry)| entry.package == prepared.package)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if current_aliases != prepared.owned_aliases {
        return Err("owned aliases changed".into());
    }
    Ok(())
}

fn abort_rebuild_under_lock(
    root: &LpmRoot,
    prepared: &PreparedRebuild,
    reason: &str,
) -> Result<(), LpmError> {
    with_exclusive_lock(root.global_tx_lock(), || {
        let mut manifest = read_for(root)?;
        abort_rebuild_locked(root, &mut manifest, prepared, reason)
    })
}

fn abort_rebuild_locked(
    root: &LpmRoot,
    manifest: &mut GlobalManifest,
    prepared: &PreparedRebuild,
    reason: &str,
) -> Result<(), LpmError> {
    let staging_ext = as_extended_path(&prepared.staging_root);
    let root_is_referenced = manifest.install_root_is_referenced_excluding_pending(
        &prepared.staging_root_relative,
        &prepared.package,
    );
    if !root_is_referenced {
        let _ = std::fs::remove_file(as_extended_path(
            &prepared.staging_root.join(lpm_common::INSTALL_READY_MARKER),
        ));
        if staging_ext.exists()
            && std::fs::remove_dir_all(&staging_ext).is_err()
            && !manifest
                .tombstones
                .contains(&prepared.staging_root_relative)
        {
            manifest
                .tombstones
                .push(prepared.staging_root_relative.clone());
        }
    }
    manifest.pending.remove(&prepared.package);
    write_for(root, manifest)?;
    let mut wal = WalWriter::open(root.global_wal())?;
    wal.append(&WalRecord::Abort {
        tx_id: prepared.tx_id.clone(),
        reason: reason.to_string(),
        aborted_at: Timestamp::now(),
    })?;
    Ok(())
}

fn commit_rebuild_locked<F>(
    root: &LpmRoot,
    prepared: &PreparedRebuild,
    materialized_commands: &[String],
    remaining_pending_commands: &[String],
    resolution: &CollisionResolution,
    mut emit_shim_fn: F,
) -> Result<RebuildOutcome, LpmError>
where
    F: FnMut(&Path, &Shim) -> Result<(), LpmError>,
{
    let mut manifest = read_for(root)?;
    let Some(active) = manifest.packages.get(&prepared.package).cloned() else {
        let msg = format!(
            "'{}' was uninstalled while rebuilding; aborting publication",
            sanitize_for_terminal(&prepared.package)
        );
        abort_rebuild_locked(root, &mut manifest, prepared, &msg)?;
        return Err(LpmError::NotFound(msg));
    };
    if manifest
        .pending
        .get(&prepared.package)
        .is_none_or(|pending| pending.root != prepared.staging_root_relative)
    {
        let msg = format!(
            "'{}' has another in-flight transaction; aborting rebuild publication",
            sanitize_for_terminal(&prepared.package)
        );
        return Err(LpmError::Global(msg));
    }
    if let Err(diff) = active_matches_snapshot(&manifest, &active, prepared) {
        let msg = format!(
            "'{}' was modified concurrently during rebuild ({diff}); retry `lpm global rebuild {}`",
            sanitize_for_terminal(&prepared.package),
            sanitize_for_terminal(&prepared.package),
        );
        abort_rebuild_locked(root, &mut manifest, prepared, &msg)?;
        return Err(LpmError::Global(msg));
    }

    let marker_commands = materialized_commands.to_vec();
    let marker_set: HashSet<&str> = marker_commands.iter().map(String::as_str).collect();

    // Refuse publication if any existing manifest alias points to a bin that no
    // longer materialized, matching `update_global` safety semantics.
    let dangling: Vec<(String, String)> = prepared
        .owned_aliases
        .iter()
        .filter(|(_, entry)| !marker_set.contains(entry.bin.as_str()))
        .map(|(alias, entry)| (alias.clone(), entry.bin.clone()))
        .collect();
    if !dangling.is_empty() {
        let msg = format!(
            "rebuilt '{}' no longer declares the bin(s) targeted by alias(es): {}. \
             Uninstall and reinstall with the desired aliases to proceed.",
            sanitize_for_terminal(&prepared.package),
            dangling
                .iter()
                .map(|(alias, bin)| format!(
                    "{} -> {}",
                    sanitize_for_terminal(alias),
                    sanitize_for_terminal(bin)
                ))
                .collect::<Vec<_>>()
                .join(", ")
        );
        abort_rebuild_locked(root, &mut manifest, prepared, &msg)?;
        return Err(LpmError::Global(msg));
    }

    // Build effective collision resolution by merging:
    //   1. Explicit CLI `--replace-bin` / `--alias` flags
    //   2. Persisted pending marker aliases/replacements (when the active
    //      marker has pending commands; explicit flags win)
    //   3. Existing manifest aliases owned by this package
    let mut effective_resolution = if prepared.has_pending_commands {
        merge_prior_pending_resolution(
            resolution,
            &marker_commands,
            &prepared.pending_aliases,
            &prepared.pending_replace,
        )
    } else {
        resolution.clone()
    };
    let mut preserved_extra_aliases: BTreeMap<String, AliasEntry> = BTreeMap::new();
    for (alias_name, entry) in &prepared.owned_aliases {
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
            preserved_extra_aliases.insert(alias_name.clone(), entry.clone());
        }
    }

    let observed = find_command_collisions(&manifest, &prepared.package, &marker_commands);
    let mut plan = if observed.is_empty() && effective_resolution.is_empty() {
        crate::commands::install_global::plan_resolution(
            &manifest,
            &prepared.package,
            &marker_commands,
            &effective_resolution,
        )
        .map_err(|err| err.to_script_error(&prepared.package))?
    } else if effective_resolution.is_empty() {
        let names: Vec<String> = observed
            .iter()
            .map(|c| {
                format!(
                    "{} (owned by {})",
                    sanitize_for_terminal(&c.command),
                    sanitize_for_terminal(&c.current_owner)
                )
            })
            .collect();
        let msg = format!(
            "cannot publish rebuilt '{}': command collision on {}. Re-run with `--replace-bin <cmd>` or `--alias <cmd>=<new-name>`.",
            sanitize_for_terminal(&prepared.package),
            names.join(", ")
        );
        abort_rebuild_locked(root, &mut manifest, prepared, &msg)?;
        return Err(LpmError::Global(msg));
    } else {
        match plan_resolution(
            &manifest,
            &prepared.package,
            &marker_commands,
            &effective_resolution,
        ) {
            Ok(p) => p,
            Err(plan_err) => {
                let err = plan_err.to_script_error(&prepared.package);
                abort_rebuild_locked(root, &mut manifest, prepared, &err.to_string())?;
                return Err(err);
            }
        }
    };

    if let Err(plan_err) = validate_extra_aliases(
        &manifest,
        &prepared.package,
        &plan,
        &preserved_extra_aliases,
    ) {
        let err = plan_err.to_script_error(&prepared.package);
        abort_rebuild_locked(root, &mut manifest, prepared, &err.to_string())?;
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

    // Apply ownership changes to the working manifest, replacing this
    // package's previous alias rows with the planned post-rebuild alias set.
    manifest
        .aliases
        .retain(|_, entry| entry.package != prepared.package);
    for change in &plan.ownership_delta {
        apply_ownership_change_to_manifest(&mut manifest, change, &prepared.package);
    }

    // Append finalized Intent BEFORE writing the Ready marker or touching any live shim.
    let new_aliases_json = snapshot_aliases(&plan.alias_rows_to_write);
    let new_row_json = serde_json::json!({
        "saved_spec": active.saved_spec,
        "resolved": active.resolved,
        "integrity": active.integrity,
        "source": serde_json::to_value(active.source).unwrap_or(serde_json::Value::Null),
        "installed_at": active.installed_at.to_rfc3339(),
        "root": prepared.staging_root_relative,
        "commands": plan.final_commands,
    });
    let mut wal = WalWriter::open(root.global_wal())?;
    wal.append(&WalRecord::Intent(Box::new(IntentPayload {
        tx_id: prepared.tx_id.clone(),
        kind: TxKind::Upgrade,
        package: prepared.package.clone(),
        new_root_path: prepared.staging_root.clone(),
        new_row_json,
        prior_active_row_json: Some(prepared.prior_active_row_json.clone()),
        prior_command_ownership_json: serde_json::json!({
            "aliases": prepared.prior_aliases_json,
        }),
        new_aliases_json,
        ownership_delta: plan.ownership_delta.clone(),
        uninstall_trust_prune: Vec::new(),
    })))?;

    // Write the Ready marker ONLY after collision planning and the finalized
    // Intent are durable so crash recovery never rolls forward a prepare-time
    // Intent missing deferred aliases or replacements. Preserve saved pending
    // choices for any commands that remain unmaterialized.
    let marker = if remaining_pending_commands.is_empty() {
        InstallReadyMarker::new(marker_commands.clone())
    } else {
        let claimed_path_names: Vec<String> = plan
            .final_commands
            .iter()
            .chain(plan.alias_rows_to_write.keys())
            .cloned()
            .collect();
        let (pending_aliases, pending_replace) = if prepared.has_pending_commands {
            filter_remaining_pending_choices(
                remaining_pending_commands,
                &prepared.pending_aliases,
                &prepared.pending_replace,
                &claimed_path_names,
            )
        } else {
            (BTreeMap::new(), Vec::new())
        };
        InstallReadyMarker::new_with_pending(
            marker_commands.clone(),
            remaining_pending_commands.to_vec(),
            pending_aliases,
            pending_replace,
        )
    };
    if let Err(err) = write_marker(&prepared.staging_root, &marker) {
        let mut prior_manifest = pre_commit_manifest;
        abort_rebuild_locked(root, &mut prior_manifest, prepared, &err.to_string())?;
        return Err(err);
    }
    match validate_install_root(&prepared.staging_root, Some(&marker_commands))? {
        InstallRootStatus::Ready { .. } => {}
        other => {
            let msg = format!(
                "rebuilt install root for '{}' failed validation: {other:?}",
                sanitize_for_terminal(&prepared.package)
            );
            let mut prior_manifest = pre_commit_manifest;
            abort_rebuild_locked(root, &mut prior_manifest, prepared, &msg)?;
            return Err(LpmError::Global(msg));
        }
    }

    let bin_dir = root.bin_dir();
    let install_bin = prepared.staging_root.join("node_modules").join(".bin");
    let prior_self = Some((
        prepared.active_root.as_path(),
        &prepared.active,
        &prepared.owned_aliases,
    ));

    // Record each shim name ONLY after `emit_shim_fn` succeeds so rollback
    // never attempts to remove a pre-existing unrelated file or directory
    // that caused `emit_shim_fn` to fail.
    let mut emitted_shims: Vec<String> = Vec::new();
    let emit_result: Result<(), LpmError> = (|| {
        for cmd in &plan.final_commands {
            emit_shim_fn(
                &bin_dir,
                &Shim {
                    command_name: cmd.clone(),
                    target: install_bin.join(cmd),
                },
            )?;
            emitted_shims.push(cmd.clone());
        }
        for (alias_name, alias_entry) in &plan.alias_rows_to_write {
            emit_shim_fn(
                &bin_dir,
                &Shim {
                    command_name: alias_name.clone(),
                    target: install_bin.join(&alias_entry.bin),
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
                "{detail} (could not restore prior shims: {}; recovery will reconcile on next `lpm` invocation)",
                restore_failures.join("; ")
            )));
        }
        let mut prior_manifest = read_for(root)?;
        abort_rebuild_locked(root, &mut prior_manifest, prepared, &detail)?;
        return Err(err);
    }

    // Verify all emitted shims are complete before updating manifest.
    let mut incomplete = Vec::new();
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
        let detail = format!(
            "shim emission incomplete after rebuild for: {}",
            incomplete.join(", ")
        );
        if let Err(restore_failures) = restore_shims_after_failed_commit(
            root,
            &pre_commit_manifest,
            prior_self,
            &plan.ownership_delta,
            &emitted_shims,
        ) {
            return Err(LpmError::Global(format!(
                "{detail} (could not restore prior shims: {}; recovery will reconcile on next `lpm` invocation)",
                restore_failures.join("; ")
            )));
        }
        let mut prior_manifest = read_for(root)?;
        abort_rebuild_locked(root, &mut prior_manifest, prepared, &detail)?;
        return Err(LpmError::Global(detail));
    }

    // Drop any obsolete direct or self-owned alias shims that are no longer exposed.
    let final_cmd_set: HashSet<&str> = plan.final_commands.iter().map(String::as_str).collect();
    for old_cmd in &active.commands {
        if !final_cmd_set.contains(old_cmd.as_str())
            && !plan.alias_rows_to_write.contains_key(old_cmd)
        {
            let _ = remove_shim(&bin_dir, old_cmd);
        }
    }
    for old_alias in prepared.owned_aliases.keys() {
        if !final_cmd_set.contains(old_alias.as_str())
            && !plan.alias_rows_to_write.contains_key(old_alias)
        {
            let _ = remove_shim(&bin_dir, old_alias);
        }
    }

    let old_root_relative = active.root.clone();
    let updated = PackageEntry {
        saved_spec: active.saved_spec.clone(),
        resolved: active.resolved.clone(),
        integrity: active.integrity.clone(),
        source: active.source,
        installed_at: active.installed_at,
        root: prepared.staging_root_relative.clone(),
        commands: plan.final_commands.clone(),
    };
    manifest.packages.insert(prepared.package.clone(), updated);
    manifest.pending.remove(&prepared.package);
    if old_root_relative != prepared.staging_root_relative
        && !manifest.install_root_is_referenced(&old_root_relative)
        && !manifest.tombstones.contains(&old_root_relative)
    {
        manifest.tombstones.push(old_root_relative);
    }

    // Persist manifest BEFORE WAL Commit. Only roll back shims and abort if
    // reading `manifest.toml` confirms the transaction is still uncommitted;
    // fail closed on transient read errors or already-committed state so crash
    // recovery can reconcile safely.
    if let Err(err) = write_for(root, &manifest) {
        if let Some(mut disk_manifest) = manifest_on_disk_confirmed_uncommitted(
            root,
            &prepared.package,
            &prepared.staging_root_relative,
        ) {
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
                let _ = abort_rebuild_locked(root, &mut disk_manifest, prepared, &detail);
            }
        }
        return Err(err);
    }

    wal.append(&WalRecord::Commit {
        tx_id: prepared.tx_id.clone(),
        committed_at: Timestamp::now(),
    })?;

    let blocked_packages = unapproved_blocked_packages_for_install(root, &prepared.staging_root);
    let aliases = plan
        .alias_rows_to_write
        .into_iter()
        .map(|(k, v)| (k, v.bin))
        .collect();

    Ok(RebuildOutcome {
        package: prepared.package.clone(),
        version: active.resolved,
        saved_spec: active.saved_spec,
        source: active.source,
        commands: plan.final_commands,
        aliases,
        install_root: prepared.staging_root.clone(),
        blocked_packages,
    })
}

fn print_rebuild_success(
    outcome: &RebuildOutcome,
    firewall_bypassed: &crate::commands::install::FirewallBypassRecord,
    skills: &crate::dependency_skills::ReconcileReport,
    json_output: bool,
) {
    let blocked_json: Vec<serde_json::Value> = outcome
        .blocked_packages
        .iter()
        .map(|b| {
            serde_json::json!({
                "name": b.name,
                "version": b.version,
                "phases_present": b.phases_present,
            })
        })
        .collect();
    let next_steps = if outcome.blocked_packages.is_empty() {
        Vec::new()
    } else {
        vec![
            crate::json_contract::command_next_step(
                "Inspect remaining blocked lifecycle scripts",
                "lpm approve-scripts --global --list",
            ),
            crate::json_contract::command_next_step(
                &format!(
                    "Rebuild {} after approving remaining scripts",
                    outcome.package
                ),
                &format!("lpm global rebuild {}", outcome.package),
            ),
        ]
    };

    if json_output {
        let mut body = serde_json::json!({
            "success": true,
            "status": "ready",
            "package": outcome.package,
            "version": outcome.version,
            "saved_spec": outcome.saved_spec,
            "source": outcome.source,
            "commands": outcome.commands,
            "aliases": outcome.aliases,
            "blocked_count": outcome.blocked_packages.len(),
            "blocked_packages": blocked_json,
            "install_root": outcome.install_root.display().to_string(),
            "next_steps": next_steps,
        });
        if let Some(security) = firewall_bypassed.security_json() {
            body["security"] = security;
        }
        crate::commands::install_host::attach_dependency_skills(&mut body, skills);
        println!("{}", serde_json::to_string_pretty(&body).unwrap());
        return;
    }

    let pkg_safe = sanitize_for_terminal(&outcome.package);
    let ver_safe = sanitize_for_terminal(&outcome.version);
    output::success_line(crate::install_ui::terminal_line!(
        "Rebuilt {}@{}",
        install_ui::bold(&pkg_safe),
        install_ui::dim(&ver_safe)
    ));
    let mut exposed: Vec<String> = outcome
        .commands
        .iter()
        .map(|c| sanitize_for_terminal(c))
        .collect();
    for (alias_name, bin) in &outcome.aliases {
        exposed.push(format!(
            "{} (alias for {})",
            sanitize_for_terminal(alias_name),
            sanitize_for_terminal(bin)
        ));
    }
    if !exposed.is_empty() {
        output::info(&format!(
            "Exposed command{} on PATH: {}",
            if exposed.len() == 1 { "" } else { "s" },
            exposed.join(", ")
        ));
    }
    firewall_bypassed.print();
    crate::dependency_skills::print_report(skills);
    if !outcome.blocked_packages.is_empty() {
        output::warn(&format!(
            "{} package(s) in '{}' still have unapproved lifecycle scripts; run `lpm approve-scripts --global` and `lpm global rebuild {}`.",
            outcome.blocked_packages.len(),
            pkg_safe,
            pkg_safe,
        ));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_complete_root(root_dir: &Path, bins: &[&str]) {
        let bin_dir = root_dir.join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        for cmd in bins {
            let bin_path = lpm_global::project_command_path(&bin_dir, cmd);
            std::fs::write(&bin_path, b"#!/bin/sh\necho ok\n").unwrap();
            std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            root_dir.join(lpm_lockfile::LOCKFILE_NAME),
            lpm_global::MINIMAL_VALID_LOCKFILE_TOML,
        )
        .unwrap();
        write_marker(
            root_dir,
            &InstallReadyMarker::new(bins.iter().map(|s| (*s).to_string()).collect()),
        )
        .unwrap();
    }

    fn seed_active_two_command_tool(root: &LpmRoot) -> PathBuf {
        let active_root = root.install_root_for("multi-tool", "1.0.0");
        write_complete_root(&active_root, &["cmd-a", "cmd-b"]);
        std::fs::create_dir_all(root.bin_dir()).unwrap();
        let active_bin = active_root.join("node_modules").join(".bin");
        for cmd in ["cmd-a", "cmd-b"] {
            emit_shim(
                &root.bin_dir(),
                &Shim {
                    command_name: cmd.into(),
                    target: active_bin.join(cmd),
                },
            )
            .unwrap();
        }
        let mut manifest = GlobalManifest::default();
        manifest.packages.insert(
            "multi-tool".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-active".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/multi-tool@1.0.0".into(),
                commands: vec!["cmd-a".into(), "cmd-b".into()],
            },
        );
        write_for(root, &manifest).unwrap();
        active_root
    }

    #[test]
    fn commit_rebuild_restores_first_shim_when_second_shim_fails_mid_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let active_root = seed_active_two_command_tool(&root);

        let prepared = prepare_rebuild_locked(&root, "multi-tool", "tx-mid-fail").unwrap();
        write_complete_root(&prepared.staging_root, &["cmd-a", "cmd-b"]);

        let mut call_count = 0usize;
        let err = commit_rebuild_locked(
            &root,
            &prepared,
            &["cmd-a".into(), "cmd-b".into()],
            &[],
            &CollisionResolution::default(),
            |bin_dir, shim| {
                call_count += 1;
                if call_count == 2 {
                    return Err(LpmError::Global("simulated second shim failure".into()));
                }
                emit_shim_default(bin_dir, shim)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated second shim failure"));

        // Both shims must point back to the original active install root, not the aborted staging root.
        let expected_a = active_root.join("node_modules/.bin/cmd-a");
        let expected_b = active_root.join("node_modules/.bin/cmd-b");
        assert_eq!(
            std::fs::read_link(root.bin_dir().join("cmd-a")).unwrap(),
            expected_a
        );
        assert_eq!(
            std::fs::read_link(root.bin_dir().join("cmd-b")).unwrap(),
            expected_b
        );

        let manifest = read_for(&root).unwrap();
        assert!(!manifest.pending.contains_key("multi-tool"));
        assert_eq!(
            manifest.packages["multi-tool"].root,
            "installs/multi-tool@1.0.0"
        );
        assert!(!prepared.staging_root.exists());
    }

    #[test]
    fn crash_between_shim_swap_and_manifest_write_recovers_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        let active_root = seed_active_two_command_tool(&root);

        let prepared = prepare_rebuild_locked(&root, "multi-tool", "tx-crash").unwrap();
        write_complete_root(&prepared.staging_root, &["cmd-a", "cmd-b"]);

        // Simulate crash after finalized Intent + partial shim swap (cmd-a swapped to staging,
        // cmd-b still pointing at old root) and BEFORE manifest write.
        let mut wal = WalWriter::open(root.global_wal()).unwrap();
        wal.append(&WalRecord::Intent(Box::new(IntentPayload {
            tx_id: prepared.tx_id.clone(),
            kind: TxKind::Upgrade,
            package: "multi-tool".into(),
            new_root_path: prepared.staging_root.clone(),
            new_row_json: serde_json::json!({
                "saved_spec": "^1.0.0",
                "resolved": "1.0.0",
                "integrity": "sha512-active",
                "source": "upstream-npm",
                "installed_at": prepared.active.installed_at.to_rfc3339(),
                "root": prepared.staging_root_relative,
                "commands": ["cmd-a", "cmd-b"],
            }),
            prior_active_row_json: Some(prepared.prior_active_row_json.clone()),
            prior_command_ownership_json: serde_json::json!({
                "aliases": prepared.prior_aliases_json,
            }),
            new_aliases_json: serde_json::json!({}),
            ownership_delta: Vec::new(),
            uninstall_trust_prune: Vec::new(),
        })))
        .unwrap();
        drop(wal);

        emit_shim(
            &root.bin_dir(),
            &Shim {
                command_name: "cmd-a".into(),
                target: prepared.staging_root.join("node_modules/.bin/cmd-a"),
            },
        )
        .unwrap();

        // Recovery must see `[pending.multi-tool]` with Ready staging root and roll forward
        // both shims + manifest consistently.
        let report = lpm_global::recover(&root).unwrap();
        assert_eq!(report.reconciled.len(), 1);
        assert_eq!(
            report.reconciled[0].outcome,
            lpm_global::ReconciliationOutcome::RolledForward
        );

        let manifest = read_for(&root).unwrap();
        assert!(!manifest.pending.contains_key("multi-tool"));
        assert_eq!(
            manifest.packages["multi-tool"].root,
            prepared.staging_root_relative
        );
        assert_eq!(
            std::fs::read_link(root.bin_dir().join("cmd-a")).unwrap(),
            prepared.staging_root.join("node_modules/.bin/cmd-a")
        );
        assert_eq!(
            std::fs::read_link(root.bin_dir().join("cmd-b")).unwrap(),
            prepared.staging_root.join("node_modules/.bin/cmd-b")
        );
        assert!(
            manifest
                .tombstones
                .contains(&"installs/multi-tool@1.0.0".to_string())
        );
        assert!(active_root.exists());
    }

    #[test]
    fn commit_rebuild_rejects_deferred_alias_colliding_with_other_package_alias() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        let other_root = root.install_root_for("other-pkg", "1.0.0");
        write_complete_root(&other_root, &["other-bin"]);
        let pending_root = root.install_root_for("pending-pkg", "1.0.0");
        std::fs::create_dir_all(&pending_root).unwrap();
        std::fs::write(
            pending_root.join(lpm_lockfile::LOCKFILE_NAME),
            lpm_global::MINIMAL_VALID_LOCKFILE_TOML,
        )
        .unwrap();
        let mut pending_aliases = BTreeMap::new();
        pending_aliases.insert("shared-alias".into(), "gen-bin".into());
        write_marker(
            &pending_root,
            &InstallReadyMarker::pending_script_review(
                vec!["gen-bin".into()],
                pending_aliases,
                Vec::new(),
            ),
        )
        .unwrap();

        let mut manifest = GlobalManifest::default();
        manifest.packages.insert(
            "other-pkg".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-other".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/other-pkg@1.0.0".into(),
                commands: Vec::new(),
            },
        );
        manifest.aliases.insert(
            "shared-alias".into(),
            AliasEntry {
                package: "other-pkg".into(),
                bin: "other-bin".into(),
            },
        );
        manifest.packages.insert(
            "pending-pkg".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-pending".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/pending-pkg@1.0.0".into(),
                commands: Vec::new(),
            },
        );
        write_for(&root, &manifest).unwrap();

        let prepared = prepare_rebuild_locked(&root, "pending-pkg", "tx-alias-collide").unwrap();
        write_complete_root(&prepared.staging_root, &["gen-bin"]);

        let err = commit_rebuild_locked(
            &root,
            &prepared,
            &["gen-bin".into()],
            &[],
            &CollisionResolution::default(),
            emit_shim_default,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("shared-alias"),
            "collision error must name the colliding alias: {err}"
        );

        let after = read_for(&root).unwrap();
        assert_eq!(after.aliases["shared-alias"].package, "other-pkg");
        assert!(!after.pending.contains_key("pending-pkg"));
    }

    #[test]
    fn commit_rebuild_rejects_duplicate_alias_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed_active_two_command_tool(&root);

        let prepared = prepare_rebuild_locked(&root, "multi-tool", "tx-dup-alias").unwrap();
        write_complete_root(&prepared.staging_root, &["cmd-a", "cmd-b"]);

        let resolution = CollisionResolution {
            replace: HashSet::new(),
            alias: BTreeMap::from([
                ("cmd-a".into(), "same-name".into()),
                ("cmd-b".into(), "same-name".into()),
            ]),
        };
        let err = commit_rebuild_locked(
            &root,
            &prepared,
            &["cmd-a".into(), "cmd-b".into()],
            &[],
            &resolution,
            emit_shim_default,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("same-name"),
            "duplicate alias target must be rejected: {err}"
        );
    }

    #[test]
    fn commit_rebuild_with_replace_bin_restores_displaced_owner_shim_on_second_shim_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(tmp.path());

        // Third-party package owns `shared-cmd` with an executable script.
        let other_root = root.install_root_for("other-owner", "1.0.0");
        let other_bin_dir = other_root.join("node_modules").join(".bin");
        std::fs::create_dir_all(&other_bin_dir).unwrap();
        let other_bin = other_bin_dir.join("shared-cmd");
        std::fs::write(&other_bin, b"#!/bin/sh\necho OTHER_OWNER_OK\n").unwrap();
        std::fs::set_permissions(&other_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            other_root.join(lpm_lockfile::LOCKFILE_NAME),
            lpm_global::MINIMAL_VALID_LOCKFILE_TOML,
        )
        .unwrap();
        write_marker(
            &other_root,
            &InstallReadyMarker::new(vec!["shared-cmd".into()]),
        )
        .unwrap();

        std::fs::create_dir_all(root.bin_dir()).unwrap();
        emit_shim(
            &root.bin_dir(),
            &Shim {
                command_name: "shared-cmd".into(),
                target: other_bin.clone(),
            },
        )
        .unwrap();

        // Pending-review package declares `shared-cmd` (with `--replace-bin`) + `second-cmd`.
        let pending_root = root.install_root_for("rebuilding-pkg", "1.0.0");
        std::fs::create_dir_all(&pending_root).unwrap();
        std::fs::write(
            pending_root.join(lpm_lockfile::LOCKFILE_NAME),
            lpm_global::MINIMAL_VALID_LOCKFILE_TOML,
        )
        .unwrap();
        write_marker(
            &pending_root,
            &InstallReadyMarker::pending_script_review(
                vec!["shared-cmd".into(), "second-cmd".into()],
                BTreeMap::new(),
                vec!["shared-cmd".into()],
            ),
        )
        .unwrap();

        let mut manifest = GlobalManifest::default();
        manifest.packages.insert(
            "other-owner".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-other".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/other-owner@1.0.0".into(),
                commands: vec!["shared-cmd".into()],
            },
        );
        manifest.packages.insert(
            "rebuilding-pkg".into(),
            PackageEntry {
                saved_spec: "^1.0.0".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-rebuilding".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/rebuilding-pkg@1.0.0".into(),
                commands: Vec::new(),
            },
        );
        write_for(&root, &manifest).unwrap();

        let prepared = prepare_rebuild_locked(&root, "rebuilding-pkg", "tx-replace-fail").unwrap();
        write_complete_root(&prepared.staging_root, &["shared-cmd", "second-cmd"]);

        let mut calls = 0usize;
        let err = commit_rebuild_locked(
            &root,
            &prepared,
            &["shared-cmd".into(), "second-cmd".into()],
            &[],
            &CollisionResolution::default(),
            |bin_dir, shim| {
                calls += 1;
                if calls == 2 {
                    return Err(LpmError::Global("simulated second shim failure".into()));
                }
                emit_shim_default(bin_dir, shim)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated second shim failure"));

        // Displaced third-party owner's `shared-cmd` shim must be restored and executable.
        assert_eq!(
            std::fs::read_link(root.bin_dir().join("shared-cmd")).unwrap(),
            other_bin
        );
        let output = std::process::Command::new(root.bin_dir().join("shared-cmd"))
            .output()
            .expect("displaced owner shim must remain executable");
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "OTHER_OWNER_OK"
        );
        assert!(std::fs::symlink_metadata(root.bin_dir().join("second-cmd")).is_err());

        let after = read_for(&root).unwrap();
        assert_eq!(after.packages["other-owner"].commands, vec!["shared-cmd"]);
        assert!(!after.pending.contains_key("rebuilding-pkg"));
    }
}
