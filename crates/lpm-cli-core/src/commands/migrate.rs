//! `lpm migrate` — Migrate from npm/yarn/pnpm/bun to LPM.
//!
//! Full migration flow:
//! 1. Pre-flight checks (package.json exists, no existing lpm.lock unless --force)
//! 2. Detect source package manager, parse foreign lockfile, convert
//! 3. Write lpm.lock (with backup of source lockfile + .npmrc)
//! 4. Optionally configure .npmrc
//! 5. Run `lpm install` to resolve exact package-instance identities
//! 6. Optionally verify build+test scripts pass
//! 7. Optionally generate CI template
//! 8. Print summary

use crate::install_ui;
use crate::patch_state;
use lpm_common::LpmError;
use lpm_common::color::Painted;
use lpm_lockfile::{LOCKFILE_NAME, LockfilePatch};
use lpm_migrate::backup::{self, MigrationBackup, MigrationLock};
use lpm_registry::RegistryClient;
use std::path::Path;
use std::sync::Arc;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    client: &RegistryClient,
    cwd: &Path,
    skip_verify: bool,
    no_npmrc: bool,
    no_ci: bool,
    ci: bool,
    no_install: bool,
    dry_run: bool,
    allow_registry_change: bool,
    force: bool,
    rollback: bool,
    update: bool,
    json: bool,
) -> Result<(), LpmError> {
    if rollback {
        return run_rollback(cwd, force, json);
    }

    let workspace = migration_workspace(cwd)?;
    let has_workspace = workspace.is_some();
    // Refused before any lock, so that a refusal leaves no `.lpm` behind.
    refuse_existing_lockfile(cwd, force, dry_run)?;
    let firewall_bypass_report =
        std::sync::Arc::new(super::install::FirewallBypassReport::default());
    let prediscovered_workspace = (dry_run || !has_workspace).then_some(workspace);
    let migration = migrate_and_install(
        client,
        cwd,
        MigrationInstallOptions {
            no_npmrc,
            no_install,
            dry_run,
            allow_registry_change,
            force,
            update,
            json,
            workspace_root: has_workspace,
            prediscovered_workspace,
            firewall_bypass_report: std::sync::Arc::clone(&firewall_bypass_report),
        },
    );
    let migrated = if dry_run || !has_workspace {
        migration.await?
    } else {
        super::install::workspace_lockfile::with_project_install_lock(cwd, migration).await?
    };
    let Some(MigrateInstallOutcome {
        result,
        mut migration_backup,
        registry_changes,
        completion,
        turbo_tasks_translated,
        turbo_warnings,
        linker_warnings,
        linker_set,
        npmrc_warnings,
        locked_retention,
        pnp_files_removed,
        removed_source_lockfile,
        phantom_dependencies,
    }) = migrated
    else {
        return Ok(());
    };

    // Step N: Verify build+test (optional)
    if !skip_verify {
        // Install and root lifecycle hooks run under StrictScrub; switch to
        // ProjectCommand before running user build/test verification scripts.
        lpm_runner::shell::set_strict_scrub_env(false);
        run_verification(cwd, json, client.session().cloned()).await?;
    }

    // CI template (optional)
    let mut wrote_after_install_seal = !skip_verify;
    if !no_ci {
        if ci {
            // --ci flag: actually generate the template file
            wrote_after_install_seal |= generate_ci_template(cwd, json, &mut migration_backup)?;
        } else if let Some(platform) = lpm_migrate::ci::detect_ci_platform(cwd)
            && !json
        {
            eprintln!(
                "\n  {} Detected {} CI — run {} to repeat migration and generate a workflow template",
                "info".blue().bold(),
                platform,
                "lpm migrate --force --ci".bold(),
            );
        }
    }

    if !json {
        install_ui::done("Converted lockfile");
        render_written_file(LOCKFILE_NAME);
    }

    // The backup stays so `lpm migrate --rollback` can undo the migration.
    // `migrate_and_install` already sealed after all install/npmrc writes, so
    // only re-seal if verification scripts or CI template generation ran since.
    if wrote_after_install_seal {
        migration_backup.seal()?;
    }
    completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;

    let pm_field_warnings = foreign_package_manager_field_warnings(cwd);
    let mut all_warnings: Vec<String> = Vec::with_capacity(
        result.warnings.len()
            + turbo_warnings.len()
            + linker_warnings.len()
            + npmrc_warnings.len()
            + pm_field_warnings.len(),
    );
    all_warnings.extend(result.warnings.iter().cloned());
    all_warnings.extend(turbo_warnings.iter().cloned());
    all_warnings.extend(linker_warnings.iter().cloned());
    all_warnings.extend(npmrc_warnings.iter().cloned());
    all_warnings.extend(pm_field_warnings.iter().cloned());

    // Summary
    if json {
        let skipped_json: Vec<serde_json::Value> = result
            .skipped
            .iter()
            .map(|skip| {
                serde_json::json!({
                    "name": skip.name,
                    "reason": skip.reason,
                })
            })
            .collect();
        let phantoms_json: Vec<serde_json::Value> = phantom_dependencies
            .iter()
            .map(MigratePhantomDependency::to_json)
            .collect();
        let mut output = serde_json::json!({
            "success": true,
            "source": format!("{}", result.source.kind),
            "source_version": result.source.version,
            "package_count": result.package_count,
            "integrity_count": result.integrity_count,
            "skipped": skipped_json,
            "skipped_count": result.skipped.len(),
            "warnings": all_warnings,
            "warning_count": all_warnings.len(),
            "phantom_dependencies": phantoms_json,
            "workspace_members": result.workspace_members,
            "registry_changes": registry_changes_json(&registry_changes),
        });
        if let Some(security) = firewall_bypass_report.take().security_json() {
            output["security"] = security;
        }
        if turbo_tasks_translated > 0 {
            output["turbo_tasks_translated"] = serde_json::json!(turbo_tasks_translated);
        }
        if !turbo_warnings.is_empty() {
            output["turbo_warnings"] = serde_json::json!(turbo_warnings);
        }
        if !linker_warnings.is_empty() {
            output["linker_warnings"] = serde_json::json!(linker_warnings);
        }
        if let Some(linker) = linker_set {
            output["linker_set"] = serde_json::json!(linker);
        }
        if !pm_field_warnings.is_empty() {
            output["package_manager_warnings"] = serde_json::json!(pm_field_warnings);
        }
        if !pnp_files_removed.is_empty() {
            output["pnp_files_removed"] = serde_json::json!(pnp_files_removed);
        }
        if let Some(removed) = removed_source_lockfile {
            output["removed_source_lockfile"] = serde_json::json!(removed);
        }
        if let Some((kept, changed, changed_names)) = locked_retention {
            output["locked_versions_kept"] = serde_json::json!(kept);
            output["locked_versions_changed"] = serde_json::json!(changed);
            if !changed_names.is_empty() {
                output["locked_versions_changed_packages"] = serde_json::json!(changed_names);
            }
        }
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        if let Some((kept, changed, changed_names)) = locked_retention
            && (kept > 0 || changed > 0)
        {
            let detail = format_changed_version_detail(&changed_names);
            install_ui::done_untrusted(&format!(
                "Locked versions · {kept} kept, {changed} changed{detail}"
            ));
        }
        if !result.skipped.is_empty() {
            install_ui::skipped_untrusted(&format!(
                "{} packages skipped (unsupported dependency protocols)",
                result.skipped.len()
            ));
        }
        for warning in &pm_field_warnings {
            install_ui::warn_untrusted(warning);
        }
        if !phantom_dependencies.is_empty() {
            render_post_migrate_phantom_dependencies(&phantom_dependencies);
        }
        if no_install {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} Converted lockfile is an unfinalized migration seed ({} is local). Run {} once locally and commit {} before running {}.",
                install_ui::dim("next:"),
                install_ui::dim(".lpm/migrate-pins.json"),
                install_ui::yellow("lpm install --no-frozen-lockfile"),
                install_ui::yellow(LOCKFILE_NAME),
                install_ui::yellow("lpm ci"),
            ));
        }
        install_ui::done("Done · migration completed successfully");
    }

    Ok(())
}

fn foreign_package_manager_field_warnings(cwd: &Path) -> Vec<String> {
    let Ok(pkg) = lpm_workspace::read_package_json(&cwd.join("package.json")) else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    if let Some(dev_engines) = pkg.dev_engines.as_deref()
        && !dev_engines.package_manager.is_empty()
        && dev_engines
            .package_manager
            .iter()
            .all(|e| !e.name.eq_ignore_ascii_case("lpm"))
    {
        warnings.push(
            "package.json still declares `devEngines.packageManager` for another package manager; \
             update or remove it (or run `lpm config set pm-on-fail ignore`) to finish moving to LPM"
                .to_string(),
        );
    }
    if let Some(pm) = pkg.package_manager.as_deref() {
        let pm_name = pm.split('@').next().unwrap_or(pm).trim();
        if !pm_name.is_empty() && !pm_name.eq_ignore_ascii_case("lpm") {
            warnings.push(format!(
                "package.json still declares `packageManager` ({pm}); update or remove it \
                 (or run `lpm config set pm-on-fail ignore`) to finish moving to LPM"
            ));
        }
    }
    warnings
}

fn migration_workspace(cwd: &Path) -> Result<Option<lpm_workspace::Workspace>, LpmError> {
    if !cwd.join("package.json").exists() {
        return Err(LpmError::ProjectFile(
            "no package.json found in the current directory".to_string(),
        ));
    }
    let workspace = lpm_workspace::discover_workspace(cwd)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    if let Some(workspace) = &workspace
        && workspace.root != cwd
    {
        return Err(LpmError::Workspace(format!(
            "run lpm migrate from the workspace root: {}",
            workspace.root.display(),
        )));
    }
    Ok(workspace)
}

fn refuse_existing_lockfile(cwd: &Path, force: bool, dry_run: bool) -> Result<(), LpmError> {
    if cwd.join(LOCKFILE_NAME).exists() && !force && !dry_run {
        return Err(LpmError::Migrate(
            "lpm.lock already exists. Use --force to overwrite, or --dry-run to preview."
                .to_string(),
        ));
    }
    Ok(())
}

struct MigrationInstallOptions {
    no_npmrc: bool,
    no_install: bool,
    dry_run: bool,
    allow_registry_change: bool,
    force: bool,
    update: bool,
    json: bool,
    workspace_root: bool,
    prediscovered_workspace: Option<Option<lpm_workspace::Workspace>>,
    firewall_bypass_report: std::sync::Arc<super::install::FirewallBypassReport>,
}

struct MigrateInstallOutcome {
    result: lpm_migrate::MigrateResult,
    migration_backup: MigrationBackup,
    registry_changes: Vec<RegistryChange>,
    completion: super::install::InstallCompletion,
    turbo_tasks_translated: usize,
    turbo_warnings: Vec<String>,
    linker_warnings: Vec<String>,
    linker_set: Option<&'static str>,
    npmrc_warnings: Vec<String>,
    locked_retention: Option<(usize, usize, Vec<String>)>,
    pnp_files_removed: Vec<String>,
    removed_source_lockfile: Option<String>,
    phantom_dependencies: Vec<MigratePhantomDependency>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MigratePhantomDependency {
    package: String,
    file: String,
    line: usize,
    dev_recommended: bool,
    available_via: Option<String>,
    member: Option<String>,
}

impl MigratePhantomDependency {
    fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "package": self.package,
            "file": self.file,
            "line": self.line,
            "dev_recommended": self.dev_recommended,
        });
        if let Some(member) = &self.member {
            obj["member"] = serde_json::json!(member);
        }
        obj
    }
}

async fn migrate_and_install(
    client: &RegistryClient,
    cwd: &Path,
    options: MigrationInstallOptions,
) -> Result<Option<MigrateInstallOutcome>, LpmError> {
    let MigrationInstallOptions {
        no_npmrc,
        no_install,
        dry_run,
        allow_registry_change,
        force,
        update,
        json,
        workspace_root,
        prediscovered_workspace,
        firewall_bypass_report,
    } = options;
    let workspace = match prediscovered_workspace {
        Some(workspace) => workspace,
        None => migration_workspace(cwd)?,
    };
    if workspace.is_some() != workspace_root {
        return Err(LpmError::Workspace(
            "workspace configuration changed while migration waited; retry the command".into(),
        ));
    }

    let lockfile_path = cwd.join(LOCKFILE_NAME);
    // Another migration may finish while this one waits, so it decides and
    // reads again once the lock is held.
    let migration_lock = if dry_run {
        None
    } else {
        Some(MigrationLock::acquire(cwd)?)
    };
    refuse_existing_lockfile(cwd, force, dry_run)?;

    struct RestoredSourceLockfileGuard<'a> {
        cwd: &'a Path,
        restored: Option<backup::RestoredRetrySource>,
        armed: bool,
    }
    impl Drop for RestoredSourceLockfileGuard<'_> {
        fn drop(&mut self) {
            if self.armed
                && let Some(restored) = &self.restored
            {
                let _ = backup::remove_output_if_sha256_matches(
                    self.cwd,
                    &restored.detected.path,
                    &restored.sha256,
                );
            }
        }
    }
    let mut restored_source_guard = RestoredSourceLockfileGuard {
        cwd,
        restored: None,
        armed: false,
    };
    let mut dry_run_removed_source: Option<(
        lpm_migrate::DetectedLockfile,
        lpm_migrate::LockfileSnapshotOverride,
    )> = None;
    let mut source_selection_notice: Option<String> = None;

    let on_disk_lockfile = lpm_migrate::detect::detect_lockfile_with_mtime(cwd)?;
    let removed_source = backup::removed_source_info(cwd)?;
    let on_disk_is_newer_than_backup = on_disk_lockfile
        .as_ref()
        .zip(removed_source.as_ref().and_then(|info| info.removed_at))
        .is_some_and(|((_, disk_mtime), removed_at)| *disk_mtime > removed_at);

    if on_disk_is_newer_than_backup {
        if let Some((disk_lockfile, _)) = on_disk_lockfile.as_ref()
            && let Some(info) = removed_source.as_ref()
        {
            let disk_name = disk_lockfile
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("lockfile");
            source_selection_notice = Some(format!(
                "using newer on-disk `{disk_name}` instead of previously backed-up `{}`",
                info.filename
            ));
        }
    } else if dry_run && (force || on_disk_lockfile.is_none()) {
        dry_run_removed_source = backup::read_removed_source_lockfile_for_dry_run(cwd)?;
        if !force && let Some((selected, _)) = dry_run_removed_source.as_ref() {
            let name = selected
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("lockfile");
            source_selection_notice = Some(format!(
                "previewing previously backed-up `{name}` from `.lpm/migrate-backup/`; run `lpm migrate --force` to re-run migration from it"
            ));
        }
    } else if force
        && !dry_run
        && let Some(lock) = migration_lock.as_ref()
        && let Some(restored) = backup::restore_removed_source_lockfile_for_retry(cwd, lock)?
    {
        restored_source_guard.restored = Some(restored);
        restored_source_guard.armed = true;
    }

    if !json {
        install_ui::phase("Detecting current package manager");
    }

    let workspace_member_count = workspace.as_ref().map_or(0, |ws| ws.members.len());
    let mut result = if let Some((selected, snapshot)) = dry_run_removed_source {
        lpm_migrate::migrate_selected_lockfile_with_workspace_members(
            cwd,
            selected,
            Some(snapshot),
            Some(workspace_member_count),
        )?
    } else if let Some(restored) = restored_source_guard.restored.as_ref() {
        lpm_migrate::migrate_selected_lockfile_with_workspace_members(
            cwd,
            restored.detected.clone(),
            None,
            Some(workspace_member_count),
        )?
    } else if let Some((selected, _)) = on_disk_lockfile {
        lpm_migrate::migrate_selected_lockfile_with_workspace_members(
            cwd,
            selected,
            None,
            Some(workspace_member_count),
        )?
    } else {
        lpm_migrate::migrate_with_workspace_members(cwd, Some(workspace_member_count))?
    };
    if let Some(notice) = source_selection_notice {
        result.warnings.push(notice);
    }

    if !json {
        render_detected_source(&result, dry_run);
    }

    // Print skipped packages
    if !json && !result.skipped.is_empty() {
        eprintln!();
        install_ui::warn_untrusted(&format!("{} packages skipped", result.skipped.len()));
        for skip in &result.skipped {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {} ({})",
                install_ui::dim("-"),
                skip.name,
                install_ui::dim(&skip.reason)
            ));
        }
    }

    let registry_changes = if result.custom_registry_packages.is_empty() {
        Vec::new()
    } else {
        let route_table = super::install::load_install_route_table(cwd, client)?;
        registry_changes(&result.custom_registry_packages, &route_table, client)
    };
    if !registry_changes.is_empty() {
        if !allow_registry_change {
            return Err(registry_change_refusal(&registry_changes));
        }
        if !json {
            render_registry_changes(&registry_changes);
        }
    }

    // Plan the `pnpm.overrides` and `pnpm.patchedDependencies`
    // translations before any file mutation so parse errors / shape
    // errors / containment violations / merge conflicts /
    // missing-integrity bindings surface up-front. Read package.json once
    // here; both plans + the install-time warning logic want it.
    let pkg_json_path = cwd.join("package.json");
    let mut pkg = lpm_workspace::read_package_json(&pkg_json_path)
        .map_err(|e| LpmError::Workspace(format!("failed to read package.json: {e}")))?;
    lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(cwd, &mut pkg)
        .map_err(|e| LpmError::Workspace(format!("failed to read pnpm-workspace.yaml: {e}")))?;
    let standalone_root_pkg = workspace
        .is_none()
        .then(|| lpm_workspace::read_workspace_root_package(cwd).ok())
        .flatten();
    let workspace_root_pkg = workspace
        .as_ref()
        .map(|ws| &ws.root_package)
        .or(standalone_root_pkg.as_ref());
    let nested_workspaces_plan = super::migrate_workspace::plan_nested_yarn_workspaces(
        result.source.kind,
        result.source.version,
        cwd,
        workspace.as_ref(),
    );
    let overrides_plan = super::migrate_overrides::build_plan_with_root(
        &pkg,
        workspace_root_pkg,
        workspace.as_ref(),
    )?;
    let mut patches_plan = super::migrate_patches::build_plan_with_workspace_and_extra_members(
        &pkg,
        cwd,
        &result.lockfile,
        workspace.as_ref(),
        &nested_workspaces_plan.nested_members,
    )?;
    if dry_run {
        if !patches_plan.pending_registry_integrities.is_empty() {
            let count = patches_plan.pending_registry_integrities.len();
            patches_plan.warnings.push(format!(
                "{count} Yarn `patch:` entr{} will resolve tarball integrity from the registry during migration (skipped in --dry-run)",
                if count == 1 { "y" } else { "ies" }
            ));
        }
    } else {
        super::migrate_patches::resolve_pending_yarn_integrities(&mut patches_plan, client, cwd)
            .await?;
    }
    result
        .warnings
        .extend(patches_plan.warnings.iter().cloned());
    let peer_rules_plan = super::migrate_peer_rules::build_plan(&pkg)?;
    let audit_config_plan = super::migrate_audit_config::build_plan(&pkg);
    let package_extensions_plan =
        super::migrate_package_extensions::build_plan(&pkg, workspace_root_pkg);
    let global_config = crate::commands::config::GlobalConfig::load_checked().ok();
    let is_workspace = workspace.is_some() || nested_workspaces_plan.has_entries();
    let mut linker_plan = super::migrate_linker::build_plan_for_source(
        &pkg,
        cwd,
        result.source.kind,
        result.source.version,
        is_workspace,
        global_config.as_ref(),
    );
    let bun_platform_plan = super::migrate_workspace::plan_bun_platform_deps(
        result.source.kind,
        &result.lockfile,
        &result.direct_pins,
        cwd,
        &pkg,
        workspace.as_ref(),
    );
    result
        .warnings
        .extend(nested_workspaces_plan.warnings.iter().cloned());
    result
        .warnings
        .extend(bun_platform_plan.warnings.iter().cloned());

    // Collect Yarn unsupported resolution warnings up front so `--json` and
    // `--dry-run --json` report them cleanly in `warnings`/`warning_count`
    // without leaking stderr output during install.
    let yarn_resolution_warnings = collect_unmigrated_yarn_resolution_warnings(
        cwd,
        &pkg,
        workspace_root_pkg,
        workspace.as_ref(),
        &patches_plan,
    );
    for warning in yarn_resolution_warnings {
        if !result.warnings.contains(&warning) {
            result.warnings.push(warning);
        }
    }

    // Detect Yarn PnP loader files that cause bundlers such as esbuild to
    // keep resolving from Yarn's zip cache instead of `node_modules`.
    let (pnp_files_to_remove, pnp_symlink_warnings) =
        detect_yarn_pnp_files(cwd, result.source.kind);
    let pnp_file_names: Vec<String> = pnp_files_to_remove
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        .collect();
    if dry_run && !pnp_file_names.is_empty() {
        let joined = pnp_file_names.join(", ");
        result.warnings.push(format!(
            "detected Yarn PnP file(s) ({joined}); migration will back them up to `.lpm/migrate-backup/` and remove them so bundlers like esbuild resolve packages from `node_modules`"
        ));
    }
    result.warnings.extend(pnp_symlink_warnings);

    // Nx refuses to run when `pnpm-lock.yaml` is present without pnpm's own
    // `node_modules/.modules.yaml`; move it into the rollback backup.
    let nx_remove_pnpm_lock =
        result.source.kind == lpm_migrate::SourceKind::Pnpm && cwd.join("nx.json").is_file();
    if dry_run && nx_remove_pnpm_lock {
        result.warnings.push(
            "detected Nx workspace (`nx.json`) with `pnpm-lock.yaml`; migration will back up `pnpm-lock.yaml` to `.lpm/migrate-backup/` and remove it because Nx fails while `pnpm-lock.yaml` exists without `node_modules/.modules.yaml`"
                .to_string(),
        );
    }

    // Render all migration warnings (parser, patch, workspace, and platform plans)
    // together so no manifest adjustment goes unreported to humans.
    if !json && !result.warnings.is_empty() {
        eprintln!();
        for w in &result.warnings {
            install_ui::warn_untrusted(w);
        }
    }
    let workspace_member_pairs: Vec<(String, std::path::PathBuf)> = workspace
        .as_ref()
        .map(|ws| {
            ws.members
                .iter()
                .filter_map(|member| {
                    member
                        .package
                        .name
                        .as_ref()
                        .map(|name| (name.clone(), member.path.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut turbo_plan = lpm_migrate::turbo::build_plan(cwd, &workspace_member_pairs);
    for write in &turbo_plan.files_to_write {
        let write_dir = write.path.parent().unwrap_or(cwd);
        if let Err(err) = lpm_runner::lpm_json::parse_lpm_json_in(write_dir, &write.rendered_json) {
            turbo_plan.errors.push(format!(
                "translated {} failed validation: {err}",
                write.path.display()
            ));
        }
    }

    if overrides_plan.has_blocking_errors() {
        render_overrides_plan_errors(&overrides_plan, json);
        return Err(LpmError::Migrate(
            "cannot translate `pnpm.overrides` to `lpm.overrides` — see errors above. \
             No files were modified."
                .to_string(),
        ));
    }

    if patches_plan.has_blocking_errors() {
        render_patches_plan_errors(&patches_plan, json);
        return Err(LpmError::Migrate(
            "cannot translate `pnpm.patchedDependencies` to `lpm.patchedDependencies` — \
             see errors above. No files were modified."
                .to_string(),
        ));
    }

    if peer_rules_plan.has_blocking_errors() {
        render_peer_rules_plan_errors(&peer_rules_plan, json);
        return Err(LpmError::Migrate(
            "cannot translate `pnpm.peerDependencyRules` to `lpm.peerDependencyRules` — \
             see errors above. No files were modified."
                .to_string(),
        ));
    }

    if audit_config_plan.has_blocking_errors() {
        render_audit_config_plan_errors(&audit_config_plan, json);
        return Err(LpmError::Migrate(
            "cannot translate `pnpm.auditConfig` to `lpm.audit.ignore` — see errors above. \
             No files were modified."
                .to_string(),
        ));
    }

    if package_extensions_plan.has_blocking_errors() {
        render_package_extensions_plan_errors(&package_extensions_plan, json);
        return Err(LpmError::Migrate(
            "cannot translate `pnpm.packageExtensions` to `lpm.packageExtensions` — see errors \
             above. No files were modified."
                .to_string(),
        ));
    }

    if turbo_plan.has_blocking_errors() {
        render_turbo_plan_errors(&turbo_plan, json);
        return Err(LpmError::Migrate(
            "cannot translate `turbo.json` to `lpm.json` — see errors above. \
             No files were modified."
                .to_string(),
        ));
    }

    if !json && (!turbo_plan.warnings.is_empty() || !linker_plan.warnings.is_empty()) {
        eprintln!();
        for warning in &turbo_plan.warnings {
            install_ui::warn_untrusted(warning);
        }
        for warning in &linker_plan.warnings {
            install_ui::warn_untrusted(warning);
        }
    }

    // Dry-run: stop here
    if dry_run {
        let mut dry_run_npmrc_warnings = Vec::new();
        if !no_npmrc && let Some(warning) = inspect_symlink_npmrc_warning(cwd)? {
            if !json {
                install_ui::warn_untrusted(&warning);
            }
            dry_run_npmrc_warnings.push(warning);
        }
        if json {
            let mut all_warnings: Vec<String> = Vec::with_capacity(
                result.warnings.len()
                    + turbo_plan.warnings.len()
                    + linker_plan.warnings.len()
                    + dry_run_npmrc_warnings.len(),
            );
            all_warnings.extend(result.warnings.iter().cloned());
            all_warnings.extend(turbo_plan.warnings.iter().cloned());
            all_warnings.extend(linker_plan.warnings.iter().cloned());
            all_warnings.extend(dry_run_npmrc_warnings);
            let skipped_json: Vec<serde_json::Value> = result
                .skipped
                .iter()
                .map(|skip| {
                    serde_json::json!({
                        "name": skip.name,
                        "reason": skip.reason,
                    })
                })
                .collect();
            let mut output = serde_json::json!({
                "success": true,
                "dry_run": true,
                "source": format!("{}", result.source.kind),
                "source_version": result.source.version,
                "package_count": result.package_count,
                "integrity_count": result.integrity_count,
                "skipped": skipped_json,
                "skipped_count": result.skipped.len(),
                "warnings": all_warnings,
                "warning_count": all_warnings.len(),
                "workspace_members": result.workspace_members,
                "registry_changes": registry_changes_json(&registry_changes),
                "pnpm_overrides_to_translate": overrides_plan.to_apply.len(),
                "pnpm_patches_to_translate": patches_plan.to_apply.len(),
                "pnpm_peer_rules_to_translate": peer_rules_plan.ignore_missing_to_apply.len()
                    + peer_rules_plan.allow_any_to_apply.len()
                    + peer_rules_plan.allowed_versions_to_apply.len(),
                "pnpm_audit_ignores_to_translate": audit_config_plan.ids_to_apply.len(),
                "pnpm_package_extensions_to_translate": package_extensions_plan.to_apply.len(),
            });
            if let Some(linker) = linker_plan.linker_to_apply {
                if linker_plan.is_flat_source_default {
                    output["linker_to_apply"] = serde_json::json!(linker);
                } else {
                    output["pnpm_linker_to_translate"] = serde_json::json!(linker);
                }
            }
            if !linker_plan.warnings.is_empty() {
                output["linker_warnings"] = serde_json::json!(linker_plan.warnings);
            }
            if !pnp_file_names.is_empty() {
                output["pnp_files_to_remove"] = serde_json::json!(pnp_file_names);
            }
            if nx_remove_pnpm_lock {
                output["removed_source_lockfile_planned"] = serde_json::json!("pnpm-lock.yaml");
            }
            if turbo_plan.has_entries() || !turbo_plan.warnings.is_empty() {
                output["turbo_tasks_to_translate"] = serde_json::json!(turbo_plan.task_count());
                if !turbo_plan.warnings.is_empty() {
                    output["turbo_warnings"] = serde_json::json!(turbo_plan.warnings);
                }
            }
            println!("{}", serde_json::to_string_pretty(&output)?);
        } else {
            eprintln!();
            eprintln!(
                "  {} {} packages would be migrated ({} with integrity)",
                "dry-run".cyan().bold(),
                result.package_count,
                result.integrity_count,
            );
            if overrides_plan.has_entries() {
                eprintln!(
                    "  {} {} `pnpm.overrides` entr{} would be translated to `lpm.overrides`",
                    "dry-run".cyan().bold(),
                    overrides_plan.to_apply.len(),
                    if overrides_plan.to_apply.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    },
                );
            }
            if patches_plan.has_entries() {
                eprintln!(
                    "  {} {} `pnpm.patchedDependencies` entr{} would be translated to \
                     `lpm.patchedDependencies`",
                    "dry-run".cyan().bold(),
                    patches_plan.to_apply.len(),
                    if patches_plan.to_apply.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    },
                );
            }
            if peer_rules_plan.has_entries() {
                let n = peer_rules_plan.ignore_missing_to_apply.len()
                    + peer_rules_plan.allow_any_to_apply.len()
                    + peer_rules_plan.allowed_versions_to_apply.len();
                eprintln!(
                    "  {} {} `pnpm.peerDependencyRules` entr{} would be translated to \
                     `lpm.peerDependencyRules`",
                    "dry-run".cyan().bold(),
                    n,
                    if n == 1 { "y" } else { "ies" },
                );
            }
            if audit_config_plan.has_entries() {
                let n = audit_config_plan.ids_to_apply.len();
                eprintln!(
                    "  {} {} `pnpm.auditConfig` entr{} would be translated to `lpm.audit.ignore`",
                    "dry-run".cyan().bold(),
                    n,
                    if n == 1 { "y" } else { "ies" },
                );
            }
            if package_extensions_plan.has_entries() {
                let n = package_extensions_plan.to_apply.len();
                eprintln!(
                    "  {} {} `pnpm.packageExtensions` entr{} would be translated to `lpm.packageExtensions`",
                    "dry-run".cyan().bold(),
                    n,
                    if n == 1 { "y" } else { "ies" },
                );
            }
            if let Some(linker) = linker_plan.linker_to_apply {
                if linker_plan.is_flat_source_default {
                    eprintln!(
                        "  {} Would keep flat node_modules layout from {} (`lpm.linker = \"{linker}\"`)",
                        "dry-run".cyan().bold(),
                        linker_plan.source_label.unwrap_or("source package manager"),
                    );
                } else {
                    eprintln!(
                        "  {} `nodeLinker` from {} would be translated to `lpm.linker = \"{linker}\"`",
                        "dry-run".cyan().bold(),
                        linker_plan.source_label.unwrap_or("pnpm config"),
                    );
                }
            }
            if nested_workspaces_plan.has_entries() {
                eprintln!(
                    "  {} Would flatten {} nested Yarn workspace glob(s) into package.json",
                    "dry-run".cyan().bold(),
                    nested_workspaces_plan.globs_to_add.len(),
                );
            }
            if bun_platform_plan.has_entries() {
                eprintln!(
                    "  {} Would move platform-specific Bun dependencies to `optionalDependencies` in {} manifest(s)",
                    "dry-run".cyan().bold(),
                    bun_platform_plan.manifest_moves.len(),
                );
            }
            if turbo_plan.has_entries() {
                let n = turbo_plan.task_count();
                let files = turbo_plan.files_to_write.len();
                eprintln!(
                    "  {} {} `turbo.json` task{} would be translated into {} `lpm.json` file{}",
                    "dry-run".cyan().bold(),
                    n,
                    if n == 1 { "" } else { "s" },
                    files,
                    if files == 1 { "" } else { "s" },
                );
            }
            if !pnp_file_names.is_empty() {
                eprintln!(
                    "  {} Would back up and remove Yarn PnP file(s): {}",
                    "dry-run".cyan().bold(),
                    pnp_file_names.join(", "),
                );
            }
            if nx_remove_pnpm_lock {
                eprintln!(
                    "  {} Would back up and remove `pnpm-lock.yaml` for Nx compatibility",
                    "dry-run".cyan().bold(),
                );
            }
            eprintln!("  {} No files written.", "dry-run".cyan().bold());
        }
        return Ok(None);
    }

    let mut migration_backup = match migration_lock {
        Some(lock) => MigrationBackup::for_project_locked_with_retry_source(
            cwd,
            lock,
            restored_source_guard.restored.as_ref(),
        )?,
        None => MigrationBackup::for_project(cwd)?,
    };

    let lockb_path = cwd.join("lpm.lockb");
    let member_lock_paths: Vec<_> = workspace
        .as_ref()
        .filter(|_| !no_install)
        .into_iter()
        .flat_map(|workspace| &workspace.members)
        .map(|member| member.path.as_path())
        .chain(
            (!no_install)
                .then_some(nested_workspaces_plan.nested_member_dirs.iter())
                .into_iter()
                .flatten()
                .map(std::path::PathBuf::as_path),
        )
        .flat_map(|member_dir| [member_dir.join(LOCKFILE_NAME), member_dir.join("lpm.lockb")])
        .collect();
    let mut backup_paths =
        Vec::with_capacity(4 + patches_plan.to_apply.len() + member_lock_paths.len());
    backup_paths.extend(member_lock_paths.iter().map(|path| path.as_path()));
    backup_paths.extend([
        result.source.path.as_path(),
        lockfile_path.as_path(),
        lockb_path.as_path(),
    ]);
    if overrides_plan.has_entries()
        || patches_plan.has_entries()
        || peer_rules_plan.has_entries()
        || audit_config_plan.has_entries()
        || package_extensions_plan.has_entries()
        || linker_plan.has_entries()
        || nested_workspaces_plan.has_entries()
    {
        backup_paths.push(&pkg_json_path);
    }
    for path in patches_plan.member_yarn_rewrites.keys() {
        backup_paths.push(path.as_path());
    }
    for path in &nested_workspaces_plan.flattened_source_manifests {
        backup_paths.push(path.as_path());
    }
    for path in bun_platform_plan.manifest_paths() {
        backup_paths.push(path);
    }
    for translation in &patches_plan.to_apply {
        if !translation.is_self_copy {
            backup_paths.push(&translation.dest_absolute);
        }
    }
    for write in &turbo_plan.files_to_write {
        backup_paths.push(write.path.as_path());
    }
    for pnp_path in &pnp_files_to_remove {
        backup_paths.push(pnp_path.as_path());
    }
    let restored_source_digest: Option<(std::path::PathBuf, String)> = restored_source_guard
        .restored
        .as_ref()
        .map(|restored| (restored.detected.path.clone(), restored.sha256.clone()));
    migration_backup.backup_files(cwd, &backup_paths)?;
    restored_source_guard.armed = false;
    struct AppliedMigration {
        completion: super::install::InstallCompletion,
        locked_retention: Option<(usize, usize, Vec<String>)>,
        linker_set: Option<&'static str>,
        npmrc_warnings: Vec<String>,
        post_action_warnings: Vec<String>,
        phantom_dependencies: Vec<MigratePhantomDependency>,
    }
    // Every exit that keeps the migration records what it wrote, so a later
    // `--rollback` can tell LPM's writes from the user's.
    let applied: Result<AppliedMigration, LpmError> = async {
        // Copy patch files and record lockfile patch hashes before writing
        // lpm.lock once so patch migrations never write the lockfile twice.
        if patches_plan.has_entries()
            && let Err(e) = copy_patch_files(cwd, &patches_plan.to_apply).and_then(|_| {
                record_migrated_patch_records(cwd, &mut result.lockfile, &patches_plan.to_apply)
            })
        {
            return Err(rollback_migration_failure(e, &mut migration_backup, json));
        }

        if let Err(e) = result.lockfile.write_all(&lockfile_path) {
            lpm_migrate::remove_migrate_pins(cwd);
            let err = lockfile_failure("failed to write lockfile", e);
            return Err(rollback_migration_failure(
                err,
                &mut migration_backup,
                json,
            ));
        }

        struct MigratePinsCleanupGuard<'a> {
            cwd: &'a Path,
            armed: bool,
        }
        impl Drop for MigratePinsCleanupGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    lpm_migrate::remove_migrate_pins(self.cwd);
                }
            }
        }

        if let Err(e) = lpm_migrate::write_migrate_pins(cwd, &result.direct_pins) {
            lpm_migrate::remove_migrate_pins(cwd);
            return Err(rollback_migration_failure(e, &mut migration_backup, json));
        }
        let mut migrate_pins_guard = MigratePinsCleanupGuard { cwd, armed: true };

        // Coalesce validated `pnpm.overrides`, `pnpm.patchedDependencies`, and
        // `pnpm.peerDependencyRules` updates into one atomic package.json write.
        if overrides_plan.has_entries()
            || patches_plan.has_entries()
            || peer_rules_plan.has_entries()
            || audit_config_plan.has_entries()
            || package_extensions_plan.has_entries()
            || linker_plan.has_entries()
        {
            if let Err(e) = apply_package_json_translations(
                &pkg_json_path,
                &overrides_plan,
                &patches_plan,
                &peer_rules_plan,
                &audit_config_plan,
                &package_extensions_plan,
                &linker_plan,
            )
            .and_then(|()| apply_member_yarn_patch_rewrites(&patches_plan.member_yarn_rewrites))
            {
                return Err(rollback_migration_failure(e, &mut migration_backup, json));
            }
            if !json {
                if overrides_plan.has_entries() {
                    let n = overrides_plan.to_apply.len();
                    install_ui::done_untrusted(&format!(
                        "Translated {n} `pnpm.overrides` entr{} -> `lpm.overrides`",
                        if n == 1 { "y" } else { "ies" },
                    ));
                }
                if patches_plan.has_entries() {
                    let n = patches_plan.to_apply.len();
                    let copied = patches_plan
                        .to_apply
                        .iter()
                        .filter(|t| !t.is_self_copy)
                        .count();
                    install_ui::done_untrusted(&format!(
                        "Translated {n} `pnpm.patchedDependencies` entr{} -> `lpm.patchedDependencies` \
                         ({copied} patch file{} copied)",
                        if n == 1 { "y" } else { "ies" },
                        if copied == 1 { "" } else { "s" },
                    ));
                }
                if peer_rules_plan.has_entries() {
                    let n = peer_rules_plan.ignore_missing_to_apply.len()
                        + peer_rules_plan.allow_any_to_apply.len()
                        + peer_rules_plan.allowed_versions_to_apply.len();
                    install_ui::done_untrusted(&format!(
                        "Translated {n} `pnpm.peerDependencyRules` entr{} -> `lpm.peerDependencyRules`",
                        if n == 1 { "y" } else { "ies" },
                    ));
                }
                if audit_config_plan.has_entries() {
                    let n = audit_config_plan.ids_to_apply.len();
                    install_ui::done_untrusted(&format!(
                        "Translated {n} `pnpm.auditConfig` entr{} -> `lpm.audit.ignore`",
                        if n == 1 { "y" } else { "ies" },
                    ));
                }
                if package_extensions_plan.has_entries() {
                    let n = package_extensions_plan.to_apply.len();
                    install_ui::done_untrusted(&format!(
                        "Translated {n} `pnpm.packageExtensions` entr{} -> `lpm.packageExtensions`",
                        if n == 1 { "y" } else { "ies" },
                    ));
                }
                if let Some(linker) = linker_plan.linker_to_apply {
                    if linker_plan.is_flat_source_default {
                        install_ui::done_untrusted(&format!(
                            "Kept flat node_modules layout from {} (`lpm.linker = \"{linker}\"`). Run `lpm tidy` to see undeclared imports before switching to `linked`.",
                            linker_plan.source_label.unwrap_or("source package manager"),
                        ));
                    } else {
                        install_ui::done_untrusted(&format!(
                            "Translated `nodeLinker` ({}) -> `lpm.linker = \"{linker}\"`",
                            linker_plan.source_label.unwrap_or("pnpm config"),
                        ));
                    }
                }
            }
        }

        if nested_workspaces_plan.has_entries()
            && let Err(e) = super::migrate_workspace::apply_nested_workspaces(
                &pkg_json_path,
                &nested_workspaces_plan,
            )
        {
            lpm_migrate::remove_migrate_pins(cwd);
            return Err(rollback_migration_failure(e, &mut migration_backup, json));
        }

        if bun_platform_plan.has_entries()
            && let Err(e) =
                super::migrate_workspace::apply_bun_platform_deps(&bun_platform_plan)
        {
            lpm_migrate::remove_migrate_pins(cwd);
            return Err(rollback_migration_failure(e, &mut migration_backup, json));
        }

        if turbo_plan.has_entries() {
            for write in &turbo_plan.files_to_write {
                if let Err(e) =
                    backup::write_output(cwd, &write.path, write.rendered_json.as_bytes())
                {
                    return Err(rollback_migration_failure(e, &mut migration_backup, json));
                }
            }
            if !json {
                let n = turbo_plan.task_count();
                let files = turbo_plan.files_to_write.len();
                install_ui::done_untrusted(&format!(
                    "Translated {n} `turbo.json` task{} -> {files} `lpm.json` file{}",
                    if n == 1 { "" } else { "s" },
                    if files == 1 { "" } else { "s" },
                ));
            }
        }

        let mut npmrc_warnings = Vec::new();
        if !no_npmrc {
            match configure_npmrc(cwd, json, &mut migration_backup) {
                Ok(Some(warning)) => npmrc_warnings.push(warning),
                Ok(None) => {}
                Err(e) => {
                    lpm_migrate::remove_migrate_pins(cwd);
                    return Err(rollback_migration_failure(e, &mut migration_backup, json));
                }
            }
        }

        // Ensure `.gitignore` ignores `.lpm/` so formatters like Prettier skip
        // LPM's machine-local state files. Always target `<cwd>/.gitignore`
        // (never mutating an unbacked-up parent repo `.gitignore` outside `cwd`)
        // and back it up first so `lpm migrate --rollback` restores its prior
        // state cleanly. Skip if an unanchored ancestor rule already covers
        // `<cwd>/.lpm/`. Failures here are non-fatal warnings.
        let abs_cwd = std::path::absolute(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        let gitignore_path = cwd.join(".gitignore");
        if !lpm_cli_install::install::project_lpm_covered_by_gitignore(&abs_cwd) {
            match migration_backup.backup_files(cwd, &[gitignore_path.as_path()]) {
                Ok(()) => match lpm_cli_install::install::ensure_gitignore_ignores_lpm(cwd) {
                    Ok(lpm_cli_install::install::GitignoreUpdateStatus::Created) => {
                        if !json {
                            install_ui::done_untrusted(&format!(
                                "Created {} to ignore .lpm/",
                                gitignore_path.display()
                            ));
                        }
                    }
                    Ok(lpm_cli_install::install::GitignoreUpdateStatus::Updated) => {
                        if !json {
                            install_ui::done_untrusted(&format!(
                                "Updated {} to ignore .lpm/",
                                gitignore_path.display()
                            ));
                        }
                    }
                    Ok(lpm_cli_install::install::GitignoreUpdateStatus::Unchanged) => {}
                    Ok(
                        lpm_cli_install::install::GitignoreUpdateStatus::SkippedSymlink
                        | lpm_cli_install::install::GitignoreUpdateStatus::SkippedUnsafe,
                    ) => {
                        if !json {
                            install_ui::warn_untrusted(&format!(
                                "skipped updating {} because it is a symlink, hardlink, or not a regular file; add `.lpm/` manually",
                                gitignore_path.display()
                            ));
                        }
                    }
                    Err(err) => {
                        if !json {
                            install_ui::warn_untrusted(&format!(
                                "could not update {} ({err}); add `.lpm/` manually",
                                gitignore_path.display()
                            ));
                        }
                    }
                },
                Err(err) => {
                    if !json {
                        install_ui::warn_untrusted(&format!(
                            "could not back up {} ({err}); add `.lpm/` to .gitignore manually",
                            gitignore_path.display()
                        ));
                    }
                }
            }
        }

        // Remove backed-up Yarn PnP files and Nx-blocking `pnpm-lock.yaml`
        // before running `lpm install` and verification so bundlers and Nx
        // immediately resolve from LPM's `node_modules`. Record and print
        // removal notices only after each removal actually succeeds.
        let mut post_action_warnings = Vec::new();
        for pnp_path in &pnp_files_to_remove {
            if let Err(e) = backup::remove_output(cwd, pnp_path) {
                lpm_migrate::remove_migrate_pins(cwd);
                return Err(rollback_migration_failure(e, &mut migration_backup, json));
            }
        }
        if !pnp_file_names.is_empty() {
            let joined = pnp_file_names.join(", ");
            let notice = format!(
                "backed up Yarn PnP file(s) ({joined}) to `.lpm/migrate-backup/` and removed them so bundlers like esbuild resolve packages from `node_modules` (run `lpm migrate --rollback` to restore them)"
            );
            if !json {
                install_ui::warn_untrusted(&notice);
            }
            post_action_warnings.push(notice);
        }
        if nx_remove_pnpm_lock {
            let remove_result = match restored_source_digest.as_ref() {
                Some((restored_path, expected_sha256)) if restored_path == &result.source.path => {
                    match backup::remove_output_if_sha256_matches(
                        cwd,
                        &result.source.path,
                        expected_sha256,
                    ) {
                        Ok(
                            backup::RemoveIfMatchesOutcome::Removed
                            | backup::RemoveIfMatchesOutcome::AlreadyAbsent,
                        ) => Ok(()),
                        Ok(backup::RemoveIfMatchesOutcome::DigestMismatch) => {
                            Err(LpmError::Migrate(format!(
                                "refusing to remove {} because it was modified concurrently during migration retry",
                                result.source.path.display()
                            )))
                        }
                        Err(e) => Err(e),
                    }
                }
                _ => backup::remove_output(cwd, &result.source.path),
            };
            if let Err(e) = remove_result {
                lpm_migrate::remove_migrate_pins(cwd);
                return Err(rollback_migration_failure(e, &mut migration_backup, json));
            }
            let notice = "moved `pnpm-lock.yaml` to `.lpm/migrate-backup/` because `nx.json` is present and Nx fails while `pnpm-lock.yaml` exists without `node_modules/.modules.yaml` (run `lpm migrate --rollback` to restore it)"
                .to_string();
            if !json {
                install_ui::warn_untrusted(&notice);
            }
            post_action_warnings.push(notice);
        }

        // All pre-install writes succeeded; hand off .lpm/migrate-pins.json so
        // install (or a user retry under --no-install) can consume it.
        migrate_pins_guard.armed = false;

        // Step N: Install (optional, default on)
        let mut locked_retention = None;
        let mut applied_linker_set = linker_plan
            .is_flat_source_default
            .then_some(linker_plan.linker_to_apply)
            .flatten();
        if !no_install {
            let pre_install_locked = read_locked_version_map(&lockfile_path);
            if !json {
                install_ui::phase_line(crate::install_ui::terminal_line!(
                    "Running {}…",
                    install_ui::yellow("lpm install")
                ));
            }
            let dedupe_options =
                update.then(super::install::DedupeInstallOptions::for_update);

            let is_ws_root = workspace.is_some();
            let run_migrate_install = |linker_override: Option<lpm_linker::LinkerMode>| {
                let dedupe_options = dedupe_options.clone();
                let firewall_bypass_report = std::sync::Arc::clone(&firewall_bypass_report);
                async move {
                    if is_ws_root {
                        super::install::run_recursive_workspace_install(
                            client,
                            cwd,
                            &[],
                            &[],
                            &[],
                            &[],
                            false,
                            super::install::RecursiveInstallOptions {
                                json_output: json,
                                emit_summary: false,
                                offline: false,
                                frozen_lockfile: super::install::FrozenLockfileMode::Never,
                                force: false,
                                allow_new: false,
                                strict_integrity: false,
                                no_engine_strict: false,
                                strict_peer_dependencies_override: None,
                                linker_override,
                                lpm_skills_preference:
                                    crate::lpm_skills_config::LpmSkillsPreference::Disabled,
                                no_security_summary: true,
                                auto_build: false,
                                script_policy_override: None,
                                advisor_override: None,
                                min_release_age_override: None,
                                min_release_age_exclude: Vec::new(),
                                resolution_mode_override: None,
                                drift_ignore_policy:
                                    crate::provenance_fetch::DriftIgnorePolicy::default(),
                                verify_policy:
                                    crate::provenance_fetch::resolve_verify_policy_no_cli(),
                                omit_policy: super::install::InstallOmitPolicy::default(),
                                strict_sandbox: false,
                                no_sandbox: false,
                                verbose: false,
                                audit_after_install: false,
                                timing: false,
                                workspace_concurrency: None,
                                firewall_bypass_report: Some(firewall_bypass_report),
                                skip_root_lifecycle: false,
                                dedupe_options,
                                before_cutoff_nanos: None,
                                respect_focus: false,
                                suppress_phantom_warning: true,
                            },
                        )
                        .await
                    } else {
                        super::install::run_with_options_with_lpm_root(
                            client,
                            cwd,
                            json,
                            false, // not offline — need to download tarballs
                            super::install::FrozenLockfileMode::Never,
                            false, // force
                            false, // allow_new
                            false, // strict_integrity
                            false, // no_engine_strict
                            None,  // strict_peer_dependencies_override
                            linker_override,
                            crate::lpm_skills_config::LpmSkillsPreference::Disabled,
                            true,  // no_security_summary — migration already showed warnings
                            false, // auto_build
                            None,  // target_set: migrate is single-project
                            None,  // direct_versions_out: migrate does not finalize placeholders
                            None,  // requested_add_count: migrate is not an add-path install
                            None,  // script_policy_override: `lpm migrate` does not expose policy flags
                            None,  // advisor_override: `lpm migrate` does not expose `--advisor`
                            None,  // min_release_age_override: `lpm migrate` uses the chain
                            &[],
                            crate::provenance_fetch::DriftIgnorePolicy::default(), // drift-ignore: `lpm migrate` enforces drift
                            crate::provenance_fetch::resolve_verify_policy_no_cli(), // verify-policy: `lpm migrate` honors env + config posture chain
                            crate::commands::install::InstallOmitPolicy::default(),
                            // `lpm migrate` does not surface its
                            // own sandbox-mode flags. The env / config / default
                            // chain inside `rebuild::run` still applies.
                            false, // strict_sandbox
                            false, // no_sandbox
                            false, // verbose: internal pipeline, no user-facing Done footer
                            false, // audit_after_install: internal pipeline never runs audit
                            false, // timing: migrate does not expose install's --timing flag
                            &[],
                            !json,
                            json,
                            Some(
                                super::install::InstallCallerContext::reporting_firewall_bypasses(
                                    firewall_bypass_report,
                                )
                                .with_dedupe_options(dedupe_options)
                                .with_suppress_phantom_warning(true),
                            ),
                            lpm_common::LpmRoot::from_env()?,
                        )
                        .await
                    }
                }
            };

            if workspace.is_none() {
                super::root_lifecycle::RootProjectLifecycle::load(cwd)?
                    .run_before_install(cwd, json)?;
            }

            let mut install_result = run_migrate_install(None).await;
            if let Err(err) = &install_result
                && linker_plan.is_flat_source_default
                && lpm_linker::v2::is_flat_hoist_layout_impossibility(err)
            {
                let fallback_linker = {
                    let mut candidate_pkg = lpm_workspace::read_package_json(&pkg_json_path)
                        .unwrap_or_else(|_| pkg.clone());
                    if let Some(lpm) = candidate_pkg.lpm.as_mut() {
                        lpm.linker = None;
                    }
                    let global_cfg = crate::commands::config::GlobalConfig::load();
                    let still_hoists = crate::linker_config::resolve_effective_linker(
                        None,
                        &candidate_pkg,
                        &global_cfg,
                        cwd,
                    )
                    .is_ok_and(|mode| mode == lpm_linker::LinkerMode::Hoisted);
                    still_hoists.then_some("linked")
                };
                let report_fallback_failure = |step: &str, step_err: LpmError| -> LpmError {
                    if !json {
                        install_ui::warn_untrusted(&format!(
                            "flat `hoisted` install failed ({err}) and fallback to `linked` failed while {step}. Run `lpm migrate --rollback` to undo the migration."
                        ));
                    }
                    step_err
                };
                update_auto_applied_lpm_linker(&pkg_json_path, fallback_linker)
                    .map_err(|e| report_fallback_failure("updating package.json", e))?;
                result.lockfile.write_all(&lockfile_path).map_err(|e| {
                    report_fallback_failure("rewriting lpm.lock", LpmError::Lockfile(e.to_string()))
                })?;
                lpm_migrate::write_migrate_pins(cwd, &result.direct_pins)
                    .map_err(|e| report_fallback_failure("rewriting migration pins", e))?;
                applied_linker_set = fallback_linker;
                linker_plan.linker_to_apply = fallback_linker;
                let fallback_notice = "flat `hoisted` layout could not represent this dependency graph; falling back to `linked` linker".to_string();
                if !json {
                    install_ui::warn_untrusted(&fallback_notice);
                }
                post_action_warnings.push(fallback_notice);
                install_result = run_migrate_install(Some(lpm_linker::LinkerMode::Linked))
                    .await
                    .map_err(|retry_err| {
                        report_fallback_failure("retrying install with `linked` linker", retry_err)
                    });
            }
            match install_result {
                Ok(completion) => {
                    if workspace.is_none() {
                        super::root_lifecycle::RootProjectLifecycle::load(cwd)?
                            .run_after_successful_install(cwd, json)?;
                    }
                    if let (Some(pre), Some(post)) = (
                        pre_install_locked.as_ref(),
                        read_locked_version_map(&lockfile_path).as_ref(),
                    ) {
                        locked_retention =
                            Some(super::install::compute_locked_version_retention(pre, post));
                    }
                    let refreshed_pkg = lpm_workspace::read_package_json(&pkg_json_path)
                        .unwrap_or_else(|_| pkg.clone());
                    let refreshed_workspace = if nested_workspaces_plan.has_entries() {
                        lpm_workspace::discover_workspace(cwd).ok().flatten()
                    } else {
                        None
                    };
                    let effective_workspace = refreshed_workspace.as_ref().or(workspace.as_ref());
                    let (phantom_dependencies, phantom_scan_warnings) = scan_post_migrate_phantoms(
                        cwd,
                        &refreshed_pkg,
                        effective_workspace,
                        &lockfile_path,
                    );
                    if !json {
                        for warning in &phantom_scan_warnings {
                            install_ui::warn_untrusted(warning);
                        }
                    }
                    post_action_warnings.extend(phantom_scan_warnings);
                    return Ok(AppliedMigration {
                        completion,
                        locked_retention,
                        linker_set: applied_linker_set,
                        npmrc_warnings,
                        post_action_warnings,
                        phantom_dependencies,
                    });
                }
                Err(e) => {
                    if !json {
                        eprintln!();
                        install_ui::warn_untrusted(&format!("Install failed: {e}"));
                        install_ui::detail_line(crate::install_ui::terminal_line!(
                            "  {} The lockfile was written. {} retries with the same checks, and {} undoes the migration.",
                            install_ui::dim("hint:"),
                            install_ui::yellow("lpm install"),
                            install_ui::yellow("lpm migrate --rollback")
                        ));
                    }
                    return Err(e);
                }
            }
        }

        Ok(AppliedMigration {
            completion: super::install::InstallCompletion::confirmed(),
            locked_retention,
            linker_set: applied_linker_set,
            npmrc_warnings,
            post_action_warnings,
            phantom_dependencies: Vec::new(),
        })
    }
    .await;
    if applied.is_ok() {
        migration_backup.supersede_removed_retry_sources_except(&result.source.path)?;
    }
    let sealed = migration_backup.seal();
    let AppliedMigration {
        completion,
        locked_retention,
        linker_set,
        npmrc_warnings,
        post_action_warnings,
        phantom_dependencies,
    } = applied?;
    sealed?;
    result.warnings.extend(post_action_warnings);

    let turbo_tasks_translated = turbo_plan.task_count();
    Ok(Some(MigrateInstallOutcome {
        result,
        migration_backup,
        registry_changes,
        completion,
        turbo_tasks_translated,
        turbo_warnings: turbo_plan.warnings,
        linker_warnings: linker_plan.warnings,
        linker_set,
        npmrc_warnings,
        locked_retention,
        pnp_files_removed: pnp_file_names,
        removed_source_lockfile: nx_remove_pnpm_lock.then(|| "pnpm-lock.yaml".to_string()),
        phantom_dependencies,
    }))
}

fn format_changed_version_detail(changed_names: &[String]) -> String {
    super::install::format_changed_version_detail(changed_names)
}

fn update_auto_applied_lpm_linker(
    pkg_path: &Path,
    replacement: Option<&str>,
) -> Result<(), LpmError> {
    let raw = lpm_common::read_text_file_capped(pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|e| {
        lpm_migrate::bounded_read_error(format_args!("package.json at {pkg_path:?} unreadable"), e)
    })?;
    let mut value: serde_json::Value =
        serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw))?;
    match replacement {
        Some(linker) => {
            let root_obj = value
                .as_object_mut()
                .ok_or_else(|| LpmError::Internal("package.json root must be an object".into()))?;
            let lpm_entry = root_obj
                .entry("lpm")
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            let lpm_obj = lpm_entry
                .as_object_mut()
                .ok_or_else(|| LpmError::Internal("package.json `lpm` must be an object".into()))?;
            lpm_obj.insert(
                "linker".to_string(),
                serde_json::Value::String(linker.to_string()),
            );
        }
        None => {
            let remove_entire_lpm = if let Some(lpm_obj) = value
                .get_mut("lpm")
                .and_then(serde_json::Value::as_object_mut)
            {
                lpm_obj.remove("linker");
                lpm_obj.is_empty()
            } else {
                return Ok(());
            };
            if remove_entire_lpm && let Some(root_obj) = value.as_object_mut() {
                root_obj.remove("lpm");
            }
        }
    }
    let rendered = lpm_common::json_edit::format_json_like_original(&raw, &value)
        .map_err(|e| LpmError::Internal(format!("failed to re-serialize package.json: {e}")))?;
    lpm_common::write_file_atomic(pkg_path, rendered.as_bytes()).map_err(LpmError::Io)?;
    Ok(())
}

#[cfg(test)]
fn remove_auto_applied_lpm_linker(pkg_path: &Path) -> Result<(), LpmError> {
    update_auto_applied_lpm_linker(pkg_path, None)
}

fn read_locked_version_map(
    lockfile_path: &Path,
) -> Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>> {
    let lockfile = lpm_lockfile::Lockfile::read_from_file(lockfile_path).ok()?;
    Some(super::install::locked_version_map_from_lockfile(&lockfile))
}

fn render_detected_source(result: &lpm_migrate::MigrateResult, dry_run: bool) {
    let lockfile = result
        .source
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lockfile");
    let source = crate::install_ui::terminal_line!(
        "{} v{} · {}",
        result.source.kind.to_string(),
        &result.source.version,
        install_ui::yellow(lockfile),
    );
    let source = if result.workspace_members > 0 {
        crate::install_ui::terminal_line!(
            "{} · {} workspace members",
            source,
            result.workspace_members
        )
    } else {
        source
    };

    render_migrate_detail("source:", source);
    let backups = if dry_run {
        "not written in dry-run"
    } else {
        ".lpm/migrate-backup/ kept for lpm migrate --rollback"
    };
    render_migrate_detail("backups:", backups);
}

fn render_written_file(path: &str) {
    render_migrate_detail("wrote:", path);
}

fn render_migrate_detail<T: install_ui::TerminalValue>(label: &'static str, value: T) {
    let label = format!("{label:<8}");
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim(&label),
        value,
    ));
}

const SYMLINK_NPMRC_SKIP_WARNING: &str = ".npmrc is a symlink; skipped modifying it — add `@lpm.dev:registry=https://lpm.dev/api/registry/` to its target file manually or pass `--no-npmrc`";

fn check_npmrc_has_lpm_registry(npmrc_path: &Path, content: &str) -> Result<bool, LpmError> {
    let mut warnings = Vec::new();
    let settings = lpm_common::parse_npmrc_ini_settings(
        lpm_common::strip_utf8_bom_str(content),
        &npmrc_path.display().to_string(),
        &mut warnings,
    );
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    let mut has_lpm_registry = false;
    for setting in settings {
        let key = lpm_common::interpolate_npmrc_env(&setting.key, &|name| std::env::var(name).ok())
            .map_err(|error| {
                LpmError::Migrate(format!(
                    "failed to expand npm config key in {}: {error}",
                    npmrc_path.display()
                ))
            })?;
        if key != "@lpm.dev:registry" {
            continue;
        }
        if setting.is_array {
            return Err(LpmError::Migrate(format!(
                "{} configures @lpm.dev:registry as an array; replace it with one scalar registry URL before migrating",
                npmrc_path.display()
            )));
        }
        let Some(raw_value) = setting.values.last() else {
            continue;
        };
        let value = lpm_common::interpolate_npmrc_env(raw_value.value.as_ref(), &|name| {
            std::env::var(name).ok()
        })
        .map_err(|error| {
            LpmError::Migrate(format!(
                "failed to expand @lpm.dev:registry in {}: {error}",
                npmrc_path.display()
            ))
        })?;
        if value.trim().is_empty() {
            continue;
        }
        let parsed = reqwest::Url::parse(value.trim()).map_err(|error| {
            LpmError::Migrate(format!(
                "{} has an invalid @lpm.dev:registry URL: {error}",
                npmrc_path.display()
            ))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(LpmError::Migrate(format!(
                "{} has an invalid @lpm.dev:registry URL; use an http:// or https:// URL with a host",
                npmrc_path.display()
            )));
        }
        has_lpm_registry = true;
    }
    Ok(has_lpm_registry)
}

fn inspect_symlink_npmrc_warning(cwd: &Path) -> Result<Option<String>, LpmError> {
    let npmrc_path = cwd.join(".npmrc");
    let Ok(meta) = std::fs::symlink_metadata(&npmrc_path) else {
        return Ok(None);
    };
    if !meta.file_type().is_symlink() {
        return Ok(None);
    }
    let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
        &npmrc_path,
        lpm_common::NPMRC_FILE_SIZE_CAP_BYTES,
    )
    .map_err(|error| lpm_migrate::bounded_read_error("failed to read symlinked .npmrc", error))?;
    if check_npmrc_has_lpm_registry(&npmrc_path, &content)? {
        Ok(None)
    } else {
        Ok(Some(SYMLINK_NPMRC_SKIP_WARNING.to_string()))
    }
}

/// Configure .npmrc with the LPM registry scope.
///
/// Matches `lpm install` when `.npmrc` is a symlink (reading through the link
/// to check whether `@lpm.dev:registry` is already configured), while refusing
/// to write through an external symlink or clobber the link.
fn configure_npmrc(
    cwd: &Path,
    json: bool,
    backup: &mut MigrationBackup,
) -> Result<Option<String>, LpmError> {
    let npmrc_path = cwd.join(".npmrc");

    match std::fs::symlink_metadata(&npmrc_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let (content, _) = lpm_common::read_text_regular_file_capped_with_metadata(
                &npmrc_path,
                lpm_common::NPMRC_FILE_SIZE_CAP_BYTES,
            )
            .map_err(|error| {
                lpm_migrate::bounded_read_error("failed to read symlinked .npmrc", error)
            })?;
            if check_npmrc_has_lpm_registry(&npmrc_path, &content)? {
                if !json {
                    install_ui::skipped(".npmrc already has @lpm.dev:registry scope");
                }
                return Ok(None);
            }
            if !json {
                install_ui::warn_untrusted(SYMLINK_NPMRC_SKIP_WARNING);
            }
            return Ok(Some(SYMLINK_NPMRC_SKIP_WARNING.to_string()));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to inspect .npmrc: {error}"),
            )));
        }
    }

    let existing = match lpm_common::read_text_file_capped_nofollow(
        &npmrc_path,
        lpm_common::NPMRC_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => Some(content),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => None,
        Err(error) => {
            return Err(lpm_migrate::bounded_read_error(
                "failed to read .npmrc",
                error,
            ));
        }
    };
    if let Some(content) = existing {
        if check_npmrc_has_lpm_registry(&npmrc_path, &content)? {
            if !json {
                install_ui::skipped(".npmrc already has @lpm.dev:registry scope");
            }
            return Ok(None);
        }

        if !json {
            install_ui::phase("Updating .npmrc");
        }

        backup.backup_files(cwd, &[npmrc_path.as_path()])?;

        let mut new_content = content;
        if !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        new_content.push_str("@lpm.dev:registry=https://lpm.dev/api/registry/\n");

        if let Err(e) = lpm_common::write_file_atomic_with_options(
            &npmrc_path,
            &new_content,
            lpm_common::AtomicWriteOptions::new()
                .owner_only()
                .sync_file(),
        ) {
            return Err(LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to write .npmrc: {e}"),
            )));
        }

        if !json {
            install_ui::done("Updated .npmrc");
        }
    } else {
        if !json {
            install_ui::phase("Configuring .npmrc");
        }

        backup.backup_files(cwd, &[npmrc_path.as_path()])?;

        let npmrc_content = "@lpm.dev:registry=https://lpm.dev/api/registry/\n";
        if let Err(e) = lpm_common::write_file_atomic_with_options(
            &npmrc_path,
            npmrc_content,
            lpm_common::AtomicWriteOptions::new()
                .owner_only()
                .sync_file(),
        ) {
            return Err(LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to write .npmrc: {e}"),
            )));
        }

        if !json {
            install_ui::done("Configured .npmrc");
        }
    }

    Ok(None)
}

/// Reports an `lpm.lock` failure under `context`: a filesystem failure as
/// `Io`, with the operating system's kind when a read failed, anything about
/// the lockfile's content as `Lockfile`.
pub(crate) fn lockfile_failure(
    context: impl std::fmt::Display,
    error: lpm_lockfile::LockfileError,
) -> LpmError {
    match error {
        read @ lpm_lockfile::LockfileError::Read { kind, .. } => {
            LpmError::Io(std::io::Error::new(kind, format!("{context}: {read}")))
        }
        lpm_lockfile::LockfileError::Io(detail) => {
            LpmError::Io(std::io::Error::other(format!("{context}: {detail}")))
        }
        not_found @ lpm_lockfile::LockfileError::NotFound(_) => LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{context}: {not_found}"),
        )),
        content => LpmError::Lockfile(format!("{context}: {content}")),
    }
}

fn ci_template_write_error(path: &Path, error: LpmError) -> LpmError {
    let context = format!("failed to write CI template {}", path.display());
    match error {
        LpmError::Io(error) => LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("{context}: {error}"),
        )),
        LpmError::ProjectFile(reason) => LpmError::ProjectFile(format!("{context}: {reason}")),
        other => other,
    }
}

fn rollback_migration_failure(
    error: LpmError,
    backup: &mut MigrationBackup,
    json: bool,
) -> LpmError {
    if !json {
        install_ui::failed_untrusted(&format!("Migration failed: {error}"));
    }
    match backup.rollback() {
        Ok(()) => {
            if !json {
                install_ui::done("Rolled back to original state.");
            }
            error
        }
        Err(rollback_err) => {
            if !json {
                install_ui::failed_untrusted(&format!("Rollback also failed: {rollback_err}"));
                install_ui::warn(
                    "Manual cleanup may be needed. The original files are in .lpm/migrate-backup/.",
                );
            }
            LpmError::Migrate(format!(
                "{error}; rollback also failed: {rollback_err}. Manual cleanup may be needed; original files are in .lpm/migrate-backup/."
            ))
        }
    }
}

/// Run build and test verification scripts from package.json.
///
/// Returns `Err` if any script fails — the migration lockfile is valid but the
/// project does not build/test cleanly, so the user should investigate before
/// committing. Use `--skip-verify` to bypass.
async fn run_verification(
    cwd: &Path,
    json: bool,
    session: Option<Arc<lpm_auth::SessionManager>>,
) -> Result<(), LpmError> {
    if !json {
        install_ui::phase("Verifying migration");
    }

    let pkg = lpm_workspace::read_package_json(&cwd.join("package.json")).map_err(|error| {
        LpmError::Workspace(format!("failed to read verification manifest: {error}"))
    })?;
    let has_build = pkg.scripts.contains_key("build");
    let has_test = pkg.scripts.contains_key("test");

    if !has_build && !has_test {
        if !json {
            install_ui::skipped("No build/test scripts in package.json");
        }
        return Ok(());
    }

    let mut failures: Vec<String> = Vec::new();

    // Resolve the managed runtime once for the whole verification pass — the
    // build and test scripts run back-to-back against the same project.
    let bin_hint = super::run::ensure_runtime(cwd).await?;

    // Run build if it exists
    if has_build {
        match super::run::run_with_reserved_stdout(
            cwd,
            "build",
            &[],
            None,
            false,
            &bin_hint,
            session.clone(),
            json,
        )
        .await
        {
            Ok(()) => {
                if !json {
                    install_ui::done("build script passed");
                }
            }
            Err(e) => {
                failures.push(format!("build: {e}"));
                if !json {
                    install_ui::failed("build script failed");
                }
            }
        }
    }

    // Run test if it exists
    if has_test {
        match super::run::run_with_reserved_stdout(
            cwd,
            "test",
            &[],
            None,
            false,
            &bin_hint,
            session,
            json,
        )
        .await
        {
            Ok(()) => {
                if !json {
                    install_ui::done("test script passed");
                }
            }
            Err(e) => {
                failures.push(format!("test: {e}"));
                if !json {
                    install_ui::failed("test script failed");
                }
            }
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        if !json {
            eprintln!();
            eprintln!();
            eprintln!(
                "  {} Verification failed. The lockfile is valid but your project has issues:",
                "error".red().bold()
            );
            for f in &failures {
                eprintln!("    {} {}", "-".dimmed(), f);
            }
            eprintln!();
            eprintln!("  Options:");
            eprintln!(
                "    {} Fix the issues and run {} again",
                "1.".dimmed(),
                "lpm migrate --force".bold()
            );
            eprintln!(
                "    {} Skip verification: {}",
                "2.".dimmed(),
                "lpm migrate --force --skip-verify".bold()
            );
            eprintln!(
                "    {} Undo the migration: {}",
                "3.".dimmed(),
                "lpm migrate --rollback".bold()
            );
            eprintln!();
        }
        Err(LpmError::Script(format!(
            "verification failed: {}",
            failures.join("; ")
        )))
    }
}

/// Generate a CI workflow template for the detected platform.
/// Returns `true` when a file was written.
fn generate_ci_template(
    cwd: &Path,
    json: bool,
    backup: &mut MigrationBackup,
) -> Result<bool, LpmError> {
    let platform = match lpm_migrate::ci::detect_ci_platform(cwd) {
        Some(p) => p,
        None => {
            if !json {
                eprintln!(
                    "  {} No CI platform detected (no .github/workflows, .gitlab-ci.yml, etc.)",
                    "info".blue().bold()
                );
            }
            return Ok(false);
        }
    };

    let template = lpm_migrate::ci::generate_template(platform);
    let output_path = lpm_migrate::ci::template_output_path(cwd, platform);

    backup.backup_files(cwd, &[output_path.as_path()])?;

    backup::write_output(cwd, &output_path, template.as_bytes())
        .map_err(|e| ci_template_write_error(&output_path, e))?;

    if !json {
        install_ui::done_untrusted(&format!(
            "Generated {platform} CI template: {}",
            output_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ci template"),
        ));
    }

    Ok(true)
}

fn run_rollback(cwd: &Path, force: bool, json: bool) -> Result<(), LpmError> {
    // A migration runs at the workspace root; an earlier CLI could also leave
    // a backup in a member, which a rollback run there uses.
    let root = if backup::has_backup(cwd) {
        cwd.to_path_buf()
    } else {
        lpm_workspace::discover_workspace(cwd)
            .map_err(|error| LpmError::Workspace(error.to_string()))?
            .map_or_else(|| cwd.to_path_buf(), |workspace| workspace.root)
    };
    if !json {
        eprintln!(
            "\n{}  {}",
            "lpm migrate --rollback".bold(),
            "Restoring the files the migration changed...".dimmed()
        );
    }

    let restored = backup::rollback_from_backups(&root, force)?.restored;
    lpm_migrate::remove_migrate_pins(&root);

    if json {
        let output = serde_json::json!({
            "success": true,
            "rollback": true,
            "restored_files": restored,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else if restored.is_empty() {
        eprintln!("  No migration backup found. Nothing to restore.");
    } else {
        eprintln!();
        for file in &restored {
            eprintln!("  {} Restored {}", "ok".green(), file);
        }
        eprintln!();
        eprintln!(
            "  {} {} files restored.",
            "done".green().bold(),
            restored.len()
        );
        eprintln!();
    }

    Ok(())
}

/// Render a structured `pnpm.auditConfig` translation-plan failure to stderr.
fn render_audit_config_plan_errors(
    plan: &super::migrate_audit_config::PnpmAuditConfigPlan,
    json: bool,
) {
    if json {
        let payload = serde_json::json!({
            "success": false,
            "error": "pnpm-audit-config-translation",
            "errors": plan.errors,
        });
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return;
    }

    eprintln!();
    install_ui::failed("Cannot translate `pnpm.auditConfig` to `lpm.audit.ignore`");
    for err in &plan.errors {
        install_ui::warn_untrusted(err);
    }
}

fn render_package_extensions_plan_errors(
    plan: &super::migrate_package_extensions::PnpmPackageExtensionsPlan,
    json: bool,
) {
    if json {
        let payload = serde_json::json!({
            "success": false,
            "error": "pnpm-package-extensions-translation",
            "errors": plan.errors,
        });
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return;
    }

    eprintln!();
    install_ui::failed("Cannot translate `pnpm.packageExtensions` to `lpm.packageExtensions`");
    for err in &plan.errors {
        install_ui::warn_untrusted(err);
    }
}

/// Render a structured `pnpm.overrides` translation-plan failure to
/// stderr. JSON mode prints a structured object; human mode groups by
/// category. Either way, the message ends with "No files were modified"
/// because we render this BEFORE any disk mutation.
fn render_overrides_plan_errors(plan: &super::migrate_overrides::PnpmOverridesPlan, json: bool) {
    if json {
        let payload = serde_json::json!({
            "success": false,
            "error": "pnpm-overrides-translation",
            "conflicts": plan.conflicts.iter().map(|c| serde_json::json!({
                "key": c.key,
                "pnpm_target": c.pnpm_target,
                "lpm_target": c.lpm_target,
            })).collect::<Vec<_>>(),
            "parse_errors": plan.parse_errors.iter().map(|e| serde_json::json!({
                "key": e.key,
                "target": e.target,
                "error": e.error,
            })).collect::<Vec<_>>(),
            "unsupported_shapes": plan.unsupported_shapes.iter().map(|s| serde_json::json!({
                "key": s.key,
                "got": s.got,
            })).collect::<Vec<_>>(),
        });
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return;
    }

    eprintln!();
    install_ui::failed("Cannot translate `pnpm.overrides` to `lpm.overrides`");

    if !plan.parse_errors.is_empty() {
        eprintln!();
        install_ui::detail("  parse errors (entries rejected by LPM's selector grammar):");
        for e in &plan.parse_errors {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {}: {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", e.key)),
                e.error,
            ));
        }
    }

    if !plan.unsupported_shapes.is_empty() {
        eprintln!();
        install_ui::detail("  unsupported value shapes (LPM only accepts string targets):");
        for s in &plan.unsupported_shapes {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {}: {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", s.key)),
                s.got,
            ));
        }
    }

    if !plan.conflicts.is_empty() {
        eprintln!();
        install_ui::detail(
            "  conflicts with existing `lpm.overrides` (same key, different target):",
        );
        for c in &plan.conflicts {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {} — pnpm has {}, lpm.overrides has {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", c.key)),
                install_ui::cyan(&format!("\"{}\"", c.pnpm_target)),
                install_ui::cyan(&format!("\"{}\"", c.lpm_target)),
            ));
        }
    }

    eprintln!();
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "  {} No files were modified. Resolve the issues above in `package.json` and re-run {}.",
        install_ui::dim("hint:"),
        install_ui::bold("lpm migrate")
    ));
}

fn apply_package_json_translations(
    pkg_path: &Path,
    overrides_plan: &super::migrate_overrides::PnpmOverridesPlan,
    patches_plan: &super::migrate_patches::PnpmPatchesPlan,
    peer_rules_plan: &super::migrate_peer_rules::PnpmPeerRulesPlan,
    audit_config_plan: &super::migrate_audit_config::PnpmAuditConfigPlan,
    package_extensions_plan: &super::migrate_package_extensions::PnpmPackageExtensionsPlan,
    linker_plan: &super::migrate_linker::PnpmLinkerPlan,
) -> Result<(), LpmError> {
    let raw = lpm_common::read_text_file_capped(pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|e| {
        lpm_migrate::bounded_read_error(format_args!("package.json at {pkg_path:?} unreadable"), e)
    })?;
    let mut value: serde_json::Value =
        serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw))?;
    let original_lpm = value.get("lpm").cloned();

    if overrides_plan.has_entries() {
        apply_overrides_into_value(&mut value, &overrides_plan.to_apply)?;
    }
    if patches_plan.has_entries() {
        apply_patches_into_value(&mut value, patches_plan)?;
    }
    if peer_rules_plan.has_entries() {
        apply_peer_rules_into_value(&mut value, peer_rules_plan)?;
    }
    if audit_config_plan.has_entries() {
        apply_audit_config_into_value(&mut value, audit_config_plan)?;
    }
    if package_extensions_plan.has_entries() {
        apply_package_extensions_into_value(&mut value, package_extensions_plan)?;
    }
    if let Some(linker) = linker_plan.linker_to_apply {
        let lpm_obj = value
            .as_object_mut()
            .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?
            .entry("lpm".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
            .as_object_mut()
            .ok_or_else(|| LpmError::Migrate("package.json `lpm` is not an object".into()))?;
        lpm_obj.insert(
            "linker".to_string(),
            serde_json::Value::String(linker.to_string()),
        );
    }

    let output = render_package_json_preserving_format(&raw, &value, |doc| {
        if let Some(lpm_val) = value.get("lpm") {
            match (
                original_lpm.as_ref().and_then(serde_json::Value::as_object),
                lpm_val.as_object(),
            ) {
                (Some(orig_obj), Some(new_obj)) => {
                    for (subkey, new_subval) in new_obj {
                        if orig_obj.get(subkey) != Some(new_subval) {
                            doc.set_value_at_path(&["lpm", subkey.as_str()], new_subval)?;
                        }
                    }
                }
                _ => {
                    doc.set_value_at_path(&["lpm"], lpm_val)?;
                }
            }
        }
        for rewrite in &patches_plan.yarn_rewrites {
            if value
                .get(rewrite.section)
                .and_then(|s| s.get(&rewrite.key))
                .is_some()
            {
                doc.set_string_at_path(
                    &[rewrite.section, rewrite.key.as_str()],
                    &rewrite.replacement_spec,
                )?;
            }
        }
        for t in &patches_plan.to_apply {
            if t.is_self_copy {
                continue;
            }
            if value
                .get("pnpm")
                .and_then(|p| p.get("patchedDependencies"))
                .and_then(|p| p.get(&t.pnpm_key))
                .and_then(serde_json::Value::as_str)
                .is_some()
            {
                doc.set_string_at_path(
                    &["pnpm", "patchedDependencies", t.pnpm_key.as_str()],
                    &t.dest_relative,
                )?;
            }
        }
        Ok(())
    })?;

    lpm_common::write_file_atomic(pkg_path, output.as_bytes()).map_err(LpmError::Io)
}

fn render_package_json_preserving_format<F>(
    raw: &str,
    fallback_value: &serde_json::Value,
    apply_surgical: F,
) -> Result<String, LpmError>
where
    F: FnOnce(
        &mut lpm_common::json_edit::JsonDocument,
    ) -> Result<(), lpm_common::json_edit::JsonEditError>,
{
    if let Ok(mut doc) = lpm_common::json_edit::JsonDocument::parse(raw)
        && apply_surgical(&mut doc).is_ok()
    {
        return Ok(doc.into_string());
    }
    lpm_common::json_edit::format_json_like_original(raw, fallback_value)
        .map_err(|e| LpmError::Internal(format!("failed to re-serialize package.json: {e}")))
}

fn apply_member_yarn_patch_rewrites(
    member_rewrites: &std::collections::BTreeMap<
        std::path::PathBuf,
        Vec<super::migrate_patches::YarnPatchRewrite>,
    >,
) -> Result<(), LpmError> {
    for (manifest_path, rewrites) in member_rewrites {
        if rewrites.is_empty() {
            continue;
        }
        let raw = lpm_common::read_text_file_capped(
            manifest_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .map_err(|e| {
            lpm_migrate::bounded_read_error(
                format_args!("package.json at {manifest_path:?} unreadable"),
                e,
            )
        })?;
        let mut value: serde_json::Value =
            serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw))?;
        for rewrite in rewrites {
            if let Some(section_obj) = value
                .as_object_mut()
                .and_then(|root| root.get_mut(rewrite.section))
                .and_then(|v| v.as_object_mut())
                && section_obj.contains_key(&rewrite.key)
            {
                section_obj.insert(
                    rewrite.key.clone(),
                    serde_json::Value::String(rewrite.replacement_spec.clone()),
                );
            }
        }
        let output = render_package_json_preserving_format(&raw, &value, |doc| {
            for rewrite in rewrites {
                if value
                    .get(rewrite.section)
                    .and_then(|s| s.get(&rewrite.key))
                    .is_some()
                {
                    doc.set_string_at_path(
                        &[rewrite.section, rewrite.key.as_str()],
                        &rewrite.replacement_spec,
                    )?;
                }
            }
            Ok(())
        })?;
        lpm_common::write_file_atomic(manifest_path, output.as_bytes()).map_err(LpmError::Io)?;
    }
    Ok(())
}

fn apply_audit_config_into_value(
    value: &mut serde_json::Value,
    plan: &super::migrate_audit_config::PnpmAuditConfigPlan,
) -> Result<(), LpmError> {
    let lpm_obj = value
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?
        .entry("lpm".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json `lpm` is not an object".into()))?;
    let audit_obj = lpm_obj
        .entry("audit".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json `lpm.audit` is not an object".into()))?;
    let ignore_arr = audit_obj
        .entry("ignore".to_string())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| {
            LpmError::Migrate("package.json `lpm.audit.ignore` is not an array".into())
        })?;
    for id in &plan.ids_to_apply {
        ignore_arr.push(serde_json::Value::String(id.clone()));
    }
    Ok(())
}

fn apply_package_extensions_into_value(
    value: &mut serde_json::Value,
    plan: &super::migrate_package_extensions::PnpmPackageExtensionsPlan,
) -> Result<(), LpmError> {
    let lpm_obj = value
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?
        .entry("lpm".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json `lpm` is not an object".into()))?;
    let ext_obj = lpm_obj
        .entry("packageExtensions".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            LpmError::Migrate("package.json `lpm.packageExtensions` is not an object".into())
        })?;
    for (selector, spec) in &plan.to_apply {
        let serialized = serde_json::to_value(spec).map_err(|e| {
            LpmError::Internal(format!(
                "failed to serialize packageExtensions entry `{selector}`: {e}"
            ))
        })?;
        ext_obj.insert(selector.clone(), serialized);
    }
    Ok(())
}

fn apply_overrides_into_value(
    value: &mut serde_json::Value,
    to_apply: &std::collections::HashMap<String, String>,
) -> Result<(), LpmError> {
    let lpm_section = value
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?
        .entry("lpm".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));

    let lpm_obj = lpm_section
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json `lpm` is not an object".into()))?;

    let overrides = lpm_obj
        .entry("overrides".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let overrides_obj = overrides
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json `lpm.overrides` is not an object".into()))?;

    for (key, target) in to_apply {
        overrides_obj.insert(key.clone(), serde_json::Value::String(target.clone()));
    }
    Ok(())
}

fn render_turbo_plan_errors(plan: &lpm_migrate::turbo::TurboMigrationPlan, json: bool) {
    if json {
        let payload = serde_json::json!({
            "success": false,
            "error": "turbo-json-translation",
            "errors": plan.errors,
        });
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            eprintln!("{text}");
        }
        return;
    }
    eprintln!();
    for err in &plan.errors {
        install_ui::failed_untrusted(err);
    }
}

/// Render a structured `pnpm.patchedDependencies` translation-plan
/// failure to stderr (or as a JSON object under `--json`). Mirrors the
/// shape of `render_overrides_plan_errors` so the error reporting feels
/// uniform between the two pnpm surfaces. Always ends with "No files
/// were modified" because we render this BEFORE any disk mutation.
fn render_patches_plan_errors(plan: &super::migrate_patches::PnpmPatchesPlan, json: bool) {
    if json {
        let payload = serde_json::json!({
            "success": false,
            "error": "pnpm-patches-translation",
            "conflicts": plan.conflicts.iter().map(|c| serde_json::json!({
                "key": c.key,
                "pnpm_dest": c.pnpm_dest,
                "lpm_path": c.lpm_path,
            })).collect::<Vec<_>>(),
            "parse_errors": plan.parse_errors.iter().map(|e| serde_json::json!({
                "key": e.key,
                "reason": e.reason,
            })).collect::<Vec<_>>(),
            "unsupported_shapes": plan.unsupported_shapes.iter().map(|s| serde_json::json!({
                "key": s.key,
                "got": s.got,
            })).collect::<Vec<_>>(),
            "path_violations": plan.path_violations.iter().map(|v| serde_json::json!({
                "key": v.key,
                "raw_value": v.raw_value,
                "kind": format!("{:?}", v.kind),
                "detail": v.detail,
            })).collect::<Vec<_>>(),
            "integrity_misses": plan.integrity_misses.iter().map(|m| serde_json::json!({
                "key": m.key,
                "name": m.name,
                "version": m.version,
                "reason": format!("{:?}", m.reason),
            })).collect::<Vec<_>>(),
        });
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return;
    }

    eprintln!();
    install_ui::failed("Cannot translate `pnpm.patchedDependencies` to `lpm.patchedDependencies`");

    if !plan.parse_errors.is_empty() {
        eprintln!();
        install_ui::detail("  parse errors (key isn't `name@version`-shaped):");
        for e in &plan.parse_errors {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {}: {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", e.key)),
                e.reason,
            ));
        }
    }

    if !plan.unsupported_shapes.is_empty() {
        eprintln!();
        install_ui::detail("  unsupported value shapes (LPM only accepts string paths):");
        for s in &plan.unsupported_shapes {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {}: {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", s.key)),
                s.got,
            ));
        }
    }

    if !plan.path_violations.is_empty() {
        eprintln!();
        install_ui::detail("  path validation failures:");
        for v in &plan.path_violations {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {} → {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", v.key)),
                v.detail,
            ));
        }
    }

    if !plan.integrity_misses.is_empty() {
        eprintln!();
        install_ui::detail(
            "  cannot bind to a tarball integrity hash (LPM patches require \
             `originalIntegrity`):",
        );
        for m in &plan.integrity_misses {
            let why = match m.reason {
                super::migrate_patches::IntegrityMissReason::NotInLockfile => {
                    "not present in the migrated lockfile"
                }
                super::migrate_patches::IntegrityMissReason::LockfileMissingIntegrity => {
                    "lockfile entry has no `integrity` field (workspace link or git dep?)"
                }
            };
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {} ({}@{}) — {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", m.key)),
                m.name,
                m.version,
                why,
            ));
        }
    }

    if !plan.conflicts.is_empty() {
        eprintln!();
        install_ui::detail(
            "  conflicts with existing `lpm.patchedDependencies` (same key, different path):",
        );
        for c in &plan.conflicts {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {} — pnpm would write {}, lpm.patchedDependencies has {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", c.key)),
                install_ui::cyan(&format!("\"{}\"", c.pnpm_dest)),
                install_ui::cyan(&format!("\"{}\"", c.lpm_path)),
            ));
        }
    }

    eprintln!();
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "  {} No files were modified. Resolve the issues above in `package.json` and re-run {}.",
        install_ui::dim("hint:"),
        install_ui::bold("lpm migrate")
    ));
}

/// Render a structured `pnpm.peerDependencyRules` translation-plan
/// failure to stderr (or as a JSON object under `--json`). Mirrors the
/// shape of `render_overrides_plan_errors` / `render_patches_plan_errors`
/// so the error reporting feels uniform across the three pnpm
/// surfaces. Always ends with "No files were modified" because we
/// render this BEFORE any disk mutation.
fn render_peer_rules_plan_errors(plan: &super::migrate_peer_rules::PnpmPeerRulesPlan, json: bool) {
    if json {
        let payload = serde_json::json!({
            "success": false,
            "error": "pnpm-peer-rules-translation",
            "allowed_versions_conflicts": plan
                .allowed_versions_conflicts
                .iter()
                .map(|c| serde_json::json!({
                    "name": c.name,
                    "pnpm_range": c.pnpm_range,
                    "lpm_range": c.lpm_range,
                }))
                .collect::<Vec<_>>(),
            "allowed_versions_parse_errors": plan
                .allowed_versions_parse_errors
                .iter()
                .map(|e| serde_json::json!({
                    "name": e.name,
                    "range": e.range,
                    "error": e.error,
                }))
                .collect::<Vec<_>>(),
            "unsupported_shapes": plan
                .unsupported_shapes
                .iter()
                .map(|s| serde_json::json!({
                    "field": s.field,
                    "got": s.got,
                }))
                .collect::<Vec<_>>(),
        });
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return;
    }

    eprintln!();
    install_ui::failed("Cannot translate `pnpm.peerDependencyRules` to `lpm.peerDependencyRules`");

    if !plan.allowed_versions_parse_errors.is_empty() {
        eprintln!();
        install_ui::detail("  parse errors in `allowedVersions`:");
        for e in &plan.allowed_versions_parse_errors {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {}: {} ({})",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", e.name)),
                install_ui::cyan(&format!("\"{}\"", e.range)),
                e.error,
            ));
        }
    }

    if !plan.unsupported_shapes.is_empty() {
        eprintln!();
        install_ui::detail("  unsupported value shapes:");
        for s in &plan.unsupported_shapes {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {}: got {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", s.field)),
                s.got,
            ));
        }
    }

    if !plan.allowed_versions_conflicts.is_empty() {
        eprintln!();
        install_ui::detail(
            "  conflicts with existing `lpm.peerDependencyRules.allowedVersions` \
             (same name, different range):",
        );
        for c in &plan.allowed_versions_conflicts {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {} {} — pnpm wants {}, lpm.peerDependencyRules has {}",
                install_ui::dim("-"),
                install_ui::bold(&format!("`{}`", c.name)),
                install_ui::cyan(&format!("\"{}\"", c.pnpm_range)),
                install_ui::cyan(&format!("\"{}\"", c.lpm_range)),
            ));
        }
    }

    eprintln!();
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "  {} No files were modified. Resolve the issues above in `package.json` and re-run {}.",
        install_ui::dim("hint:"),
        install_ui::bold("lpm migrate")
    ));
}

fn apply_peer_rules_into_value(
    value: &mut serde_json::Value,
    plan: &super::migrate_peer_rules::PnpmPeerRulesPlan,
) -> Result<(), LpmError> {
    let lpm_section = value
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?
        .entry("lpm".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));

    let lpm_obj = lpm_section
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json `lpm` is not an object".into()))?;

    let rules = lpm_obj
        .entry("peerDependencyRules".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let rules_obj = rules.as_object_mut().ok_or_else(|| {
        LpmError::Migrate("package.json `lpm.peerDependencyRules` is not an object".into())
    })?;

    if !plan.ignore_missing_to_apply.is_empty() {
        let arr = rules_obj
            .entry("ignoreMissing".to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| {
                LpmError::Migrate(
                    "package.json `lpm.peerDependencyRules.ignoreMissing` is not an array".into(),
                )
            })?;
        for name in &plan.ignore_missing_to_apply {
            arr.push(serde_json::Value::String(name.clone()));
        }
    }

    if !plan.allow_any_to_apply.is_empty() {
        let arr = rules_obj
            .entry("allowAny".to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| {
                LpmError::Migrate(
                    "package.json `lpm.peerDependencyRules.allowAny` is not an array".into(),
                )
            })?;
        for pattern in &plan.allow_any_to_apply {
            arr.push(serde_json::Value::String(pattern.clone()));
        }
    }

    if !plan.allowed_versions_to_apply.is_empty() {
        let map = rules_obj
            .entry("allowedVersions".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
            .as_object_mut()
            .ok_or_else(|| {
                LpmError::Migrate(
                    "package.json `lpm.peerDependencyRules.allowedVersions` is not an object"
                        .into(),
                )
            })?;
        for (name, range) in &plan.allowed_versions_to_apply {
            map.insert(name.clone(), serde_json::Value::String(range.clone()));
        }
    }

    Ok(())
}

fn copy_patch_files(
    project_dir: &Path,
    to_apply: &[super::migrate_patches::PatchTranslation],
) -> Result<(), LpmError> {
    for t in to_apply {
        if t.is_self_copy {
            continue;
        }

        let content = lpm_common::read_text_regular_file_capped_with_metadata(
            &t.src_absolute,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )?
        .0;
        backup::write_output(project_dir, &t.dest_absolute, content.as_bytes())?;
    }
    Ok(())
}

fn apply_patches_into_value(
    value: &mut serde_json::Value,
    patches_plan: &super::migrate_patches::PnpmPatchesPlan,
) -> Result<(), LpmError> {
    let to_apply = &patches_plan.to_apply;
    {
        let lpm_section = value
            .as_object_mut()
            .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?
            .entry("lpm".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));

        let lpm_obj = lpm_section
            .as_object_mut()
            .ok_or_else(|| LpmError::Migrate("package.json `lpm` is not an object".into()))?;

        if let Some(allow_unused) = patches_plan.allow_unused_patches {
            lpm_obj.insert(
                "allowUnusedPatches".to_string(),
                serde_json::Value::Bool(allow_unused),
            );
        }

        if !to_apply.is_empty() {
            let patches = lpm_obj
                .entry("patchedDependencies".to_string())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            let patches_obj = patches.as_object_mut().ok_or_else(|| {
                LpmError::Migrate("package.json `lpm.patchedDependencies` is not an object".into())
            })?;

            for t in to_apply {
                let entry = match &t.integrity {
                    Some(integrity) => serde_json::json!({
                        "path": t.dest_relative,
                        "originalIntegrity": integrity,
                    }),
                    None => serde_json::json!({
                        "path": t.dest_relative,
                    }),
                };
                patches_obj.insert(t.lpm_key.clone(), entry);
            }
        }
    }

    for rewrite in &patches_plan.yarn_rewrites {
        if let Some(section_obj) = value
            .as_object_mut()
            .and_then(|root| root.get_mut(rewrite.section))
            .and_then(|v| v.as_object_mut())
            && section_obj.contains_key(&rewrite.key)
        {
            section_obj.insert(
                rewrite.key.clone(),
                serde_json::Value::String(rewrite.replacement_spec.clone()),
            );
        }
    }

    if to_apply.iter().any(|t| !t.is_self_copy) {
        let pnpm_section = value
            .as_object_mut()
            .and_then(|root| root.get_mut("pnpm"))
            .and_then(|v| v.as_object_mut());
        if let Some(pnpm_obj) = pnpm_section
            && let Some(pnpm_patches) = pnpm_obj
                .get_mut("patchedDependencies")
                .and_then(|v| v.as_object_mut())
        {
            for t in to_apply {
                if t.is_self_copy {
                    continue;
                }
                if let Some(entry) = pnpm_patches.get_mut(&t.pnpm_key)
                    && entry.is_string()
                {
                    *entry = serde_json::Value::String(t.dest_relative.clone());
                }
            }
        }
    }

    Ok(())
}

fn record_migrated_patch_records(
    project_dir: &Path,
    lockfile: &mut lpm_lockfile::Lockfile,
    to_apply: &[super::migrate_patches::PatchTranslation],
) -> Result<(), LpmError> {
    if to_apply.is_empty() {
        return Ok(());
    }

    for t in to_apply {
        lockfile.patches.insert(
            t.lpm_key.clone(),
            LockfilePatch {
                path: t.dest_relative.clone(),
                sha256: patch_state::patch_file_sha256(project_dir, &t.dest_relative)?,
                original_integrity: t.integrity.clone(),
                applied: t.applied.clone(),
            },
        );
    }
    Ok(())
}

/// A migrated package whose lockfile names a registry that LPM wouldn't
/// fetch it from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegistryChange {
    name: String,
    version: String,
    /// Where the lockfile says the package came from, without credentials.
    from: String,
    /// The registry LPM fetches the package from instead.
    to: String,
}

/// Each package the source package manager took from a custom registry
/// that `route_table` wouldn't fetch it from. A package from npm's or LPM's
/// registry may go wherever the user's own `.npmrc` sends it; a package
/// from a private registry must come from that registry again, or a
/// same-named public package would take its place.
fn registry_changes(
    packages: &[lpm_migrate::CustomRegistryPackage],
    route_table: &lpm_registry::RouteTable,
    client: &RegistryClient,
) -> Vec<RegistryChange> {
    packages
        .iter()
        .filter(|package| !route_table.fetches_package_from(&package.name, &package.tarball_url))
        .map(|package| RegistryChange {
            name: package.name.clone(),
            version: package.version.clone(),
            from: package.shown_as.clone(),
            to: match route_table.route_for_package(&package.name) {
                lpm_registry::UpstreamRoute::LpmWorker => client.base_url().to_owned(),
                lpm_registry::UpstreamRoute::NpmDirect => client.npm_registry_url().to_owned(),
                lpm_registry::UpstreamRoute::Custom { target, .. } => {
                    shown_registry(&target.base_url)
                }
            },
        })
        .collect()
}

/// A configured registry by its origin alone. Its path can hold a value
/// `.npmrc` expanded from an environment variable, such as a token.
fn shown_registry(base_url: &str) -> String {
    let Ok(url) = reqwest::Url::parse(base_url) else {
        return "the registry .npmrc names".to_owned();
    };
    let origin = url.origin().ascii_serialization();
    if url.path().trim_matches('/').is_empty() {
        origin
    } else {
        format!("{origin}/…")
    }
}

/// Packages a refusal or warning names before summarizing the rest.
const REGISTRY_CHANGES_SHOWN: usize = 10;

fn registry_change_refusal(changes: &[RegistryChange]) -> LpmError {
    use std::fmt::Write as _;
    let mut message = format!(
        "{} package{} came from a registry that LPM wouldn't fetch {} from, so a package \
         with the same name from another registry could take {} place:",
        changes.len(),
        if changes.len() == 1 { "" } else { "s" },
        if changes.len() == 1 { "it" } else { "them" },
        if changes.len() == 1 { "its" } else { "their" },
    );
    for change in changes.iter().take(REGISTRY_CHANGES_SHOWN) {
        let _ = write!(
            message,
            "\n  {}@{} from {}, which LPM would fetch from {}",
            lpm_common::sanitize_terminal_inline(&change.name),
            lpm_common::sanitize_terminal_inline(&change.version),
            lpm_common::sanitize_terminal_inline(&change.from),
            lpm_common::sanitize_terminal_inline(&change.to),
        );
    }
    if changes.len() > REGISTRY_CHANGES_SHOWN {
        let _ = write!(
            message,
            "\n  and {} more",
            changes.len() - REGISTRY_CHANGES_SHOWN
        );
    }
    message.push_str(
        "\nAdd the registry to .npmrc (`registry=<url>`, or `@scope:registry=<url>` for a \
         scope) and run the migration again, or pass --allow-registry-change to fetch these \
         packages from the registries LPM routes them to. No files were modified.",
    );
    LpmError::Migrate(message)
}

fn render_registry_changes(changes: &[RegistryChange]) {
    eprintln!();
    install_ui::warn_untrusted(&format!(
        "{} package{} will come from the registry LPM routes {} to instead of the one the \
         lockfile names (--allow-registry-change)",
        changes.len(),
        if changes.len() == 1 { "" } else { "s" },
        if changes.len() == 1 { "it" } else { "them" },
    ));
    for change in changes.iter().take(REGISTRY_CHANGES_SHOWN) {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {}@{} from {} {}",
            install_ui::dim("-"),
            lpm_common::sanitize_terminal_inline(&change.name),
            lpm_common::sanitize_terminal_inline(&change.version),
            lpm_common::sanitize_terminal_inline(&change.to),
            install_ui::dim(&format!(
                "was {}",
                lpm_common::sanitize_terminal_inline(&change.from)
            ))
        ));
    }
    if changes.len() > REGISTRY_CHANGES_SHOWN {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} and {} more",
            install_ui::dim("-"),
            changes.len() - REGISTRY_CHANGES_SHOWN
        ));
    }
}

fn registry_changes_json(changes: &[RegistryChange]) -> serde_json::Value {
    changes
        .iter()
        .map(|change| {
            serde_json::json!({
                "name": change.name,
                "version": change.version,
                "from": change.from,
                "to": change.to,
            })
        })
        .collect()
}

const YARN_PNP_FILES: &[&str] = &[
    ".pnp.cjs",
    ".pnp.loader.mjs",
    ".pnp.js",
    ".pnp.mjs",
    ".pnp.data.json",
];

fn detect_yarn_pnp_files(
    cwd: &Path,
    source_kind: lpm_migrate::SourceKind,
) -> (Vec<std::path::PathBuf>, Vec<String>) {
    if source_kind != lpm_migrate::SourceKind::Yarn {
        return (Vec::new(), Vec::new());
    }
    let mut regular_files = Vec::new();
    let mut symlink_warnings = Vec::new();
    for name in YARN_PNP_FILES {
        let path = cwd.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            symlink_warnings.push(format!(
                "detected symlinked Yarn PnP file `{name}`; skipped removing it — remove it manually so bundlers resolve packages from `node_modules`"
            ));
        } else if meta.file_type().is_file() {
            regular_files.push(path);
        }
    }
    (regular_files, symlink_warnings)
}

fn collect_unmigrated_yarn_resolution_warnings(
    cwd: &Path,
    root_pkg: &lpm_workspace::PackageJson,
    workspace_root_pkg: Option<&lpm_workspace::PackageJson>,
    workspace: Option<&lpm_workspace::Workspace>,
    patches_plan: &super::migrate_patches::PnpmPatchesPlan,
) -> Vec<String> {
    let mut warnings = Vec::new();

    let rewritten_root_keys: std::collections::HashSet<&str> = patches_plan
        .yarn_rewrites
        .iter()
        .filter(|rewrite| rewrite.section == "resolutions")
        .map(|rewrite| rewrite.key.as_str())
        .collect();
    if !root_pkg.resolutions.is_empty() {
        let mut filtered_root = root_pkg.clone();
        filtered_root
            .resolutions
            .retain(|key, _| !rewritten_root_keys.contains(key.as_str()));
        warnings.extend(
            super::install::collect_unsupported_yarn_resolution_warnings_for_manifest(
                &filtered_root,
                workspace_root_pkg,
                workspace,
                cwd,
            ),
        );
    }

    if let Some(ws) = workspace {
        for member in &ws.members {
            if member.package.resolutions.is_empty() {
                continue;
            }
            let manifest_path = member.path.join("package.json");
            let rewritten_member_keys: std::collections::HashSet<&str> = patches_plan
                .member_yarn_rewrites
                .get(&manifest_path)
                .into_iter()
                .flatten()
                .filter(|rewrite| rewrite.section == "resolutions")
                .map(|rewrite| rewrite.key.as_str())
                .collect();
            let mut filtered_member = member.package.clone();
            filtered_member
                .resolutions
                .retain(|key, _| !rewritten_member_keys.contains(key.as_str()));
            for warning in super::install::collect_unsupported_yarn_resolution_warnings_for_manifest(
                &filtered_member,
                Some(&ws.root_package),
                Some(ws),
                &member.path,
            ) {
                if !warnings.contains(&warning) {
                    warnings.push(warning);
                }
            }
        }
    }

    warnings
}

fn collect_manifest_entrypoints_from_disk(pkg_dir: &Path) -> Vec<String> {
    fn collect_json_entrypoints(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(path) => {
                out.push(path.strip_prefix("./").unwrap_or(path).to_owned());
            }
            serde_json::Value::Object(entries) => {
                for entry in entries.values() {
                    collect_json_entrypoints(entry, out);
                }
            }
            serde_json::Value::Array(entries) => {
                for entry in entries {
                    collect_json_entrypoints(entry, out);
                }
            }
            _ => {}
        }
    }

    let mut entrypoints = Vec::new();
    if let Ok(raw) = lpm_common::read_text_file_capped(
        &pkg_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) && let Ok(manifest) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
    {
        for field in ["main", "module", "types", "typings", "exports", "bin"] {
            if let Some(value) = manifest.get(field) {
                collect_json_entrypoints(value, &mut entrypoints);
            }
        }
    }
    entrypoints
}

fn is_dev_recommended_import_path(project_dir: &Path, file_path: &Path) -> bool {
    let rel = file_path.strip_prefix(project_dir).unwrap_or(file_path);
    let mut components = rel.components().filter_map(|component| match component {
        std::path::Component::Normal(segment) => {
            Some(segment.to_string_lossy().to_ascii_lowercase())
        }
        _ => None,
    });
    if let Some(first) = components.next()
        && matches!(
            first.as_str(),
            "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "__mocks__"
                | "__fixtures__"
                | "e2e"
                | "cypress"
                | "playwright"
                | "build"
                | "dev"
                | "scripts"
                | "tools"
                | "bench"
                | "benchmark"
                | "benchmarks"
                | "examples"
                | "config"
        )
    {
        return true;
    }
    for segment in components {
        if matches!(segment.as_str(), "__tests__" | "__mocks__" | "__fixtures__") {
            return true;
        }
    }
    rel.file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .is_some_and(|name| {
            name.contains(".test.")
                || name.contains(".spec.")
                || name.contains(".e2e.")
                || name.contains(".stories.")
                || name.contains(".config.")
                || name.starts_with("setup-tests.")
                || name.starts_with("setuptests.")
                || name.starts_with("vitest.setup.")
                || name.starts_with("jest.setup.")
                || name.starts_with("test-utils.")
                || name.starts_with("testutils.")
        })
}

fn scan_post_migrate_phantoms(
    cwd: &Path,
    root_pkg: &lpm_workspace::PackageJson,
    workspace: Option<&lpm_workspace::Workspace>,
    lockfile_path: &Path,
) -> (Vec<MigratePhantomDependency>, Vec<String>) {
    let global_config = crate::commands::config::GlobalConfig::load_checked()
        .unwrap_or_else(|_| crate::commands::config::GlobalConfig::empty());
    let effective_linker =
        crate::linker_config::resolve_effective_linker(None, root_pkg, &global_config, cwd)
            .unwrap_or_default();
    if effective_linker == lpm_linker::LinkerMode::Hoisted {
        return (Vec::new(), Vec::new());
    }

    let mut installed_names: std::collections::HashSet<String> =
        if let Ok(lockfile) = lpm_lockfile::Lockfile::read_from_file(lockfile_path) {
            lockfile
                .packages
                .iter()
                .chain(lockfile.workspace_packages.values())
                .map(|pkg| pkg.name.clone())
                .collect()
        } else {
            std::collections::HashSet::new()
        };
    if let Some(ws) = workspace {
        for member in &ws.members {
            if let Some(name) = &member.package.name {
                installed_names.insert(name.clone());
            }
        }
    }

    let mut targets: Vec<(
        std::path::PathBuf,
        lpm_workspace::PackageJson,
        Option<String>,
    )> = vec![(cwd.to_path_buf(), root_pkg.clone(), None)];
    if let Some(ws) = workspace {
        for member in &ws.members {
            let member_pkg = lpm_workspace::read_package_json(&member.path.join("package.json"))
                .unwrap_or_else(|_| member.package.clone());
            let rel_member = member
                .path
                .strip_prefix(cwd)
                .unwrap_or(&member.path)
                .to_string_lossy()
                .replace('\\', "/");
            let label = match member_pkg.name.as_deref() {
                Some(name) => format!("{name} ({rel_member})"),
                None => rel_member,
            };
            targets.push((member.path.clone(), member_pkg, Some(label)));
        }
    }

    let mut findings = Vec::new();
    let mut scan_warnings = Vec::new();
    for (dir, pkg, member_label) in targets {
        if pkg.lpm.as_ref().and_then(|l| l.strict_deps.as_deref()) == Some("loose") {
            continue;
        }
        let target_linker =
            crate::linker_config::resolve_effective_linker(None, &pkg, &global_config, &dir)
                .unwrap_or(effective_linker);
        if target_linker == lpm_linker::LinkerMode::Hoisted {
            continue;
        }
        let entrypoints = collect_manifest_entrypoints_from_disk(&dir);
        let script_files =
            lpm_ast::extract_script_entrypoints(pkg.scripts.values().map(String::as_str));
        let unparsed = std::sync::Mutex::new(Vec::new());
        let imports = match lpm_ast::scan_dependency_imports_checked_with_script_files(
            &dir,
            None,
            &entrypoints,
            &script_files,
            Some(&unparsed),
        ) {
            Ok((imports, _)) => imports,
            Err(err) => {
                let scope = member_label.as_deref().unwrap_or("project");
                scan_warnings.push(format!(
                    "post-migration undeclared import scan skipped for {scope}: {err}"
                ));
                continue;
            }
        };
        let declared: std::collections::HashSet<&str> = pkg
            .dependencies
            .keys()
            .chain(pkg.dev_dependencies.keys())
            .chain(pkg.optional_dependencies.keys())
            .chain(pkg.peer_dependencies.keys())
            .map(String::as_str)
            .collect();
        let mut excluded: std::collections::HashSet<&str> = std::collections::HashSet::new();
        if let Some(self_name) = pkg.name.as_deref() {
            excluded.insert(self_name);
        }
        if pkg.engines.contains_key("vscode") {
            excluded.insert("vscode");
        }

        // Normalize imports with the same plugin-hint skipping and TypeScript
        // `/// <reference types="..." />` -> `@types/*` mapping used by `lpm tidy`,
        // and track all import sites per package so `dev_recommended` is true only
        // when every site is in a dev/test/build/scripts path.
        struct PackageSiteAggregate<'a> {
            first_file: &'a Path,
            first_line: usize,
            count: usize,
            all_dev: bool,
        }
        let mut per_pkg: std::collections::HashMap<String, PackageSiteAggregate<'_>> =
            std::collections::HashMap::new();
        for import in &imports {
            if import.plugin_hint {
                continue;
            }
            if !import.type_reference
                && lpm_common::node_builtins::is_runtime_builtin(&import.specifier)
            {
                continue;
            }
            let Some(raw_pkg) = import.package_name.as_deref() else {
                continue;
            };
            let resolved_pkg: std::borrow::Cow<'_, str> =
                if import.type_reference && !declared.contains(raw_pkg) {
                    match lpm_ast::definitely_typed_package_name(raw_pkg) {
                        Some(types_pkg) if declared.contains(types_pkg.as_str()) => {
                            std::borrow::Cow::Owned(types_pkg)
                        }
                        Some(types_pkg)
                            if installed_names.contains(raw_pkg)
                                && !installed_names.contains(types_pkg.as_str()) =>
                        {
                            std::borrow::Cow::Borrowed(raw_pkg)
                        }
                        Some(types_pkg) => std::borrow::Cow::Owned(types_pkg),
                        None => std::borrow::Cow::Borrowed(raw_pkg),
                    }
                } else {
                    std::borrow::Cow::Borrowed(raw_pkg)
                };
            if declared.contains(resolved_pkg.as_ref()) || excluded.contains(resolved_pkg.as_ref())
            {
                continue;
            }
            let is_dev_site = import.type_reference
                || resolved_pkg.starts_with("@types/")
                || is_dev_recommended_import_path(&dir, import.file.as_ref());
            per_pkg
                .entry(resolved_pkg.into_owned())
                .and_modify(|agg| {
                    agg.count += 1;
                    agg.all_dev &= is_dev_site;
                })
                .or_insert(PackageSiteAggregate {
                    first_file: import.file.as_ref(),
                    first_line: import.line,
                    count: 1,
                    all_dev: is_dev_site,
                });
        }

        let mut target_rows: Vec<(usize, MigratePhantomDependency)> = Vec::new();
        let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (pkg_name, agg) in per_pkg {
            seen_names.insert(pkg_name.clone());
            let rel_file = agg
                .first_file
                .strip_prefix(&dir)
                .unwrap_or(agg.first_file)
                .to_string_lossy()
                .replace('\\', "/");
            let available_via = installed_names
                .contains(&pkg_name)
                .then(|| "available as a transitive dependency".to_string());
            target_rows.push((
                agg.count,
                MigratePhantomDependency {
                    package: pkg_name,
                    file: rel_file,
                    line: agg.first_line,
                    dev_recommended: agg.all_dev,
                    available_via,
                    member: member_label.clone(),
                },
            ));
        }

        let mut declared_with_root = declared.clone();
        if member_label.is_some() {
            declared_with_root.extend(
                root_pkg
                    .dependencies
                    .keys()
                    .chain(root_pkg.dev_dependencies.keys())
                    .chain(root_pkg.optional_dependencies.keys())
                    .chain(root_pkg.peer_dependencies.keys())
                    .map(String::as_str),
            );
        }
        for extra in lpm_ast::detect_missing_transitive_types_phantoms(
            &dir,
            &imports,
            &declared_with_root,
            &excluded,
            &installed_names,
        )
        .into_iter()
        .chain(lpm_ast::detect_browser_polyfill_builtin_phantoms(
            &dir,
            &imports,
            &declared_with_root,
            &excluded,
            &installed_names,
        )) {
            if seen_names.insert(extra.package_name.clone()) {
                let rel_file = extra
                    .file
                    .strip_prefix(&dir)
                    .unwrap_or(&extra.file)
                    .to_string_lossy()
                    .replace('\\', "/");
                let dev_recommended = if extra.package_name.starts_with("@types/") {
                    true
                } else if extra.package_name == "buffer" {
                    let mut saw_site = false;
                    let mut all_dev = true;
                    for import in &imports {
                        if !import.plugin_hint
                            && !import.type_reference
                            && !import.type_only
                            && (import.specifier == "buffer" || import.specifier == "buffer/")
                            && !lpm_ast::is_non_browser_node_path(&dir, import.file.as_ref())
                        {
                            saw_site = true;
                            all_dev &= is_dev_recommended_import_path(&dir, import.file.as_ref());
                        }
                    }
                    if saw_site {
                        all_dev
                    } else {
                        is_dev_recommended_import_path(&dir, &extra.file)
                    }
                } else {
                    is_dev_recommended_import_path(&dir, &extra.file)
                };
                target_rows.push((
                    extra.import_count,
                    MigratePhantomDependency {
                        package: extra.package_name,
                        file: rel_file,
                        line: extra.line,
                        dev_recommended,
                        available_via: extra.available_via,
                        member: member_label.clone(),
                    },
                ));
            }
        }
        target_rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.package.cmp(&b.1.package)));
        findings.extend(target_rows.into_iter().map(|(_, finding)| finding));
    }

    (findings, scan_warnings)
}

const MIGRATE_PHANTOMS_SHOWN_CAP: usize = 20;

fn render_post_migrate_phantom_dependencies(phantoms: &[MigratePhantomDependency]) {
    eprintln!();
    install_ui::warn_untrusted(&format!(
        "{} phantom dependency import(s) detected:",
        phantoms.len()
    ));
    for phantom in phantoms.iter().take(MIGRATE_PHANTOMS_SHOWN_CAP) {
        let location = match &phantom.member {
            Some(member) => format!("{member}: {}:{}", phantom.file, phantom.line),
            None => format!("{}:{}", phantom.file, phantom.line),
        };
        eprintln!(
            "{}",
            crate::install_ui::terminal_line!(
                "    {} ({})",
                install_ui::bold(&phantom.package),
                install_ui::dim(&location),
            )
        );
        if let Some(via) = &phantom.available_via {
            eprintln!(
                "{}",
                crate::install_ui::terminal_line!("      {}", install_ui::dim(via))
            );
        }
        let fix_cmd = if phantom.dev_recommended {
            format!("lpm install -D {}", phantom.package)
        } else {
            format!("lpm install {}", phantom.package)
        };
        eprintln!(
            "{}",
            crate::install_ui::terminal_line!("      Fix: {}", install_ui::dim(&fix_cmd))
        );
    }
    if phantoms.len() > MIGRATE_PHANTOMS_SHOWN_CAP {
        eprintln!(
            "    ... and {} more",
            phantoms.len() - MIGRATE_PHANTOMS_SHOWN_CAP
        );
    }
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "  {} Run {} to inspect all undeclared imports, or use {} for flat node_modules.",
        install_ui::dim("hint:"),
        install_ui::yellow("lpm tidy"),
        install_ui::yellow("lpm install --linker=hoisted"),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfile_failure_reports_a_filesystem_failure_as_io_and_bad_content_as_lockfile() {
        let io = lockfile_failure(
            "failed to write lockfile",
            lpm_lockfile::LockfileError::Io("failed to write /app/lpm.lock: disk full".into()),
        );
        assert!(
            matches!(
                &io,
                LpmError::Io(error)
                    if error.to_string() == "failed to write lockfile: failed to write /app/lpm.lock: disk full"
            ),
            "{io:?}"
        );

        let read = lockfile_failure(
            "deploy: failed to read source lockfile",
            lpm_lockfile::LockfileError::Read {
                path: "/app/lpm.lock".into(),
                kind: std::io::ErrorKind::PermissionDenied,
                message: "failed to read file /app/lpm.lock: permission denied".into(),
            },
        );
        assert!(
            matches!(
                &read,
                LpmError::Io(error)
                    if error.kind() == std::io::ErrorKind::PermissionDenied
                        && error.to_string() == "deploy: failed to read source lockfile: IO error: failed to read file /app/lpm.lock: permission denied"
            ),
            "{read:?}"
        );

        let content = lockfile_failure(
            "failed to write lockfile",
            lpm_lockfile::LockfileError::Serialize("bad value".into()),
        );
        assert!(
            matches!(
                &content,
                LpmError::Lockfile(message)
                    if message == "failed to write lockfile: failed to serialize lockfile: bad value"
            ),
            "{content:?}"
        );
    }

    #[test]
    fn a_refused_ci_template_write_keeps_the_project_file_code_and_names_the_template() {
        let path = Path::new("/app/.github/workflows/ci.lpm.yml");

        let refusal = ci_template_write_error(
            path,
            LpmError::ProjectFile("migration requires a bounded regular file: ci.lpm.yml".into()),
        );

        assert!(
            matches!(
                &refusal,
                LpmError::ProjectFile(message)
                    if message == "failed to write CI template /app/.github/workflows/ci.lpm.yml: migration requires a bounded regular file: ci.lpm.yml"
            ),
            "{refusal:?}"
        );
    }

    #[test]
    fn apply_package_json_translations_preserves_tabs_crlf_bom_and_one_line_objects() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_path = dir.path().join("package.json");
        let original = "\u{FEFF}{\r\n\t\"name\": \"tabbed-demo\",\r\n\t\"scripts\": { \"build\": \"tsc\", \"test\": \"vitest\" },\r\n\t\"pnpm\": {\r\n\t\t\"overrides\": { \"minimist\": \"1.2.8\" }\r\n\t}\r\n}\r\n";
        std::fs::write(&pkg_path, original).unwrap();

        let mut overrides = super::super::migrate_overrides::PnpmOverridesPlan::default();
        overrides
            .to_apply
            .insert("minimist".to_string(), "1.2.8".to_string());
        let patches = super::super::migrate_patches::PnpmPatchesPlan::default();
        let peer_rules = super::super::migrate_peer_rules::PnpmPeerRulesPlan::default();
        let audit_config = super::super::migrate_audit_config::PnpmAuditConfigPlan::default();
        let pkg_exts =
            super::super::migrate_package_extensions::PnpmPackageExtensionsPlan::default();
        let linker = super::super::migrate_linker::PnpmLinkerPlan::default();

        apply_package_json_translations(
            &pkg_path,
            &overrides,
            &patches,
            &peer_rules,
            &audit_config,
            &pkg_exts,
            &linker,
        )
        .unwrap();

        let updated = std::fs::read_to_string(&pkg_path).unwrap();
        assert!(
            updated.starts_with('\u{FEFF}'),
            "UTF-8 BOM must be preserved"
        );
        assert!(
            updated.contains("\t\"scripts\": { \"build\": \"tsc\", \"test\": \"vitest\" },\r\n"),
            "untouched one-line objects must stay verbatim:\n{updated}"
        );
        assert!(
            updated.contains("\t\"lpm\": {\r\n\t\t\"overrides\": {\r\n\t\t\t\"minimist\": \"1.2.8\"\r\n\t\t}\r\n\t}\r\n"),
            "inserted lpm section must preserve tabs and CRLF:\n{updated}"
        );
        let stripped = lpm_common::strip_utf8_bom_str(&updated);
        assert!(
            !stripped.replace("\r\n", "").contains('\n'),
            "must not introduce bare LF line endings"
        );
    }

    #[cfg(unix)]
    #[test]
    fn configure_npmrc_reads_through_symlink_without_writing_or_clobbering_target() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("shared.npmrc");
        std::fs::write(&target, "registry=https://registry.npmjs.org/\n").unwrap();
        let npmrc_link = dir.path().join(".npmrc");
        std::os::unix::fs::symlink(&target, &npmrc_link).unwrap();

        let mut backup = MigrationBackup::for_project(dir.path()).unwrap();
        let warning = configure_npmrc(dir.path(), true, &mut backup)
            .unwrap()
            .expect("symlinked .npmrc without @lpm.dev:registry should warn and skip");
        assert!(warning.contains("symlink"), "warning: {warning}");
        assert!(
            std::fs::symlink_metadata(&npmrc_link)
                .unwrap()
                .file_type()
                .is_symlink(),
            ".npmrc must remain a symlink"
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "registry=https://registry.npmjs.org/\n",
            "symlink target must never be mutated"
        );

        // When target already has @lpm.dev:registry, skip cleanly without warning.
        std::fs::write(
            &target,
            "registry=https://registry.npmjs.org/\n@lpm.dev:registry=https://lpm.dev/api/registry/\n",
        )
        .unwrap();
        let no_warning = configure_npmrc(dir.path(), true, &mut backup).unwrap();
        assert!(
            no_warning.is_none(),
            "expected no warning when scope present"
        );

        // Broken symlink returns an error so migration rolls back cleanly.
        std::fs::remove_file(&target).unwrap();
        assert!(configure_npmrc(dir.path(), true, &mut backup).is_err());
    }

    #[test]
    fn detect_yarn_pnp_files_finds_regular_pnp_files_only_for_yarn() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".pnp.cjs"), "module.exports = {};\n").unwrap();
        std::fs::write(dir.path().join(".pnp.loader.mjs"), "export {};\n").unwrap();
        std::fs::write(dir.path().join(".pnp.data.json"), "{}\n").unwrap();

        let (npm_files, npm_warnings) =
            detect_yarn_pnp_files(dir.path(), lpm_migrate::SourceKind::Npm);
        assert!(npm_files.is_empty());
        assert!(npm_warnings.is_empty());

        let (yarn_files, yarn_warnings) =
            detect_yarn_pnp_files(dir.path(), lpm_migrate::SourceKind::Yarn);
        let names: Vec<String> = yarn_files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![".pnp.cjs", ".pnp.loader.mjs", ".pnp.data.json"]);
        assert!(yarn_warnings.is_empty());
    }

    #[test]
    fn scan_post_migrate_phantoms_discovers_src_test_and_script_build_imports_and_respects_hoisted()
    {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src/config")).unwrap();
        std::fs::create_dir_all(dir.path().join("dev")).unwrap();
        std::fs::create_dir_all(dir.path().join("test/fixtures")).unwrap();
        std::fs::create_dir_all(dir.path().join("build")).unwrap();
        std::fs::create_dir_all(dir.path().join("dist")).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
                "name": "phantom-demo",
                "version": "1.0.0",
                "scripts": { "build": "node build/b.mjs" },
                "dependencies": { "declared-pkg": "^1.0.0" },
                "devDependencies": { "@types/node": "^22.0.0", "@types/jest": "^29.0.0" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/index.js"),
            "/// <reference types=\"node\" />\n/// <reference types=\"jest\" />\n/// <reference types=\"vite/client\" />\n/// <reference types=\"mocha\" />\nimport 'declared-pkg';\nimport 'ee-first';\nimport 'shared-runtime-and-build';\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/config/db.js"),
            "import 'pg-runtime';\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("dev/helper.js"), "import 'dev-only-dep';\n").unwrap();
        std::fs::write(dir.path().join("test/t.js"), "import 'fresh';\n").unwrap();
        std::fs::write(dir.path().join("test/fixtures/bad.js"), "import { from ;;;").unwrap();
        std::fs::write(
            dir.path().join("build/b.mjs"),
            "import 'etag';\nimport 'shared-runtime-and-build';\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("build/unreferenced-sibling.mjs"),
            "import 'sibling-build-ignored';\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("dist/bundle.js"),
            "import 'ignored-dist';\n",
        )
        .unwrap();

        let pkg = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
        let lockfile_path = dir.path().join(LOCKFILE_NAME);
        let mut lockfile = lpm_lockfile::Lockfile::default();
        let vite_id = lpm_common::PackageInstanceId::derive(
            "vite",
            "6.0.0",
            "registry+https://registry.npmjs.org/",
            "vite",
        );
        lockfile.packages.push(lpm_lockfile::LockedPackage {
            name: "vite".to_string(),
            version: "6.0.0".to_string(),
            instance_id: Some(vite_id),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            "vite".to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(vite_id),
                package: "vite".to_string(),
                version: "6.0.0".to_string(),
                source: None,
            },
        );
        lockfile.write_to_file(&lockfile_path).unwrap();
        let (phantoms, warnings) =
            scan_post_migrate_phantoms(dir.path(), &pkg, None, &lockfile_path);
        assert!(warnings.is_empty(), "warnings: {warnings:?}");

        let by_pkg: std::collections::HashMap<&str, &MigratePhantomDependency> =
            phantoms.iter().map(|p| (p.package.as_str(), p)).collect();
        assert_eq!(by_pkg.len(), 8, "phantoms: {phantoms:?}");
        assert!(!by_pkg["ee-first"].dev_recommended);
        assert!(
            !by_pkg["pg-runtime"].dev_recommended,
            "src/config/db.js is runtime source, not a top-level config/ dev path"
        );
        assert!(
            !by_pkg["shared-runtime-and-build"].dev_recommended,
            "package imported by both build/b.mjs and src/index.js must not recommend -D"
        );
        assert!(
            by_pkg["dev-only-dep"].dev_recommended,
            "top-level dev/ helper should recommend -D"
        );
        assert!(
            by_pkg["@types/mocha"].dev_recommended,
            "@types/* packages should always recommend -D even when referenced from src/"
        );
        assert!(
            by_pkg.contains_key("vite") && !by_pkg.contains_key("@types/vite"),
            "vite/client type reference should resolve to installed `vite` instead of nonexistent `@types/vite`: {by_pkg:?}"
        );
        assert!(
            by_pkg["vite"].dev_recommended,
            "type-only /// <reference types=\"vite/client\" /> phantom should recommend -D even when mapped to `vite`"
        );
        assert!(by_pkg["fresh"].dev_recommended);
        assert!(by_pkg["etag"].dev_recommended);
        assert!(!by_pkg.contains_key("node"));
        assert!(!by_pkg.contains_key("jest"));
        assert!(!by_pkg.contains_key("sibling-build-ignored"));
        assert!(!by_pkg.contains_key("ignored-dist"));

        // Hoisted linker skips post-migrate phantom warnings.
        std::fs::write(
            dir.path().join("package.json"),
            r#"{
                "name": "phantom-demo",
                "version": "1.0.0",
                "scripts": { "build": "node build/b.mjs" },
                "lpm": { "linker": "hoisted" }
            }"#,
        )
        .unwrap();
        let hoisted_pkg =
            lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
        assert!(
            scan_post_migrate_phantoms(dir.path(), &hoisted_pkg, None, &lockfile_path)
                .0
                .is_empty()
        );
    }

    #[test]
    fn apply_package_json_translations_surgically_updates_only_changed_lpm_subkeys() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_path = dir.path().join("package.json");
        let original = "{\n\t\"name\": \"existing-lpm-subkeys\",\n\t\"lpm\": {\n\t\t\"strictDeps\": \"warn\",\n\t\t\"custom\": { \"keep\": true, \"inline\": 1 }\n\t},\n\t\"pnpm\": {\n\t\t\"overrides\": { \"minimist\": \"1.2.8\" }\n\t}\n}\n";
        std::fs::write(&pkg_path, original).unwrap();

        let mut overrides = super::super::migrate_overrides::PnpmOverridesPlan::default();
        overrides
            .to_apply
            .insert("minimist".to_string(), "1.2.8".to_string());
        apply_package_json_translations(
            &pkg_path,
            &overrides,
            &super::super::migrate_patches::PnpmPatchesPlan::default(),
            &super::super::migrate_peer_rules::PnpmPeerRulesPlan::default(),
            &super::super::migrate_audit_config::PnpmAuditConfigPlan::default(),
            &super::super::migrate_package_extensions::PnpmPackageExtensionsPlan::default(),
            &super::super::migrate_linker::PnpmLinkerPlan::default(),
        )
        .unwrap();

        let updated = std::fs::read_to_string(&pkg_path).unwrap();
        assert!(
            updated.contains("\t\t\"custom\": { \"keep\": true, \"inline\": 1 },"),
            "untouched compact setting inside existing `lpm` object must remain verbatim:\n{updated}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(parsed["lpm"]["overrides"]["minimist"], "1.2.8");
        assert_eq!(parsed["lpm"]["strictDeps"], "warn");
    }

    #[cfg(unix)]
    #[test]
    fn rollback_migration_failure_folds_rollback_error_into_returned_error_in_json_mode() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_path = dir.path().join("package.json");
        std::fs::write(&pkg_path, r#"{"name":"rollback-err","version":"1.0.0"}"#).unwrap();

        let mut backup = MigrationBackup::for_project(dir.path()).unwrap();
        backup
            .backup_files(dir.path(), &[pkg_path.as_path()])
            .unwrap();

        // Replace backed-up package.json with a symlink to make rollback fail safely.
        std::fs::remove_file(&pkg_path).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("target.json");
        std::fs::write(&outside_file, "{}").unwrap();
        std::os::unix::fs::symlink(&outside_file, &pkg_path).unwrap();

        let err = rollback_migration_failure(
            LpmError::Migrate("simulated write failure".into()),
            &mut backup,
            true,
        );
        let msg = err.to_string();
        assert!(
            msg.contains("simulated write failure")
                && msg.contains("rollback also failed")
                && msg.contains(".lpm/migrate-backup/"),
            "JSON error must fold rollback failure and recovery path, got: {msg}"
        );
    }

    #[test]
    fn remove_auto_applied_lpm_linker_preserves_bom_crlf_indentation_and_key_order() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_path = dir.path().join("package.json");
        let original = "\u{feff}{\r\n\t\"version\": \"1.0.0\",\r\n\t\"name\": \"app\",\r\n\t\"lpm\": {\r\n\t\t\"linker\": \"hoisted\"\r\n\t}\r\n}\r\n";
        std::fs::write(&pkg_path, original).unwrap();
        remove_auto_applied_lpm_linker(&pkg_path).unwrap();
        let after = std::fs::read_to_string(&pkg_path).unwrap();
        assert!(
            after.starts_with('\u{feff}'),
            "must preserve UTF-8 BOM: {after:?}"
        );
        assert!(
            after.contains("\r\n"),
            "must preserve CRLF line endings: {after:?}"
        );
        assert!(
            after.contains("\t\"version\""),
            "must preserve tab indentation: {after:?}"
        );
        assert!(
            after.find("\"version\"") < after.find("\"name\""),
            "must preserve key order: {after:?}"
        );
        assert!(
            !after.contains("\"lpm\""),
            "must drop empty lpm object: {after:?}"
        );
    }

    #[test]
    fn locked_version_retention_reports_only_newly_added_versions_for_multi_version_packages() {
        use std::collections::{BTreeMap, BTreeSet};
        let mut pre: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        pre.insert(
            "foo".into(),
            BTreeSet::from(["1.0.0".into(), "2.0.0".into()]),
        );
        pre.insert(
            "bar".into(),
            BTreeSet::from(["1.0.0".into(), "2.0.0".into()]),
        );
        let mut post: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        post.insert(
            "foo".into(),
            BTreeSet::from(["1.0.0".into(), "3.0.0".into()]),
        );
        post.insert("bar".into(), BTreeSet::from(["1.0.0".into()]));

        let (kept, changed, entries) =
            lpm_cli_install::install::compute_locked_version_retention(&pre, &post);
        assert_eq!(kept, 2);
        assert_eq!(changed, 2);
        assert_eq!(
            entries,
            vec![
                "bar 2.0.0 (removed)".to_string(),
                "foo 2.0.0 -> 3.0.0".to_string()
            ]
        );

        // Multiple removed and multiple added versions on the same package stay
        // grouped into a single entry (linear output, unambiguous when joined).
        let mut pre_multi: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        pre_multi.insert(
            "multi".into(),
            BTreeSet::from(["1.0.0".into(), "2.0.0".into()]),
        );
        let mut post_multi: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        post_multi.insert(
            "multi".into(),
            BTreeSet::from(["3.0.0".into(), "4.0.0".into()]),
        );
        let (kept_m, changed_m, entries_m) =
            lpm_cli_install::install::compute_locked_version_retention(&pre_multi, &post_multi);
        assert_eq!(kept_m, 0);
        assert_eq!(changed_m, 2);
        assert_eq!(
            entries_m,
            vec!["multi 1.0.0/2.0.0 -> 3.0.0/4.0.0".to_string()]
        );
    }

    #[test]
    fn update_auto_applied_lpm_linker_writes_linked_preserving_formatting() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_path = tmp.path().join("package.json");
        let original = "\u{feff}{\r\n    \"name\": \"rn-app\",\r\n    \"lpm\": {\r\n        \"linker\": \"hoisted\"\r\n    }\r\n}\r\n";
        std::fs::write(&pkg_path, original).unwrap();
        update_auto_applied_lpm_linker(&pkg_path, Some("linked")).unwrap();
        let after = std::fs::read_to_string(&pkg_path).unwrap();
        assert!(after.starts_with('\u{feff}'));
        assert!(after.contains("\r\n"));
        assert!(after.contains("\"linker\": \"linked\""));
    }

    #[test]
    fn flat_hoist_layout_impossibility_matches_all_planner_refusals() {
        for msg in [
            "flat hoisted linker: dependency nesting depth exceeded maximum (32)",
            "flat hoisted linker: total placement budget exceeded (50000)",
            "flat hoisted linker: root dependency \"foo\" cannot be soundly placed",
            "flat hoisted linker: dependency graph cannot be soundly represented",
            "flat hoisted linker: cannot place \"foo\" (foo@2.0.0)",
        ] {
            let err = LpmError::Store(msg.to_string());
            assert!(
                lpm_linker::v2::is_flat_hoist_layout_impossibility(&err),
                "expected impossibility match for: {msg}"
            );
        }
        // Direct root slot collisions (case-insensitive) cannot be resolved by `linked`.
        let root_collision = LpmError::Store(
            "flat hoisted linker: direct dependencies \"a\" and \"A\" collide".to_string(),
        );
        assert!(!lpm_linker::v2::is_flat_hoist_layout_impossibility(
            &root_collision
        ));
        let io_err = LpmError::Store("flat hoisted linker: failed to write manifest".to_string());
        assert!(!lpm_linker::v2::is_flat_hoist_layout_impossibility(&io_err));
    }
}
