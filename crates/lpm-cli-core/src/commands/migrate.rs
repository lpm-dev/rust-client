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
    let Some((
        result,
        mut migration_backup,
        registry_changes,
        completion,
        turbo_tasks_translated,
        turbo_warnings,
        locked_retention,
    )) = migrated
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

    // Summary
    if json {
        let mut output = serde_json::json!({
            "success": true,
            "source": format!("{}", result.source.kind),
            "source_version": result.source.version,
            "package_count": result.package_count,
            "integrity_count": result.integrity_count,
            "skipped_count": result.skipped.len(),
            "warning_count": result.warnings.len() + turbo_warnings.len() + pm_field_warnings.len(),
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
        if !pm_field_warnings.is_empty() {
            output["package_manager_warnings"] = serde_json::json!(pm_field_warnings);
        }
        if let Some((kept, changed)) = locked_retention {
            output["locked_versions_kept"] = serde_json::json!(kept);
            output["locked_versions_changed"] = serde_json::json!(changed);
        }
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        if let Some((kept, changed)) = locked_retention
            && (kept > 0 || changed > 0)
        {
            install_ui::done_untrusted(&format!(
                "Locked versions · {kept} kept, {changed} changed"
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
    json: bool,
    workspace_root: bool,
    prediscovered_workspace: Option<Option<lpm_workspace::Workspace>>,
    firewall_bypass_report: std::sync::Arc<super::install::FirewallBypassReport>,
}

async fn migrate_and_install(
    client: &RegistryClient,
    cwd: &Path,
    options: MigrationInstallOptions,
) -> Result<
    Option<(
        lpm_migrate::MigrateResult,
        MigrationBackup,
        Vec<RegistryChange>,
        super::install::InstallCompletion,
        usize,
        Vec<String>,
        Option<(usize, usize)>,
    )>,
    LpmError,
> {
    let MigrationInstallOptions {
        no_npmrc,
        no_install,
        dry_run,
        allow_registry_change,
        force,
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

    if !json {
        install_ui::phase("Detecting current package manager");
    }

    let workspace_member_count = workspace.as_ref().map_or(0, |ws| ws.members.len());
    let mut result =
        lpm_migrate::migrate_with_workspace_members(cwd, Some(workspace_member_count))?;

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
    let linker_plan = super::migrate_linker::build_plan(&pkg, cwd);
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
        if json {
            let mut output = serde_json::json!({
                "success": true,
                "dry_run": true,
                "source": format!("{}", result.source.kind),
                "source_version": result.source.version,
                "package_count": result.package_count,
                "integrity_count": result.integrity_count,
                "skipped_count": result.skipped.len(),
                "warning_count": result.warnings.len() + turbo_plan.warnings.len() + linker_plan.warnings.len(),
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
                output["pnpm_linker_to_translate"] = serde_json::json!(linker);
            }
            if !linker_plan.warnings.is_empty() {
                output["linker_warnings"] = serde_json::json!(linker_plan.warnings);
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
                eprintln!(
                    "  {} `nodeLinker` from {} would be translated to `lpm.linker = \"{linker}\"`",
                    "dry-run".cyan().bold(),
                    linker_plan.source_label.unwrap_or("pnpm config"),
                );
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
            eprintln!("  {} No files written.", "dry-run".cyan().bold());
        }
        return Ok(None);
    }

    let mut migration_backup = match migration_lock {
        Some(lock) => MigrationBackup::for_project_locked(cwd, lock)?,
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
    migration_backup.backup_files(cwd, &backup_paths)?;
    // Every exit that keeps the migration records what it wrote, so a later
    // `--rollback` can tell LPM's writes from the user's.
    let applied: Result<(super::install::InstallCompletion, Option<(usize, usize)>), LpmError> =
        async {
        // Copy patch files and record lockfile patch hashes before writing
        // lpm.lock once so patch migrations never write the lockfile twice.
        if patches_plan.has_entries()
            && let Err(e) = copy_patch_files(cwd, &patches_plan.to_apply).and_then(|_| {
                record_migrated_patch_records(cwd, &mut result.lockfile, &patches_plan.to_apply)
            })
        {
            render_migration_failure_with_rollback(&e, &mut migration_backup);
            return Err(e);
        }

        if let Err(e) = result.lockfile.write_all(&lockfile_path) {
            lpm_migrate::remove_migrate_pins(cwd);
            render_migration_failure_with_rollback(&e, &mut migration_backup);
            return Err(lockfile_failure("failed to write lockfile", e));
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
            render_migration_failure_with_rollback(&e, &mut migration_backup);
            return Err(e);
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
                render_migration_failure_with_rollback(&e, &mut migration_backup);
                return Err(e);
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
                    install_ui::done_untrusted(&format!(
                        "Translated `nodeLinker` ({}) -> `lpm.linker = \"{linker}\"`",
                        linker_plan.source_label.unwrap_or("pnpm config"),
                    ));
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
            render_migration_failure_with_rollback(&e, &mut migration_backup);
            return Err(e);
        }

        if bun_platform_plan.has_entries()
            && let Err(e) =
                super::migrate_workspace::apply_bun_platform_deps(&bun_platform_plan)
        {
            lpm_migrate::remove_migrate_pins(cwd);
            render_migration_failure_with_rollback(&e, &mut migration_backup);
            return Err(e);
        }

        if turbo_plan.has_entries() {
            for write in &turbo_plan.files_to_write {
                if let Err(e) =
                    backup::write_output(cwd, &write.path, write.rendered_json.as_bytes())
                {
                    render_migration_failure_with_rollback(&e, &mut migration_backup);
                    return Err(e);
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

        if !no_npmrc {
            configure_npmrc(cwd, json, &mut migration_backup)?;
        }
        // All pre-install writes succeeded; hand off .lpm/migrate-pins.json so
        // install (or a user retry under --no-install) can consume it.
        migrate_pins_guard.armed = false;

        // Step N: Install (optional, default on)
        let mut locked_retention = None;
        if !no_install {
            let pre_install_locked = read_locked_version_map(&lockfile_path);
            if !json {
                install_ui::phase_line(crate::install_ui::terminal_line!(
                    "Running {}…",
                    install_ui::yellow("lpm install")
                ));
            }

            let install_result = if workspace.is_some() {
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
                        linker_override: None,
                        lpm_skills_preference:
                            crate::lpm_skills_config::LpmSkillsPreference::Disabled,
                        no_security_summary: true,
                        auto_build: false,
                        script_policy_override: None,
                        advisor_override: None,
                        min_release_age_override: None,
                        min_release_age_exclude: Vec::new(),
                        resolution_mode_override: None,
                        drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
                        verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
                        omit_policy: super::install::InstallOmitPolicy::default(),
                        strict_sandbox: false,
                        no_sandbox: false,
                        verbose: false,
                        audit_after_install: false,
                        timing: false,
                        workspace_concurrency: None,
                        firewall_bypass_report: Some(std::sync::Arc::clone(
                            &firewall_bypass_report,
                        )),
                        skip_root_lifecycle: false,
                        dedupe_options: None,
                        before_cutoff_nanos: None,
                        respect_focus: false,
                    },
                )
                .await
            } else {
                super::root_lifecycle::RootProjectLifecycle::load(cwd)?
                    .run_before_install(cwd, json)?;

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
                    None,  // linker_override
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
                    Some(super::install::InstallCallerContext::reporting_firewall_bypasses(
                        std::sync::Arc::clone(&firewall_bypass_report),
                    )),
                    lpm_common::LpmRoot::from_env()?,
                )
                .await
            };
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
                        let mut kept = 0usize;
                        let mut changed = 0usize;
                        for (name, pre_versions) in pre {
                            for version in pre_versions {
                                if post
                                    .get(name)
                                    .is_some_and(|versions| versions.contains(version))
                                {
                                    kept += 1;
                                } else {
                                    changed += 1;
                                }
                            }
                        }
                        locked_retention = Some((kept, changed));
                    }
                    return Ok((completion, locked_retention));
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

        Ok((super::install::InstallCompletion::confirmed(), locked_retention))
    }
    .await;
    let sealed = migration_backup.seal();
    let (completion, locked_retention) = applied?;
    sealed?;

    let turbo_tasks_translated = turbo_plan.task_count();
    Ok(Some((
        result,
        migration_backup,
        registry_changes,
        completion,
        turbo_tasks_translated,
        turbo_plan.warnings,
        locked_retention,
    )))
}

fn read_locked_version_map(
    lockfile_path: &Path,
) -> Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>> {
    let lockfile = lpm_lockfile::Lockfile::read_from_file(lockfile_path).ok()?;
    let mut map: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for pkg in lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
    {
        map.entry(pkg.name.clone())
            .or_default()
            .insert(pkg.version.clone());
    }
    Some(map)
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

/// Configure .npmrc with the LPM registry scope.
fn configure_npmrc(cwd: &Path, json: bool, backup: &mut MigrationBackup) -> Result<(), LpmError> {
    let npmrc_path = cwd.join(".npmrc");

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
        let mut warnings = Vec::new();
        let settings = lpm_common::parse_npmrc_ini_settings(
            lpm_common::strip_utf8_bom_str(&content),
            &npmrc_path.display().to_string(),
            &mut warnings,
        );
        for warning in warnings {
            tracing::warn!("{warning}");
        }
        let mut has_lpm_registry = false;
        for setting in settings {
            let key =
                lpm_common::interpolate_npmrc_env(&setting.key, &|name| std::env::var(name).ok())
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
        if has_lpm_registry {
            if !json {
                install_ui::skipped(".npmrc already has @lpm.dev:registry scope");
            }
            return Ok(());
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
            install_ui::failed_untrusted(&format!("Failed to update .npmrc: {e}"));
            if let Err(re) = backup.rollback() {
                install_ui::failed_untrusted(&format!("Rollback also failed: {re}"));
            }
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
            install_ui::failed_untrusted(&format!("Failed to write .npmrc: {e}"));
            if let Err(re) = backup.rollback() {
                install_ui::failed_untrusted(&format!("Rollback also failed: {re}"));
            }
            return Err(LpmError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to write .npmrc: {e}"),
            )));
        }

        if !json {
            install_ui::done("Configured .npmrc");
        }
    }

    Ok(())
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

fn render_migration_failure_with_rollback(
    error: &impl std::fmt::Display,
    backup: &mut MigrationBackup,
) {
    install_ui::failed_untrusted(&format!("Migration failed: {error}"));
    match backup.rollback() {
        Ok(()) => install_ui::done("Rolled back to original state."),
        Err(rollback_err) => {
            install_ui::failed_untrusted(&format!("Rollback also failed: {rollback_err}"));
            install_ui::warn(
                "Manual cleanup may be needed. The original files are in .lpm/migrate-backup/.",
            );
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
                "lpm migrate --skip-verify".bold()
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

    let mut output = serde_json::to_string_pretty(&value)
        .map_err(|e| LpmError::Internal(format!("failed to re-serialize package.json: {e}")))?;
    if !output.ends_with('\n') {
        output.push('\n');
    }

    lpm_common::write_file_atomic(pkg_path, output.as_bytes()).map_err(LpmError::Io)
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
        let mut output = serde_json::to_string_pretty(&value)
            .map_err(|e| LpmError::Internal(format!("failed to re-serialize package.json: {e}")))?;
        if !output.ends_with('\n') {
            output.push('\n');
        }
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
}
