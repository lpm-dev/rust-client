//! Compiles resolved shadcn registry items into LPM's unified source-delivery
//! pipeline (multi-slot destination resolution, multi-prefix import rewriting,
//! namespace & sensitive-root guards, `.env.local` non-overwriting append,
//! dependency installation via `handle_dependencies`, `lpm-sources.json`
//! tracking, and dry-run / JSON output).

use super::resolver::ResolvedShadcnItem;
use super::schema::{RegistryItem, RegistryItemFile, RegistryItemType};
use crate::added_sources_state::{AddedSourceFile, AddedSourceFileAction, AddedSourceOrigin};
use crate::commands::add::conflict::{ConflictAction, handle_file_conflict};
use crate::commands::add::dependencies::{
    DependencyOwnership, PlannedDependency, handle_dependencies, preflight_no_manifest_with_deps,
};
use crate::commands::add::display::{
    ChangeCounts, files_word, print_add_file, print_add_project_structure,
};
use crate::commands::add::paths::{
    CreatedDirectoryRollback, portable_destination_identity, prepare_safe_dest_parent_tracked,
    sensitive_root_target_reason_with_workspace, validate_source_delivery_namespace,
};
use crate::commands::add::preview::{FileAction, PackagePreview};
use crate::commands::add::project::planned_target_root;
use crate::commands::add::slots::{
    ComponentsJson, DestinationSlot, ResolvedTsconfigPaths, resolve_slot_dir_with_tsconfig,
};
use crate::commands::add::{
    ProjectAddContext, display_install_path, exclusively_owned_dependencies,
    write_and_guard_source_state,
};
use crate::{install_ui, output};
use lpm_common::LpmError;
use lpm_registry::{RegistryClient, RouteTable};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// One planned file write compiled from a shadcn `RegistryItemFile`.
#[derive(Debug, Clone)]
pub(in crate::commands::add) struct PlannedShadcnFile {
    pub source_path: String,
    pub dest_path: PathBuf,
    pub display_rel: String,
    pub content: String,
}

/// Result of executing one resolved shadcn item.
pub(in crate::commands::add) struct ShadcnItemOutcome {
    pub completion: crate::commands::install::InstallCompletion,
    pub item_json: Option<serde_json::Value>,
    pub dry_run_preview: Option<PackagePreview>,
    pub warnings: Vec<String>,
    pub ran_dependency_install: bool,
}

/// Resolves all files declared by `item` into validated project destination
/// paths with rewritten imports.
pub(in crate::commands::add) fn plan_shadcn_files(
    project_dir: &Path,
    project_ctx: &ProjectAddContext,
    item: &RegistryItem,
    explicit_target_path: Option<&Path>,
    alias_override: Option<&str>,
) -> Result<(Vec<PlannedShadcnFile>, BTreeMap<String, PathBuf>), LpmError> {
    let prefix_map = build_import_prefix_map(
        project_ctx.components_json.as_ref(),
        project_ctx.tsconfig.as_ref(),
        item,
        alias_override,
    );
    let mut planned = Vec::with_capacity(item.files.len());
    let mut used_slots: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut seen_destinations: HashSet<String> = HashSet::new();

    for file in &item.files {
        let content = file.content.as_deref().ok_or_else(|| {
            LpmError::SourcePackage(format!(
                "shadcn item '{}' file '{}' has no inline content",
                lpm_common::sanitize_terminal_inline(&item.name),
                lpm_common::sanitize_terminal_inline(&file.path)
            ))
        })?;

        let (slot, slot_base_dir, rel_inside_slot) =
            resolve_file_destination(project_dir, project_ctx, item, file, explicit_target_path)?;

        let dest_path = slot_base_dir.join(&rel_inside_slot);
        validate_source_delivery_namespace(project_dir, &dest_path)?;
        let normalized_dest = dest_path;
        let display_rel = normalized_dest
            .strip_prefix(project_dir)
            .unwrap_or(&normalized_dest)
            .to_string_lossy()
            .replace('\\', "/");

        let dedup_key = portable_destination_identity(&normalized_dest);
        if !seen_destinations.insert(dedup_key) {
            return Err(LpmError::SourcePackage(format!(
                "shadcn item '{}' maps multiple files to '{}'",
                lpm_common::sanitize_terminal_inline(&item.name),
                lpm_common::sanitize_terminal_inline(&display_rel)
            )));
        }

        if let Ok(slot_rel) = slot_base_dir.strip_prefix(project_dir) {
            let slot_rel_buf = if slot_rel.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                slot_rel.to_path_buf()
            };
            used_slots
                .entry(slot.as_str().to_string())
                .or_insert(slot_rel_buf);
        }

        let rewritten = if is_js_ts_path(&normalized_dest) && !prefix_map.is_empty() {
            crate::import_rewriter::rewrite_imports_with_prefix_map(content, &prefix_map)
                .unwrap_or_else(|| content.to_string())
        } else {
            content.to_string()
        };

        planned.push(PlannedShadcnFile {
            source_path: file.path.clone(),
            dest_path: normalized_dest,
            display_rel,
            content: rewritten,
        });
    }

    Ok((planned, used_slots))
}

/// Parses `dependencies` and `devDependencies` from a shadcn `RegistryItem`
/// into LPM's `PlannedDependency` list (deduplicating runtime over dev).
pub(in crate::commands::add) fn collect_shadcn_dependencies(
    item: &RegistryItem,
) -> Result<Vec<PlannedDependency>, LpmError> {
    let mut deps: Vec<PlannedDependency> = Vec::new();
    let mut index_by_name: HashMap<String, usize> = HashMap::new();
    let mut push = |raw: &str, kind: lpm_source_config::DependencyKind| -> Result<(), LpmError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let (name, intent) = crate::save_spec::parse_save_intent(trimmed)
            .map_err(|error| error.into_error(LpmError::SourcePackage))?;
        if matches!(intent, crate::save_spec::UserSaveIntent::Workspace(_)) {
            return Err(LpmError::SourcePackage(format!(
                "shadcn item '{}' dependency '{}' cannot use workspace: protocol",
                lpm_common::sanitize_terminal_inline(&item.name),
                lpm_common::sanitize_terminal_inline(trimmed)
            )));
        }
        match index_by_name.get(&name) {
            Some(&index) => {
                if kind == lpm_source_config::DependencyKind::Runtime {
                    deps[index].kind = kind;
                }
            }
            None => {
                index_by_name.insert(name.clone(), deps.len());
                deps.push(PlannedDependency { name, intent, kind });
            }
        }
        Ok(())
    };

    for dep in &item.dependencies {
        push(dep, lpm_source_config::DependencyKind::Runtime)?;
    }
    for dep in &item.dev_dependencies {
        push(dep, lpm_source_config::DependencyKind::Development)?;
    }
    Ok(deps)
}

/// Delivers (or dry-runs) a single resolved shadcn item through LPM's
/// transactional source-delivery pipeline.
#[expect(
    clippy::too_many_arguments,
    reason = "shadcn delivery shares explicit registry, project, transaction, and CLI context"
)]
pub(in crate::commands::add) async fn deliver_resolved_shadcn_item(
    client: &RegistryClient,
    route_table: &RouteTable,
    project_dir: &Path,
    project_ctx: &ProjectAddContext,
    resolved: &ResolvedShadcnItem,
    explicit_target_path: Option<&Path>,
    alias_override: Option<&str>,
    yes: bool,
    json_output: bool,
    force: bool,
    dry_run: bool,
    no_install_deps: bool,
    skills: crate::lpm_skills_config::LpmSkillsPreference,
    no_engine_strict: bool,
    collect_item_json: bool,
    emit_human_summary: bool,
    firewall_bypass_report: &std::sync::Arc<crate::commands::install::FirewallBypassReport>,
) -> Result<ShadcnItemOutcome, LpmError> {
    let add_started = std::time::Instant::now();
    let (planned_files, used_slots) = plan_shadcn_files(
        project_dir,
        project_ctx,
        &resolved.item,
        explicit_target_path,
        alias_override,
    )?;
    let planned_deps = collect_shadcn_dependencies(&resolved.item)?;
    let mut warnings = Vec::new();
    if let Some(style_warning) = resolved.item.manual_style_warning() {
        if !json_output {
            if let Some((headline, body)) = style_warning.split_once('\n') {
                output::warn(headline);
                for line in body.lines() {
                    install_ui::detail_line(crate::install_ui::terminal_line!(
                        "    {}",
                        install_ui::dim(line)
                    ));
                }
            } else {
                output::warn(&style_warning);
            }
        }
        warnings.push(style_warning);
    }

    if !planned_deps.is_empty() {
        preflight_no_manifest_with_deps(project_dir, no_install_deps, planned_deps.len())?;
    }

    let (mut added_sources_state, added_sources_state_snapshot) =
        crate::added_sources_state::load_state_with_snapshot(project_dir)?;
    let previous_record = added_sources_state.package(&resolved.key).cloned();

    // Enforce sensitive root-file protection before touching disk.
    for file in &planned_files {
        if let Some(reason) = sensitive_root_target_reason_with_workspace(
            project_dir,
            project_ctx.workspace_matcher.as_ref(),
            &file.dest_path,
        ) {
            let manifest_path =
                crate::added_sources_state::manifest_path_for_file(project_dir, &file.dest_path);
            let unchanged_owned = previous_record
                .as_ref()
                .and_then(|record| record.files.get(&manifest_path))
                .and_then(|entry| entry.installed_digest.as_deref())
                .is_some_and(|recorded| {
                    file.dest_path.is_file()
                        && crate::added_sources_state::digest_file(&file.dest_path)
                            .is_ok_and(|actual| actual == recorded)
                });
            if !force && !unchanged_owned {
                return Err(LpmError::SourcePackage(format!(
                    "refusing to write sensitive project root file '{}' ({reason}); pass `--force` to allow overwriting or creating it",
                    lpm_common::sanitize_terminal_inline(&file.display_rel)
                )));
            }
        }
    }

    // Validate `.env.local` path upfront if `envVars` are declared.
    let pending_env_vars = if !resolved.item.env_vars.is_empty() {
        plan_env_local_additions(project_dir, &resolved.item.env_vars)?
    } else {
        EnvLocalPlan::empty()
    };

    let primary_install_dir = explicit_target_path.map_or_else(
        || project_ctx.default_js_install_dir.clone(),
        |p| project_dir.join(p),
    );
    let display_target = display_install_path(project_dir, &primary_install_dir);

    if dry_run {
        let mut preview_files = Vec::with_capacity(planned_files.len());
        for file in &planned_files {
            let action = if !file.dest_path.exists() {
                "create"
            } else if let Ok(existing) = std::fs::read_to_string(&file.dest_path)
                && existing == file.content
            {
                "skip"
            } else if force || yes {
                "overwrite"
            } else {
                "conflict"
            };
            preview_files.push(FileAction {
                path: file.display_rel.clone(),
                action,
            });
        }
        return Ok(ShadcnItemOutcome {
            completion: crate::commands::install::InstallCompletion::confirmed(),
            item_json: None,
            dry_run_preview: Some(PackagePreview {
                success: true,
                dry_run: true,
                package: resolved.key.clone(),
                version: resolved.item_digest.clone(),
                target: display_target,
                files: preview_files,
                dependencies_count: if no_install_deps {
                    0
                } else {
                    planned_deps.len()
                },
                stale_files: Vec::new(),
                dependencies_removed: Vec::new(),
                source_dependencies: Vec::new(),
                firewall: None,
                socket_firewall: None,
                security: None,
            }),
            warnings,
            ran_dependency_install: false,
        });
    }

    if !json_output && emit_human_summary {
        let buyer_alias = alias_override.map(String::from).or_else(|| {
            project_ctx.components_json.as_ref().and_then(|c| {
                c.aliases
                    .ui
                    .clone()
                    .or_else(|| c.aliases.components.clone())
            })
        });
        print_add_project_structure(
            project_dir,
            &primary_install_dir,
            &buyer_alias,
            "js",
            &project_ctx.framework,
        );
    }

    let project_root_canonical = project_dir.canonicalize().map_err(LpmError::Io)?;
    let added_sources_state_paths = crate::added_sources_state::state_paths(project_dir);
    let install_hash_path = project_dir.join(".lpm").join("install-hash");

    let mut tx = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
        &[],
        &[],
        &[install_hash_path.as_path()],
    )
    .map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("failed to snapshot install state: {error}"),
        ))
    })?;

    let mut had_legacy_state = false;
    for (path, bytes) in added_sources_state_snapshot.files {
        if path == added_sources_state_paths[1] && bytes.is_some() {
            had_legacy_state = true;
        }
        let snapshot = match bytes {
            Some(bytes) => {
                let guard_bytes = bytes.clone();
                tx.snapshot_path_with_bytes_if_unchanged(&path, bytes)
                    .and_then(|()| tx.restore_only_if_unchanged(&path, &guard_bytes))
            }
            None => tx.snapshot_missing_path_if_unchanged(&path),
        };
        snapshot.map_err(|error| {
            let msg = format!(
                "failed to snapshot source package record '{}': {error}",
                path.display()
            );
            if error.kind() == std::io::ErrorKind::InvalidData {
                LpmError::ProjectFile(msg)
            } else {
                LpmError::Io(std::io::Error::new(error.kind(), msg))
            }
        })?;
    }

    let mut copied = 0usize;
    let mut updated = 0usize;
    let mut skipped = 0usize;
    let mut file_actions: Vec<(&str, &str, &'static str)> = Vec::with_capacity(planned_files.len());
    let mut tracked_files: Vec<(PathBuf, AddedSourceFile)> =
        Vec::with_capacity(planned_files.len());
    let mut created_directories_this_run: BTreeSet<PathBuf> = BTreeSet::new();
    let mut file_dir_rollback = CreatedDirectoryRollback::new(&project_root_canonical)?;
    crate::install_recovery::enable_source_recovery();
    let mut created_canonical_dirs: Vec<PathBuf> = Vec::new();

    if !json_output && !planned_files.is_empty() {
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "Adding {}",
            install_ui::yellow(&lpm_common::sanitize_terminal_inline(&resolved.key))
        ));
    }

    for file in &planned_files {
        let dest_path = &file.dest_path;
        let manifest_path =
            crate::added_sources_state::manifest_path_for_file(project_dir, dest_path);
        let previous_file = previous_record
            .as_ref()
            .and_then(|record| record.files.get(&manifest_path))
            .cloned();

        let dest_existed = match std::fs::symlink_metadata(dest_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || meta.is_dir() {
                    return Err(LpmError::SourcePackage(format!(
                        "refusing to overwrite non-regular destination '{}'",
                        lpm_common::sanitize_terminal_inline(&file.display_rel)
                    )));
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(LpmError::Io(error)),
        };

        if dest_existed {
            let action = handle_file_conflict(
                dest_path,
                dest_path,
                Some(&file.content),
                force,
                yes,
                json_output,
            )?;
            match action {
                ConflictAction::Overwrite => {}
                ConflictAction::Unchanged | ConflictAction::Skip => {
                    skipped += 1;
                    file_actions.push((&file.source_path, &file.display_rel, "skip"));
                    if let Some(prev) = previous_file {
                        tracked_files.push((manifest_path, prev));
                    }
                    continue;
                }
            }
        }

        if let Some(parent) = dest_path.parent()
            && let Err(error) = prepare_safe_dest_parent_tracked(
                parent,
                &project_root_canonical,
                &mut file_dir_rollback,
                |dir| {
                    created_canonical_dirs.push(dir.to_path_buf());
                    let rel_dir = crate::added_sources_state::manifest_path_for_file(
                        &project_root_canonical,
                        dir,
                    );
                    if !rel_dir.as_os_str().is_empty() {
                        created_directories_this_run.insert(rel_dir);
                    }
                },
            )
        {
            file_dir_rollback.rollback_best_effort();
            return Err(error);
        }

        let (source_action, backup_path, backup_digest, backup_mode, destination_snapshot) =
            if let Some(prev) = previous_file.as_ref().filter(|p| p.action.is_some()) {
                (
                    prev.action.unwrap_or(AddedSourceFileAction::Create),
                    prev.backup_path.clone(),
                    prev.backup_digest.clone(),
                    prev.backup_mode,
                    None,
                )
            } else if dest_existed {
                let backup_path =
                    crate::added_sources_state::backup_path_for_file(&resolved.key, &manifest_path);
                let absolute_backup = project_root_canonical.join(&backup_path);
                if let Some(parent) = absolute_backup.parent() {
                    let backup_dirs = directories_to_create(&project_root_canonical, parent);
                    crate::install_recovery::record_source_directories(&backup_dirs)?;
                    tx.remove_dirs_on_rollback(backup_dirs);
                }
                tx.snapshot_optional_path(&absolute_backup)
                    .map_err(|error| {
                        LpmError::Io(std::io::Error::new(
                            error.kind(),
                            format!(
                                "failed to snapshot source backup '{}': {error}",
                                absolute_backup.display()
                            ),
                        ))
                    })?;
                let written_backup =
                    crate::added_sources_state::write_backup(project_dir, &backup_path, dest_path)?;
                tx.restore_only_if_current(&absolute_backup)
                    .map_err(LpmError::Io)?;
                let snapshot_file = std::fs::File::open(&absolute_backup).map_err(LpmError::Io)?;
                (
                    AddedSourceFileAction::Overwrite,
                    Some(backup_path),
                    Some(written_backup.digest),
                    written_backup.original_mode,
                    Some(snapshot_file),
                )
            } else {
                (AddedSourceFileAction::Create, None, None, None, None)
            };

        let snap = if let Some(snapshot_file) = destination_snapshot {
            tx.snapshot_optional_path_from_file(dest_path, snapshot_file)
        } else {
            tx.snapshot_optional_path(dest_path)
        };
        snap.map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "failed to snapshot destination '{}': {error}",
                    dest_path.display()
                ),
            ))
        })?;

        crate::install_recovery::write_source_with(dest_path, None, |writer| {
            writer.write_all(file.content.as_bytes())
        })
        .map_err(LpmError::Io)?;
        let installed_digest = crate::added_sources_state::digest_bytes(file.content.as_bytes());
        tx.restore_only_if_unchanged(dest_path, file.content.as_bytes())
            .map_err(LpmError::Io)?;

        tracked_files.push((
            manifest_path,
            AddedSourceFile {
                source: Some(PathBuf::from(&file.source_path)),
                installed_digest: Some(installed_digest),
                action: Some(source_action),
                backup_path,
                backup_digest,
                backup_mode,
            },
        ));

        if dest_existed {
            updated += 1;
            file_actions.push((&file.source_path, &file.display_rel, "overwrite"));
        } else {
            copied += 1;
            file_actions.push((&file.source_path, &file.display_rel, "create"));
        }
        if !json_output {
            print_add_file(&file.display_rel);
        }
    }

    if !created_canonical_dirs.is_empty() {
        created_canonical_dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
        crate::install_recovery::record_source_directories(&created_canonical_dirs)?;
        tx.remove_dirs_on_rollback(created_canonical_dirs);
    }

    // Apply non-overwriting `.env.local` additions inside the transaction.
    let added_env_keys = apply_env_local_additions(project_dir, &pending_env_vars, &mut tx)?;
    if !added_env_keys.is_empty() && !json_output {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "{} Added {} to {}",
            install_ui::green("+"),
            added_env_keys.join(", "),
            install_ui::dim(".env.local")
        ));
    }

    // Install declared dependencies via LPM's dependency pipeline (inheriting
    // user Firewall / cooldown / sandbox settings).
    let owned_dependencies =
        exclusively_owned_dependencies(&added_sources_state, previous_record.as_ref());
    let dependency_outcome = if !no_install_deps && !planned_deps.is_empty() {
        handle_dependencies(
            client,
            route_table,
            project_dir,
            &planned_deps,
            &DependencyOwnership {
                owned: &owned_dependencies,
                held_by_others: added_sources_state
                    .packages
                    .iter()
                    .filter(|(name, _)| *name != &resolved.key)
                    .flat_map(|(_, record)| record.dependencies.keys().cloned())
                    .collect(),
                placed_dev_by_others: added_sources_state
                    .packages
                    .iter()
                    .filter(|(name, _)| *name != &resolved.key)
                    .map(|(_, record)| record)
                    .flat_map(|record| &record.dependencies)
                    .filter(|(_, dependency)| {
                        dependency.inserted && dependency.section == "devDependencies"
                    })
                    .map(|(name, dependency)| (name.clone(), dependency.spec.clone()))
                    .collect(),
            },
            "js",
            yes,
            json_output,
            no_engine_strict,
            skills,
            &mut tx,
            firewall_bypass_report,
        )
        .await?
    } else {
        if !planned_deps.is_empty() && !json_output {
            install_ui::skipped_untrusted(&format!(
                "Skipped {} dependencies (--no-install-deps)",
                planned_deps.len()
            ));
        }
        crate::commands::add::dependencies::DependencyOutcome {
            requirements: Vec::new(),
            written: Vec::new(),
            completion: crate::commands::install::InstallCompletion::confirmed(),
            moved: Vec::new(),
            yielded: Vec::new(),
            ran_install: false,
        }
    };

    for moved in &dependency_outcome.moved {
        for record in added_sources_state.packages.values_mut() {
            if let Some(dependency) = record.dependencies.get_mut(&moved.name) {
                dependency.spec.clone_from(&moved.spec);
                moved.section.clone_into(&mut dependency.section);
            }
        }
    }

    let tracked_dependencies = (!no_install_deps).then(|| {
        dependency_outcome
            .requirements
            .iter()
            .map(|dep| {
                (
                    dep.name.clone(),
                    crate::added_sources_state::AddedSourceDependency {
                        spec: dep.spec.clone(),
                        section: dep.section.clone(),
                        inserted: dep.inserted,
                    },
                )
            })
            .collect::<Vec<_>>()
    });

    let mut all_created_dirs = previous_record
        .as_ref()
        .map(|r| r.created_directories.clone())
        .unwrap_or_default();
    all_created_dirs.extend(created_directories_this_run);

    added_sources_state.record_package_delivery(
        &resolved.key,
        &resolved.item_digest,
        tracked_files,
        all_created_dirs,
        tracked_dependencies,
        None,
        lpm_source_config::Answers::new(),
    );

    let recorded_install_path = explicit_target_path
        .map(|p| {
            crate::added_sources_state::manifest_path_for_file(project_dir, &project_dir.join(p))
        })
        .or_else(|| {
            Some(crate::added_sources_state::manifest_path_for_file(
                project_dir,
                &primary_install_dir,
            ))
        });
    added_sources_state.record_package_paths(&resolved.key, recorded_install_path, used_slots);
    added_sources_state.record_source_origin(
        &resolved.key,
        AddedSourceOrigin {
            kind: "shadcn".to_string(),
            url: resolved.redacted_url.clone(),
            item_digest: resolved.item_digest.clone(),
        },
        resolved.required_by.iter().cloned(),
        resolved.direct,
    );

    write_and_guard_source_state(
        project_dir,
        &added_sources_state,
        &added_sources_state_paths,
        &mut had_legacy_state,
        &mut tx,
    )?;

    crate::commands::install::workspace_lockfile::commit_manifest_transaction_checked(tx)?;

    if !json_output {
        if let Some(docs) = resolved.item.docs.as_deref().map(str::trim)
            && !docs.is_empty()
        {
            output::info(&format!(
                "Notes for {}:",
                lpm_common::sanitize_terminal_inline(&resolved.key)
            ));
            let clean_docs = super::schema::sanitize_multiline_snippet(docs, 4096);
            for line in clean_docs.lines() {
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "    {}",
                    install_ui::dim(line)
                ));
            }
        }
        if emit_human_summary {
            let counts = ChangeCounts {
                files_added: copied,
                files_updated: updated,
                files_removed: 0,
                dependencies_added: dependency_outcome
                    .written
                    .iter()
                    .filter(|d| {
                        d.change == crate::commands::add::dependencies::DependencyChange::Added
                    })
                    .count(),
                dependencies_updated: dependency_outcome
                    .written
                    .iter()
                    .filter(|d| {
                        d.change == crate::commands::add::dependencies::DependencyChange::Updated
                    })
                    .count(),
                dependencies_removed: 0,
            };
            let summary = counts.describe();
            let detail = if summary.is_empty() {
                if skipped > 0 {
                    format!("{skipped} {} unchanged", files_word(skipped))
                } else {
                    "already up to date".to_string()
                }
            } else {
                summary
            };
            let elapsed = install_ui::green(&install_ui::format_duration(add_started.elapsed()));
            install_ui::done_line(crate::install_ui::terminal_line!(
                "Done · {} in {}",
                detail,
                elapsed
            ));
        }
    }

    let item_json = if collect_item_json {
        let json_files: Vec<serde_json::Value> = file_actions
            .iter()
            .map(|(src, dest, action)| {
                serde_json::json!({
                    "source": src,
                    "destination": dest,
                    "action": action,
                })
            })
            .collect();
        let mut obj = serde_json::json!({
            "success": true,
            "package": {
                "name": resolved.key,
                "version": resolved.item_digest,
                "ecosystem": "js",
                "source": {
                    "kind": "shadcn",
                    "url": resolved.redacted_url,
                    "itemDigest": resolved.item_digest,
                }
            },
            "target": display_target,
            "files_copied": copied + updated,
            "files_skipped": skipped,
            "files": json_files,
            "dependencies_installed": dependency_outcome.written.len(),
            "warnings": warnings,
        });
        if !added_env_keys.is_empty() {
            obj["env_vars_added"] = serde_json::json!(added_env_keys);
        }
        if let Some(docs) = resolved.item.docs.as_deref().map(str::trim)
            && !docs.is_empty()
        {
            obj["docs"] = serde_json::json!(docs);
        }
        Some(obj)
    } else {
        None
    };

    Ok(ShadcnItemOutcome {
        completion: dependency_outcome.completion,
        item_json,
        dry_run_preview: None,
        warnings,
        ran_dependency_install: dependency_outcome.ran_install,
    })
}

fn resolve_file_destination(
    project_dir: &Path,
    project_ctx: &ProjectAddContext,
    item: &RegistryItem,
    file: &RegistryItemFile,
    explicit_target_path: Option<&Path>,
) -> Result<(DestinationSlot, PathBuf, PathBuf), LpmError> {
    let target = file
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(target_raw) = target {
        return resolve_explicit_file_target(
            project_dir,
            project_ctx,
            item,
            target_raw,
            explicit_target_path,
        );
    }

    let effective_type = match file.file_type {
        RegistryItemType::Unknown => &item.item_type,
        _ => &file.file_type,
    };
    if *effective_type == RegistryItemType::File {
        return Err(LpmError::SourcePackage(format!(
            "shadcn item '{}' file '{}' has type 'registry:file' without a 'target' path",
            lpm_common::sanitize_terminal_inline(&item.name),
            lpm_common::sanitize_terminal_inline(&file.path)
        )));
    }

    let slot = slot_for_registry_type(effective_type);
    let stripped_rel = strip_registry_prefix(&file.path, slot, effective_type, project_dir)?;

    let slot_dir = if let Some(override_path) = explicit_target_path {
        if slot == DestinationSlot::Root {
            project_dir.to_path_buf()
        } else {
            planned_target_root(&project_dir.join(override_path))
                .unwrap_or_else(|_| project_dir.join(override_path))
        }
    } else {
        resolve_slot_dir_with_tsconfig(
            project_dir,
            slot,
            project_ctx.add_paths.as_ref(),
            project_ctx.components_json.as_ref(),
            project_ctx.tsconfig.as_ref(),
            &project_ctx.framework,
            &project_ctx.default_js_install_dir,
        )
    };

    Ok((slot, slot_dir, stripped_rel))
}

fn resolve_explicit_file_target(
    project_dir: &Path,
    project_ctx: &ProjectAddContext,
    item: &RegistryItem,
    target_raw: &str,
    explicit_target_path: Option<&Path>,
) -> Result<(DestinationSlot, PathBuf, PathBuf), LpmError> {
    let fallback_dir = explicit_target_path.map_or_else(
        || project_ctx.default_js_install_dir.clone(),
        |p| project_dir.join(p),
    );

    let (slot, remainder) = if let Some(rest) = target_raw.strip_prefix("~/") {
        (DestinationSlot::Root, rest)
    } else if let Some(rest) = target_raw.strip_prefix("@ui/") {
        (DestinationSlot::Ui, rest)
    } else if let Some(rest) = target_raw.strip_prefix("@components/") {
        (DestinationSlot::Components, rest)
    } else if let Some(rest) = target_raw.strip_prefix("@hooks/") {
        (DestinationSlot::Hooks, rest)
    } else if let Some(rest) = target_raw.strip_prefix("@lib/") {
        (DestinationSlot::Lib, rest)
    } else if let Some(rest) = target_raw.strip_prefix("@utils/") {
        (DestinationSlot::Utils, rest)
    } else {
        (DestinationSlot::Root, target_raw)
    };

    let rel = validate_relative_file_path(remainder, &item.name)?;
    let base_dir = if slot == DestinationSlot::Root {
        project_dir.to_path_buf()
    } else {
        resolve_slot_dir_with_tsconfig(
            project_dir,
            slot,
            project_ctx.add_paths.as_ref(),
            project_ctx.components_json.as_ref(),
            project_ctx.tsconfig.as_ref(),
            &project_ctx.framework,
            &fallback_dir,
        )
    };

    Ok((slot, base_dir, rel))
}

fn slot_for_registry_type(ty: &RegistryItemType) -> DestinationSlot {
    match ty {
        RegistryItemType::Ui => DestinationSlot::Ui,
        RegistryItemType::Component
        | RegistryItemType::Block
        | RegistryItemType::Item
        | RegistryItemType::Example => DestinationSlot::Components,
        RegistryItemType::Hook => DestinationSlot::Hooks,
        RegistryItemType::Lib => DestinationSlot::Lib,
        RegistryItemType::Page | RegistryItemType::File => DestinationSlot::Root,
        _ => DestinationSlot::Components,
    }
}

fn strip_registry_prefix(
    raw_path: &str,
    slot: DestinationSlot,
    ty: &RegistryItemType,
    project_dir: &Path,
) -> Result<PathBuf, LpmError> {
    let clean = validate_relative_file_path(raw_path, "registry item")?;
    let parts: Vec<&str> = clean
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();

    let stripped_slice: &[&str] = if parts.len() >= 4 && parts[0] == "registry" {
        // e.g. `registry/new-york-v4/ui/button.tsx` or `registry/default/hooks/use-mobile.ts`
        let third = parts[2];
        if matches!(
            third,
            "ui" | "components" | "hooks" | "lib" | "blocks" | "examples"
        ) {
            &parts[3..]
        } else {
            &parts[2..]
        }
    } else if parts.len() >= 3 && parts[0] == "registry" {
        // e.g. `registry/magicui/marquee.tsx`
        &parts[2..]
    } else if parts.len() >= 2 && matches_slot_dir_name(parts[0], slot) {
        // e.g. `ui/button.tsx` -> `button.tsx`
        &parts[1..]
    } else {
        &parts[..]
    };

    let mut out = PathBuf::new();
    if *ty == RegistryItemType::Page
        && project_dir.join("src/app").is_dir()
        && stripped_slice.first().copied() == Some("app")
    {
        out.push("src");
    }
    for seg in stripped_slice {
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(LpmError::SourcePackage(format!(
            "shadcn file path '{}' resolves to an empty destination filename",
            lpm_common::sanitize_terminal_inline(raw_path)
        )));
    }
    Ok(out)
}

fn matches_slot_dir_name(segment: &str, slot: DestinationSlot) -> bool {
    match slot {
        DestinationSlot::Ui => segment == "ui",
        DestinationSlot::Components => segment == "components",
        DestinationSlot::Hooks => segment == "hooks",
        DestinationSlot::Lib => segment == "lib",
        DestinationSlot::Utils => segment == "utils",
        DestinationSlot::Styles => segment == "styles",
        DestinationSlot::Root => false,
    }
}

fn validate_relative_file_path(raw: &str, item_name: &str) -> Result<PathBuf, LpmError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
        || lpm_source_config::starts_with_drive(raw)
    {
        return Err(LpmError::SourcePackage(format!(
            "shadcn item '{}' contains invalid relative file path '{}'",
            lpm_common::sanitize_terminal_inline(item_name),
            lpm_common::sanitize_terminal_inline(raw)
        )));
    }
    let mut out = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(seg) => {
                if seg
                    .to_str()
                    .is_some_and(lpm_source_config::starts_with_drive)
                {
                    return Err(LpmError::SourcePackage(format!(
                        "shadcn item '{}' contains drive-prefixed path '{}'",
                        lpm_common::sanitize_terminal_inline(item_name),
                        lpm_common::sanitize_terminal_inline(raw)
                    )));
                }
                out.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn item '{}' contains escaping path '{}'",
                    lpm_common::sanitize_terminal_inline(item_name),
                    lpm_common::sanitize_terminal_inline(raw)
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(LpmError::SourcePackage(format!(
            "shadcn item '{}' contains empty relative file path",
            lpm_common::sanitize_terminal_inline(item_name)
        )));
    }
    Ok(out)
}

fn build_import_prefix_map(
    components_json: Option<&ComponentsJson>,
    tsconfig: Option<&ResolvedTsconfigPaths>,
    item: &RegistryItem,
    alias_override: Option<&str>,
) -> Vec<(String, String)> {
    let default_prefix = tsconfig
        .and_then(|t| {
            t.paths
                .iter()
                .find_map(|(pattern, _)| pattern.strip_suffix('*'))
        })
        .map_or_else(|| "@".to_string(), |p| p.trim_end_matches('/').to_string());

    let buyer_components = alias_override
        .map(|a| a.trim_end_matches('/').to_string())
        .or_else(|| {
            components_json
                .and_then(|c| c.aliases.components.as_deref())
                .map(|a| a.trim().trim_end_matches('/').to_string())
                .filter(|a| !a.is_empty())
        })
        .unwrap_or_else(|| format!("{default_prefix}/components"));

    let buyer_ui = components_json
        .and_then(|c| c.aliases.ui.as_deref())
        .map(|a| a.trim().trim_end_matches('/').to_string())
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| format!("{buyer_components}/ui"));

    let buyer_hooks = components_json
        .and_then(|c| c.aliases.hooks.as_deref())
        .map(|a| a.trim().trim_end_matches('/').to_string())
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| format!("{default_prefix}/hooks"));

    let buyer_lib = components_json
        .and_then(|c| c.aliases.lib.as_deref())
        .map(|a| a.trim().trim_end_matches('/').to_string())
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| format!("{default_prefix}/lib"));

    let buyer_utils = components_json
        .and_then(|c| c.aliases.utils.as_deref())
        .map(|a| a.trim().trim_end_matches('/').to_string())
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| format!("{buyer_lib}/utils"));

    let mut rules: Vec<(String, String)> = vec![
        ("@/components/ui/".to_string(), format!("{buyer_ui}/")),
        ("~/components/ui/".to_string(), format!("{buyer_ui}/")),
        ("@/components/".to_string(), format!("{buyer_components}/")),
        ("~/components/".to_string(), format!("{buyer_components}/")),
        ("@/hooks/".to_string(), format!("{buyer_hooks}/")),
        ("~/hooks/".to_string(), format!("{buyer_hooks}/")),
        ("@/lib/utils".to_string(), buyer_utils.clone()),
        ("~/lib/utils".to_string(), buyer_utils),
        ("@/lib/".to_string(), format!("{buyer_lib}/")),
        ("~/lib/".to_string(), format!("{buyer_lib}/")),
    ];

    // Rewrite registry-internal style prefixes (such as `@/registry/new-york-v4/ui/`).
    let mut registry_namespaces: BTreeSet<String> = BTreeSet::new();
    if let Some(style) = components_json.and_then(|c| c.style.as_deref())
        && !style.trim().is_empty()
    {
        registry_namespaces.insert(style.trim().to_string());
    }
    registry_namespaces.insert("new-york-v4".to_string());
    registry_namespaces.insert("new-york".to_string());
    registry_namespaces.insert("default".to_string());
    for file in &item.files {
        let mut segments = file.path.split('/');
        if segments.next() == Some("registry")
            && let Some(ns) = segments.next()
            && !ns.is_empty()
        {
            registry_namespaces.insert(ns.to_string());
        }
    }
    for ns in registry_namespaces {
        rules.push((format!("@/registry/{ns}/ui/"), format!("{buyer_ui}/")));
        rules.push((
            format!("@/registry/{ns}/components/"),
            format!("{buyer_components}/"),
        ));
        rules.push((format!("@/registry/{ns}/hooks/"), format!("{buyer_hooks}/")));
        rules.push((format!("@/registry/{ns}/lib/"), format!("{buyer_lib}/")));
    }

    rules
}

fn is_js_ts_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "ts" | "tsx" | "js" | "jsx" | "mts" | "cts" | "mjs" | "cjs"
            )
        })
}

fn directories_to_create(root: &Path, target: &Path) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    let mut cursor = Some(target);
    while let Some(dir) = cursor {
        if dir == root || dir.exists() {
            break;
        }
        missing.push(dir.to_path_buf());
        cursor = dir.parent();
    }
    missing
}

struct EnvLocalPlan {
    existing_bytes: Option<Vec<u8>>,
    missing_entries: Vec<(String, String)>,
}

impl EnvLocalPlan {
    fn empty() -> Self {
        Self {
            existing_bytes: None,
            missing_entries: Vec::new(),
        }
    }
}

fn plan_env_local_additions(
    project_dir: &Path,
    env_vars: &BTreeMap<String, String>,
) -> Result<EnvLocalPlan, LpmError> {
    let env_path = project_dir.join(".env.local");
    let (existing_bytes, existing_keys) = match lpm_common::read_text_file_capped_nofollow(
        &env_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => {
            let keys = parse_env_file_keys(&content);
            (Some(content.into_bytes()), keys)
        }
        Err(lpm_common::BoundedReadError::NotFound { .. }) => (None, HashSet::new()),
        Err(error) => {
            return Err(LpmError::ProjectFile(format!(
                "refusing to update {}: {error}",
                env_path.display()
            )));
        }
    };

    let missing_entries: Vec<(String, String)> = env_vars
        .iter()
        .filter(|(key, _)| !existing_keys.contains(key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();

    Ok(EnvLocalPlan {
        existing_bytes,
        missing_entries,
    })
}

fn apply_env_local_additions(
    project_dir: &Path,
    plan: &EnvLocalPlan,
    tx: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<Vec<String>, LpmError> {
    if plan.missing_entries.is_empty() {
        return Ok(Vec::new());
    }

    let env_path = project_dir.join(".env.local");
    match &plan.existing_bytes {
        Some(bytes) => {
            tx.snapshot_path_with_bytes_if_unchanged(&env_path, bytes.clone())
                .and_then(|()| tx.restore_only_if_unchanged(&env_path, bytes))
                .map_err(|error| {
                    LpmError::ProjectFile(format!(
                        "failed to snapshot '{}': {error}",
                        env_path.display()
                    ))
                })?;
        }
        None => {
            tx.snapshot_missing_path_if_unchanged(&env_path)
                .map_err(|error| {
                    LpmError::ProjectFile(format!(
                        "failed to snapshot '{}': {error}",
                        env_path.display()
                    ))
                })?;
        }
    }

    let mut next_bytes = plan.existing_bytes.clone().unwrap_or_default();
    if !next_bytes.is_empty() && !next_bytes.ends_with(b"\n") {
        next_bytes.push(b'\n');
    }
    let mut added_keys = Vec::with_capacity(plan.missing_entries.len());
    for (key, value) in &plan.missing_entries {
        let formatted_val = format_env_value(value);
        next_bytes.extend_from_slice(format!("{key}={formatted_val}\n").as_bytes());
        added_keys.push(key.clone());
    }

    lpm_common::atomic_write::write_file_atomic_with_options(
        &env_path,
        &next_bytes,
        lpm_common::AtomicWriteOptions::new()
            .sync_file()
            .sync_parent(),
    )
    .map_err(LpmError::Io)?;
    tx.restore_only_if_unchanged(&env_path, &next_bytes)
        .map_err(LpmError::Io)?;

    Ok(added_keys)
}

fn parse_env_file_keys(content: &str) -> HashSet<String> {
    let mut keys = HashSet::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .unwrap_or(trimmed)
            .trim_start();
        if let Some((key, _)) = body.split_once('=') {
            let key = key.trim();
            if !key.is_empty() {
                keys.insert(key.to_string());
            }
        }
    }
    keys
}

fn format_env_value(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let needs_quotes = value
        .chars()
        .any(|c| c.is_ascii_whitespace() || matches!(c, '#' | '"' | '\'' | '$' | '\\'));
    if !needs_quotes {
        return value.to_string();
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_registry_and_slot_prefixes_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            strip_registry_prefix(
                "registry/new-york-v4/ui/button.tsx",
                DestinationSlot::Ui,
                &RegistryItemType::Ui,
                dir.path()
            )
            .unwrap(),
            PathBuf::from("button.tsx")
        );
        assert_eq!(
            strip_registry_prefix(
                "registry/magicui/marquee.tsx",
                DestinationSlot::Ui,
                &RegistryItemType::Ui,
                dir.path()
            )
            .unwrap(),
            PathBuf::from("marquee.tsx")
        );
        assert_eq!(
            strip_registry_prefix(
                "ui/dialog.tsx",
                DestinationSlot::Ui,
                &RegistryItemType::Ui,
                dir.path()
            )
            .unwrap(),
            PathBuf::from("dialog.tsx")
        );
        assert_eq!(
            strip_registry_prefix(
                "registry/new-york-v4/hooks/use-mobile.ts",
                DestinationSlot::Hooks,
                &RegistryItemType::Hook,
                dir.path()
            )
            .unwrap(),
            PathBuf::from("use-mobile.ts")
        );
    }

    #[test]
    fn rejects_escaping_and_backslash_paths() {
        for bad in [
            "../escape.ts",
            "~/../escape.ts",
            "ui\\button.tsx",
            "/etc/passwd",
        ] {
            assert!(validate_relative_file_path(bad, "evil").is_err(), "{bad}");
        }
    }

    #[test]
    fn env_local_append_never_overwrites_existing_keys() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env.local"),
            "# existing\nEXISTING_KEY=keep-me\nexport EXPORTED_KEY=also-keep\n",
        )
        .unwrap();
        let mut vars = BTreeMap::new();
        vars.insert("EXISTING_KEY".to_string(), "overwrite-attempt".to_string());
        vars.insert("EXPORTED_KEY".to_string(), "overwrite-attempt".to_string());
        vars.insert("NEW_KEY".to_string(), "hello world".to_string());

        let plan = plan_env_local_additions(dir.path(), &vars).unwrap();
        let mut tx =
            crate::manifest_tx::ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        let added = apply_env_local_additions(dir.path(), &plan, &mut tx).unwrap();
        tx.commit();

        assert_eq!(added, vec!["NEW_KEY".to_string()]);
        let final_content = std::fs::read_to_string(dir.path().join(".env.local")).unwrap();
        assert!(final_content.contains("EXISTING_KEY=keep-me"));
        assert!(final_content.contains("export EXPORTED_KEY=also-keep"));
        assert!(final_content.contains("NEW_KEY=\"hello world\""));
        assert!(!final_content.contains("overwrite-attempt"));
    }
}
