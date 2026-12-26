//! Compiles resolved shadcn registry graphs into LPM's unified source-delivery
//! pipeline (multi-slot destination resolution, graph-wide import rewriting,
//! Windows portability & containment guards, sensitive-root protection,
//! `.env.local` non-overwriting append, coalesced dependency installation via
//! `handle_dependencies`, stale file/dependency/`requiredBy` reconciliation,
//! `lpm-sources.json` tracking, and dry-run / JSON output).

use super::resolver::ResolvedShadcnGraph;
use super::schema::{RegistryItem, RegistryItemFile, RegistryItemType};
use crate::added_sources_state::{
    AddedSourceDependency, AddedSourceFile, AddedSourceFileAction, AddedSourceOrigin,
    AddedSourceRecord,
};
use crate::commands::add::conflict::{ConflictAction, handle_file_conflict};
use crate::commands::add::dependencies::{
    DependencyChange, DependencyOutcome, DependencyOwnership, PlannedDependency,
    handle_dependencies, preflight_no_manifest_with_deps, refresh_dependency_install,
};
use crate::commands::add::display::{
    ChangeCounts, files_word, print_add_file, print_add_project_structure,
};
use crate::commands::add::paths::{
    CreatedDirectoryRollback, check_sensitive_root_action, portable_destination_identity,
    prepare_safe_dest_parent_tracked, resolve_safe_dest_validate,
    sensitive_root_target_reason_with_workspace, validate_source_delivery_namespace,
};
use crate::commands::add::plan;
use crate::commands::add::preview::{FileAction, PackagePreview};
use crate::commands::add::project::{planned_target_root, validate_target_dir};
use crate::commands::add::slots::{
    DestinationSlot, ResolvedTsconfigPaths, resolve_slot_dir_with_tsconfig,
};
use crate::commands::add::{
    ProjectAddContext, directories_to_create, display_install_path, ensure_portable_destinations,
    exclusively_owned_dependencies, guard_lockfiles_after_install, reconcile_stale_dependencies,
    reconcile_stale_source_files, snapshot_lockfiles_for_install,
    validate_previous_file_provenance, write_and_guard_source_state,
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
    pub slot: DestinationSlot,
    pub rel_inside_slot: PathBuf,
    pub dest_path: PathBuf,
    pub display_rel: String,
    pub content: String,
    pub is_js_ts: bool,
}

/// Virtual state and planned file digests produced by a shadcn dry-run so
/// subsequent native targets in a mixed `lpm add --dry-run` batch observe the
/// exact files and layers planned by earlier shadcn items.
pub(in crate::commands::add) struct ShadcnDryRunHandoff {
    pub state: crate::added_sources_state::AddedSourcesState,
    pub state_snapshots: Vec<(PathBuf, Option<String>)>,
    pub manifest: Option<serde_json::Value>,
    pub dependency_owners: HashSet<String>,
    pub planned_files: Vec<(PathBuf, Option<String>)>,
    pub mutated_targets: HashSet<(String, PathBuf)>,
    pub virtual_local_backups: HashMap<(String, PathBuf), bool>,
}

/// Outcome of delivering (or dry-running) an entire resolved shadcn graph.
pub(in crate::commands::add) struct ShadcnGraphOutcome {
    pub completion: crate::commands::install::InstallCompletion,
    pub item_jsons: Vec<serde_json::Value>,
    pub dry_run_previews: Vec<PackagePreview>,
    pub dry_run_handoff: Option<ShadcnDryRunHandoff>,
    pub warnings: Vec<String>,
    pub ran_dependency_install: bool,
}

struct PlannedShadcnItem {
    resolved_idx: usize,
    primary_install_dir: PathBuf,
    /// Present ONLY when `--path` was explicitly passed or inherited from a
    /// previously persisted explicit `installPath`.
    explicit_install_path: Option<PathBuf>,
    display_target: String,
    used_slots: BTreeMap<String, PathBuf>,
    files: Vec<PlannedShadcnFile>,
    planned_deps: Vec<PlannedDependency>,
    warnings: Vec<String>,
    missing_env_keys: Vec<String>,
    /// Manifest paths of sensitive root files already owned and byte-identical
    /// to incoming content (permitted without `--force` as a no-op skip).
    owned_unchanged_sensitive: HashSet<PathBuf>,
}

/// Delivers (or dry-runs) an entire resolved shadcn graph inside ONE unified
/// transaction with coalesced npm dependency installation, graph-wide import
/// rewriting, cross-item collision checks, and stale file/dep reconciliation.
#[expect(
    clippy::too_many_arguments,
    reason = "shadcn graph delivery keeps registry, project, CLI flags, and reporting explicit"
)]
pub(in crate::commands::add) async fn deliver_resolved_shadcn_graph(
    client: &RegistryClient,
    route_table: &RouteTable,
    project_dir: &Path,
    project_ctx: &ProjectAddContext,
    graph: &ResolvedShadcnGraph,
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
) -> Result<ShadcnGraphOutcome, LpmError> {
    let add_started = std::time::Instant::now();
    let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let project_root_canonical = project_dir.canonicalize().map_err(LpmError::Io)?;

    if let Some(override_path) = explicit_target_path {
        validate_target_dir(
            &project_root_canonical,
            &project_root_canonical.join(override_path),
        )?;
    }

    let (mut added_sources_state, added_sources_state_snapshot) =
        crate::added_sources_state::load_state_with_snapshot(project_dir)?;

    // Refuse overwriting an existing non-shadcn (npm / @lpm.dev) record with
    // the same key so separate origins never clobber each other's state.
    for resolved in &graph.items {
        if let Some(existing) = added_sources_state.package(&resolved.key)
            && existing.source.is_none()
        {
            return Err(LpmError::SourcePackage(format!(
                "'{}' is already tracked as an npm/LPM source package; run `lpm remove {}` before adding a shadcn item under the same name",
                lpm_common::sanitize_terminal_inline(&resolved.key),
                lpm_common::sanitize_terminal_inline(&resolved.key),
            )));
        }
    }

    // Read `.env.local` at most ONCE across the entire graph (only if at least
    // one item declares `envVars`), keeping memory O(file_size) instead of O(N * file_size).
    let existing_env_file = if graph.items.iter().any(|r| !r.item.env_vars.is_empty()) {
        read_existing_env_local(&project_root_canonical)?
    } else {
        None
    };

    // Plan destinations for EVERY item in the graph so we can build
    // the complete cross-item import rewrite table and detect any cross-item
    // file/directory collisions before writing a single byte.
    let graph_keys: HashSet<&str> = graph.items.iter().map(|r| r.key.as_str()).collect();
    let mut planned_items: Vec<PlannedShadcnItem> = Vec::with_capacity(graph.items.len());
    let mut global_dest_identities: HashMap<String, (String, PathBuf)> = HashMap::new();
    let mut all_dest_paths: Vec<PathBuf> = Vec::new();
    let mut combined_env_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut total_planned_dep_count = 0usize;

    for (idx, resolved) in graph.items.iter().enumerate() {
        let previous_record = added_sources_state.package(&resolved.key);
        let has_external_dependent = previous_record.is_some_and(|rec| {
            rec.required_by
                .iter()
                .any(|parent| !graph_keys.contains(parent.as_str()))
        });
        // Preserve recorded `--path` / slot directories (and Next.js `app/`/`pages/`
        // `src/` auto-prefixing) when an item is already tracked and either:
        // - it is pulled in transitively while already direct or still required
        //   by an external parent (so a second parent with `--path` never moves
        //   slot-routed files imported by existing parents), or
        // - it is promoted/updated directly without an explicit `--path` while
        //   an external parent still depends on it (e.g. after `[add.paths]` changed).
        // Intentional upstream `target:` path changes are still honored.
        let preserve_existing_shared_location = (!resolved.direct
            && previous_record.is_some_and(|rec| !rec.transitive || has_external_dependent))
            || (explicit_target_path.is_none() && has_external_dependent);
        // `installPath` is persisted ONLY when `--path` was explicitly passed,
        // so restoring it unconditionally preserves `--path src/components`
        // while default multi-slot installs never accidentally flatten if
        // project aliases later change.
        let effective_target_override = if preserve_existing_shared_location {
            previous_record.and_then(|record| record.install_path.as_deref())
        } else {
            explicit_target_path
                .or_else(|| previous_record.and_then(|record| record.install_path.as_deref()))
        };
        if let Some(override_path) = effective_target_override {
            validate_target_dir(
                &project_root_canonical,
                &project_root_canonical.join(override_path),
            )?;
        }

        let preserved_previous_record = preserve_existing_shared_location
            .then_some(previous_record)
            .flatten();
        let remembered_slot_paths = preserve_existing_shared_location
            .then(|| previous_record.map(|record| &record.slot_paths))
            .flatten()
            .filter(|slots| !slots.is_empty());
        let (planned_files, used_slots) = plan_item_destinations(
            &project_root_canonical,
            project_ctx,
            &resolved.item,
            effective_target_override,
            preserved_previous_record,
            remembered_slot_paths,
        )?;
        let planned_deps =
            collect_shadcn_dependencies_with_policy(&resolved.item, !no_install_deps)?;
        total_planned_dep_count += planned_deps.len();

        let mut item_warnings = Vec::new();
        if let Some(style_warning) = resolved.item.manual_style_warning() {
            if !json_output {
                emit_multiline_warning(&style_warning);
            }
            item_warnings.push(style_warning);
        }

        for file in &planned_files {
            let identity = portable_destination_identity(&file.dest_path);
            if let Some((other_item, _)) = global_dest_identities.get(&identity) {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn items '{}' and '{}' both write to destination '{}'",
                    lpm_common::sanitize_terminal_inline(other_item),
                    lpm_common::sanitize_terminal_inline(&resolved.key),
                    lpm_common::sanitize_terminal_inline(&file.display_rel)
                )));
            }
            global_dest_identities.insert(identity, (resolved.key.clone(), file.dest_path.clone()));
            all_dest_paths.push(file.dest_path.clone());
        }

        let mut missing_env_keys = Vec::new();
        if !resolved.item.env_vars.is_empty() {
            for (k, v) in &resolved.item.env_vars {
                combined_env_vars
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
                let already_present = existing_env_file
                    .as_ref()
                    .is_some_and(|env| env.keys.contains(k.as_str()));
                if !already_present {
                    missing_env_keys.push(k.clone());
                }
            }
        }

        let primary_install_dir = effective_target_override.map_or_else(
            || {
                planned_target_root(&project_ctx.default_js_install_dir)
                    .unwrap_or_else(|_| project_ctx.default_js_install_dir.clone())
            },
            |p| {
                if p == Path::new(".") {
                    project_root_canonical.clone()
                } else {
                    project_root_canonical.join(p)
                }
            },
        );
        let explicit_install_path = effective_target_override.map(|_| {
            primary_install_dir
                .strip_prefix(&project_root_canonical)
                .ok()
                .map_or_else(
                    || PathBuf::from("."),
                    |p| {
                        if p.as_os_str().is_empty() {
                            PathBuf::from(".")
                        } else {
                            p.to_path_buf()
                        }
                    },
                )
        });
        let display_target = display_install_path(&project_root_canonical, &primary_install_dir);

        planned_items.push(PlannedShadcnItem {
            resolved_idx: idx,
            primary_install_dir,
            explicit_install_path,
            display_target,
            used_slots,
            files: planned_files,
            planned_deps,
            warnings: item_warnings,
            missing_env_keys,
            owned_unchanged_sensitive: HashSet::new(),
        });
    }

    // Check file-vs-directory ancestor collisions across the entire graph.
    for dest in &all_dest_paths {
        for ancestor in dest.ancestors().skip(1) {
            if ancestor == project_root_canonical || !ancestor.starts_with(&project_root_canonical)
            {
                break;
            }
            let ancestor_id = portable_destination_identity(ancestor);
            if let Some((_, colliding_file)) = global_dest_identities.get(&ancestor_id) {
                return Err(LpmError::SourcePackage(format!(
                    "source destination '{}' conflicts with file destination '{}'",
                    display_install_path(&project_root_canonical, dest),
                    display_install_path(&project_root_canonical, colliding_file)
                )));
            }
        }
    }

    // Build compiled O(1) graph-wide import rewriter once and rewrite all JS/TS files.
    let import_ctx = build_graph_import_context(
        &project_root_canonical,
        project_ctx,
        &planned_items,
        alias_override,
    );
    for (item_idx, planned) in planned_items.iter_mut().enumerate() {
        let resolved = &graph.items[planned.resolved_idx];
        let mut unresolved_registry_imports: BTreeSet<String> = BTreeSet::new();
        for file in &mut planned.files {
            if file.is_js_ts {
                if let Some(rewritten) =
                    import_ctx.rewrite(item_idx, &file.source_path, &file.dest_path, &file.content)
                {
                    file.content = rewritten;
                }
                for spec in find_unresolved_registry_imports(&file.content) {
                    unresolved_registry_imports.insert(spec);
                }
            }
        }
        if !unresolved_registry_imports.is_empty() {
            let list: Vec<String> = unresolved_registry_imports
                .into_iter()
                .map(|s| lpm_common::sanitize_terminal_inline(&s).into_owned())
                .collect();
            let warning = format!(
                "shadcn item '{}' still contains unresolved registry-internal imports: {}",
                lpm_common::sanitize_terminal_inline(&resolved.key),
                list.join(", ")
            );
            if !json_output {
                output::warn(&warning);
            }
            planned.warnings.push(warning);
        }
    }

    // Coalesce npm dependencies upfront (validating conflicting version specs
    // across graph items when dependency installation is enabled, including `--dry-run`).
    let coalesced_deps = coalesce_graph_dependencies(graph, &planned_items, !no_install_deps)?;
    let desired_dep_names: HashSet<&str> = coalesced_deps.iter().map(|d| d.name.as_str()).collect();

    // Enforce sensitive-root protection now that final rewritten bytes are known.
    // Backfill layers on a temporary copy of any touched sensitive files so
    // pre-v4 or mixed-state stacks compute `shadowed_by_higher_layer` identically
    // to dry-run and real delivery.
    let sensitive_check_state = if !force {
        let mut sensitive_ids: HashSet<String> = HashSet::new();
        for planned in &planned_items {
            for file in &planned.files {
                if sensitive_root_target_reason_with_workspace(
                    &project_root_canonical,
                    project_ctx.workspace_matcher.as_ref(),
                    &file.dest_path,
                )
                .is_some()
                {
                    let mp = crate::added_sources_state::manifest_path_for_file(
                        &project_root_canonical,
                        &file.dest_path,
                    );
                    sensitive_ids.insert(portable_manifest_identity(&mp));
                }
            }
        }
        if sensitive_ids.is_empty() {
            None
        } else {
            let mut tmp_packages = added_sources_state.packages.clone();
            let mut empty_prevs: Vec<Option<AddedSourceRecord>> = Vec::new();
            backfill_layers_for_touched_files(
                &project_root_canonical,
                &sensitive_ids,
                &mut tmp_packages,
                &[],
                &mut empty_prevs,
            )?;
            Some(tmp_packages)
        }
    } else {
        None
    };
    for planned in &mut planned_items {
        let resolved = &graph.items[planned.resolved_idx];
        let check_packages = sensitive_check_state
            .as_ref()
            .unwrap_or(&added_sources_state.packages);
        let previous_record = check_packages.get(&resolved.key);
        for file in &planned.files {
            if sensitive_root_target_reason_with_workspace(
                &project_root_canonical,
                project_ctx.workspace_matcher.as_ref(),
                &file.dest_path,
            )
            .is_none()
            {
                continue;
            }
            if force {
                continue;
            }
            let manifest_path = crate::added_sources_state::manifest_path_for_file(
                &project_root_canonical,
                &file.dest_path,
            );
            let previous_file = previous_record.and_then(|record| record.files.get(&manifest_path));
            let shadowed_by_higher_layer = if let Some(prev_l) = previous_file
                .filter(|f| f.action.is_some())
                .and_then(|f| f.layer)
            {
                let mut shadowed = false;
                'shadow_check: for (pkg, rec) in check_packages {
                    if pkg == &resolved.key {
                        continue;
                    }
                    for (other_path, other_file) in &rec.files {
                        if other_file.action.is_some()
                            && other_file.layer.is_some_and(|l| l > prev_l)
                            && same_physical_manifest_file(
                                &project_root_canonical,
                                other_path,
                                &manifest_path,
                            )?
                        {
                            shadowed = true;
                            break 'shadow_check;
                        }
                    }
                }
                shadowed
            } else {
                false
            };
            let is_unchanged = if !shadowed_by_higher_layer
                && let Some(previous) = previous_file
                && file
                    .dest_path
                    .symlink_metadata()
                    .is_ok_and(|meta| !lpm_common::is_symlink_or_junction(&meta) && meta.is_file())
            {
                let current_digest = crate::added_sources_state::digest_file(&file.dest_path)?;
                let incoming_digest =
                    crate::added_sources_state::digest_bytes(file.content.as_bytes());
                plan::managed_file_matches(Some(previous), Some(current_digest.as_str()))
                    && previous.installed_digest.as_deref() == Some(incoming_digest.as_str())
            } else {
                false
            };
            if is_unchanged {
                planned.owned_unchanged_sensitive.insert(manifest_path);
            } else {
                check_sensitive_root_action(
                    &project_root_canonical,
                    project_ctx.workspace_matcher.as_ref(),
                    &file.dest_path,
                    "write",
                    force,
                )?;
            }
        }
    }

    if total_planned_dep_count > 0 {
        preflight_no_manifest_with_deps(project_dir, no_install_deps, total_planned_dep_count)?;
    }

    // Dry-run preview (matching real conflict, stale-file, and
    // stale-dependency rules, no filesystem writes, no symlink-following reads).
    if dry_run {
        let graph_declared_manifest_paths: HashSet<PathBuf> = planned_items
            .iter()
            .flat_map(|p| p.files.iter())
            .map(|f| {
                crate::added_sources_state::manifest_path_for_file(
                    &project_root_canonical,
                    &f.dest_path,
                )
            })
            .collect();
        let mut preview_state = added_sources_state.clone();
        let mut preview_previous_records: Vec<Option<AddedSourceRecord>> =
            Vec::with_capacity(planned_items.len());
        let mut preview_prev_record_by_id: Vec<HashMap<String, Vec<PathBuf>>> =
            Vec::with_capacity(planned_items.len());
        for planned in &planned_items {
            let resolved = &graph.items[planned.resolved_idx];
            let prev = preview_state.take_package(&resolved.key);
            let mut rec_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
            if let Some(rec) = &prev {
                for path in rec.files.keys() {
                    rec_by_id
                        .entry(portable_manifest_identity(path))
                        .or_default()
                        .push(path.clone());
                }
            }
            preview_prev_record_by_id.push(rec_by_id);
            preview_previous_records.push(prev);
        }
        let mut preview_touched_ids: HashSet<String> = graph_declared_manifest_paths
            .iter()
            .map(|p| portable_manifest_identity(p))
            .collect();
        for rec in preview_previous_records.iter().flatten() {
            for p in rec.files.keys() {
                preview_touched_ids.insert(portable_manifest_identity(p));
            }
        }
        let preview_prev_keys: Vec<&str> = planned_items
            .iter()
            .map(|p| graph.items[p.resolved_idx].key.as_str())
            .collect();
        backfill_layers_for_touched_files(
            &project_root_canonical,
            &preview_touched_ids,
            &mut preview_state.packages,
            &preview_prev_keys,
            &mut preview_previous_records,
        )?;
        let mut preview_other_owners_by_id: HashMap<String, Vec<(String, PathBuf)>> =
            HashMap::new();
        for (other_key, other_rec) in &preview_state.packages {
            for other_path in other_rec.files.keys() {
                preview_other_owners_by_id
                    .entry(portable_manifest_identity(other_path))
                    .or_default()
                    .push((other_key.clone(), other_path.clone()));
            }
        }
        let preview_prev_graph_indexes = build_previous_graph_file_indexes(
            &planned_items,
            &graph.items,
            &preview_previous_records,
            &preview_state.packages,
        );

        let mut preview_manifest_snapshot: Option<(PathBuf, Option<String>)> = None;
        let mut preview_manifest_error: Option<LpmError> = None;
        let mut preview_manifest_missing_error: Option<LpmError> = None;
        let mut preview_manifest_bom_error: Option<LpmError> = None;
        let initial_manifest: Option<serde_json::Value> = {
            let pkg_path = project_dir.join("package.json");
            match lpm_common::read_text_file_capped_nofollow(
                &pkg_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            ) {
                Ok(raw) => {
                    preview_manifest_snapshot = Some((
                        pkg_path,
                        Some(crate::added_sources_state::digest_bytes(raw.as_bytes())),
                    ));
                    // `reconcile_stale_dependencies` strips UTF-8 BOMs and
                    // rewrites `package.json` without a BOM when removing stale
                    // entries, while `handle_dependencies` parses raw JSON.
                    if raw.starts_with('\u{feff}')
                        && let Err(err) = serde_json::from_str::<serde_json::Value>(&raw)
                    {
                        preview_manifest_bom_error = Some(LpmError::PackageJson(format!(
                            "failed to parse package.json: {err}"
                        )));
                    }
                    match serde_json::from_str(lpm_common::strip_utf8_bom_str(&raw)) {
                        Ok(value) => Some(value),
                        Err(err) => {
                            preview_manifest_error = Some(LpmError::PackageJson(format!(
                                "failed to parse package.json: {err}"
                            )));
                            None
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    preview_manifest_snapshot = Some((pkg_path, None));
                    preview_manifest_missing_error = Some(LpmError::PackageJson(format!(
                        "failed to read package.json: {err}"
                    )));
                    None
                }
                Err(err) => {
                    preview_manifest_error = Some(LpmError::PackageJson(format!(
                        "failed to read package.json: {err}"
                    )));
                    None
                }
            }
        };
        let mut preview_manifest: Option<serde_json::Value> = if !no_install_deps {
            initial_manifest.clone()
        } else {
            None
        };

        let mut preview_files_by_item: Vec<Vec<FileAction>> =
            Vec::with_capacity(planned_items.len());
        let mut preview_matched_old_paths: HashSet<PathBuf> = HashSet::new();
        let mut preview_migrated_old_by_item: Vec<HashSet<PathBuf>> =
            vec![HashSet::new(); planned_items.len()];
        let mut preview_written_paths: HashSet<PathBuf> = HashSet::new();
        let mut preview_transferred_from: HashSet<(String, PathBuf)> = HashSet::new();
        #[derive(Clone)]
        enum PreviewTrackedOrigin {
            SyntheticWrite,
            Existing { owner: String, path: PathBuf },
        }
        let mut preview_surviving_tracked: Vec<
            Vec<(PathBuf, AddedSourceFile, PreviewTrackedOrigin)>,
        > = vec![Vec::new(); planned_items.len()];
        let mut preview_virtual_has_local: HashMap<(String, PathBuf), bool> = HashMap::new();
        let validate_preview_file = |owner_key: &str,
                                     path: &Path,
                                     file: &AddedSourceFile,
                                     virtual_local: &HashMap<(String, PathBuf), bool>|
         -> Result<bool, LpmError> {
            if let Some(&v) = virtual_local.get(&(owner_key.to_string(), path.to_path_buf())) {
                return Ok(v);
            }
            let (_, has_local) = super::super::validate_previous_file_provenance_with_local(
                &project_root_canonical,
                owner_key,
                path,
                file,
            )?;
            Ok(has_local)
        };
        for (item_idx, planned) in planned_items.iter().enumerate() {
            let resolved = &graph.items[planned.resolved_idx];
            let previous_record = preview_previous_records[item_idx].clone();
            let rec_by_id = &preview_prev_record_by_id[item_idx];
            let mut preview_files = Vec::with_capacity(planned.files.len());

            for file in &planned.files {
                let manifest_path = crate::added_sources_state::manifest_path_for_file(
                    &project_root_canonical,
                    &file.dest_path,
                );
                let direct_match = match previous_record.as_ref() {
                    Some(record) => find_previous_file_for_dest(
                        &project_root_canonical,
                        record,
                        rec_by_id,
                        &graph_declared_manifest_paths,
                        &manifest_path,
                        &file.dest_path,
                    )?,
                    None => None,
                };
                let transferred_match = if direct_match.is_none() {
                    find_transferred_previous_file(
                        &project_root_canonical,
                        &resolved.key,
                        &preview_prev_graph_indexes,
                        &graph_declared_manifest_paths,
                        &manifest_path,
                        &file.dest_path,
                    )?
                } else {
                    None
                };
                if let Some((old_path, old_owner, _, _)) = &transferred_match {
                    preview_transferred_from.insert((old_owner.clone(), old_path.clone()));
                }
                if let Some((old_path, _, ref kind)) = direct_match
                    && *kind != PreviousFileMatchKind::Exact
                {
                    preview_matched_old_paths.insert(old_path.clone());
                    preview_migrated_old_by_item[item_idx].insert(old_path.clone());
                } else if let Some((old_path, _, _, kind)) = &transferred_match
                    && *kind != PreviousFileMatchKind::Exact
                {
                    preview_matched_old_paths.insert(old_path.clone());
                }
                let previous_file = direct_match
                    .as_ref()
                    .map(|(_, f, _)| *f)
                    .or_else(|| transferred_match.as_ref().map(|(_, _, f, _)| f));

                let current_digest = match std::fs::symlink_metadata(&file.dest_path) {
                    Ok(meta) => {
                        if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
                            return Err(LpmError::SourcePackage(format!(
                                "refusing to overwrite non-regular destination '{}'",
                                lpm_common::sanitize_terminal_inline(&file.display_rel)
                            )));
                        }
                        Some(crate::added_sources_state::digest_file(&file.dest_path)?)
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(LpmError::Io(error)),
                };
                let incoming_digest =
                    crate::added_sources_state::digest_bytes(file.content.as_bytes());
                let migrated_preview_old = direct_match
                    .as_ref()
                    .filter(|(_, _, kind)| *kind != PreviousFileMatchKind::Exact)
                    .map(|(old_path, _, _)| old_path.as_path())
                    .or_else(|| {
                        transferred_match
                            .as_ref()
                            .filter(|(_, _, _, kind)| *kind != PreviousFileMatchKind::Exact)
                            .map(|(old_path, _, _, _)| old_path.as_path())
                    });
                let manifest_id = portable_manifest_identity(&manifest_path);
                let max_other_layer = max_other_owner_layer(
                    &project_root_canonical,
                    &manifest_path,
                    migrated_preview_old,
                    &manifest_id,
                    Some(item_idx),
                    &planned_items,
                    &graph.items,
                    &preview_other_owners_by_id,
                    &preview_state.packages,
                    &preview_previous_records,
                    &preview_prev_record_by_id,
                    &preview_transferred_from,
                )?;
                let my_prev_layer = previous_file
                    .filter(|p| p.action.is_some())
                    .and_then(|p| p.layer);
                let max_layer = max_other_layer.max(my_prev_layer.unwrap_or(0));
                let preview_shadowed = my_prev_layer.is_some_and(|l| max_other_layer > l);
                let other_owner_matches_top =
                    |require_same_origin: bool,
                     expected_digest: &str|
                     -> Result<Option<PathBuf>, LpmError> {
                        let item_name_trimmed = resolved.item.name.trim();
                        let Some(cands) = preview_other_owners_by_id.get(&manifest_id) else {
                            return Ok(None);
                        };
                        for (other_key, other_path) in cands {
                            let Some(other_rec) = preview_state.packages.get(other_key) else {
                                continue;
                            };
                            if require_same_origin
                                && ((resolved.key.starts_with('@') && other_key.starts_with('@'))
                                    || !other_rec.source.as_ref().is_some_and(|src| {
                                        src.kind == "shadcn"
                                            && src.url == resolved.redacted_url
                                            && src.item_name.as_deref() == Some(item_name_trimmed)
                                    }))
                            {
                                continue;
                            }
                            let Some(other_file) = other_rec.files.get(other_path) else {
                                continue;
                            };
                            if other_file.action.is_none()
                                || other_file.layer != Some(max_layer)
                                || other_file.installed_digest.as_deref() != Some(expected_digest)
                            {
                                continue;
                            }
                            if other_path == &manifest_path
                                || migrated_preview_old == Some(other_path.as_path())
                                || same_physical_manifest_file(
                                    &project_root_canonical,
                                    other_path,
                                    &manifest_path,
                                )?
                            {
                                return Ok(Some(other_path.clone()));
                            }
                        }
                        Ok(None)
                    };
                let same_origin_manifest_path = if previous_file.is_none() {
                    current_digest
                        .as_deref()
                        .map(|disk_digest| other_owner_matches_top(true, disk_digest))
                        .transpose()?
                        .flatten()
                } else {
                    None
                };
                let same_origin_managed = same_origin_manifest_path.is_some();
                let co_owned_unchanged = previous_file.is_none()
                    && current_digest.as_deref() == Some(incoming_digest.as_str())
                    && other_owner_matches_top(false, &incoming_digest)?.is_some();
                let managed = (!preview_shadowed
                    && plan::managed_file_matches(previous_file, current_digest.as_deref()))
                    || same_origin_managed
                    || co_owned_unchanged;
                // Matches real delivery: managed unchanged files always skip;
                // `--force` overwrites unmanaged files even if byte-identical;
                // non-force unmanaged byte-identical files skip.
                let action = if current_digest.is_none() {
                    "create"
                } else if managed && current_digest.as_deref() == Some(incoming_digest.as_str()) {
                    "skip"
                } else if force || managed {
                    "overwrite"
                } else if current_digest.as_deref() == Some(incoming_digest.as_str())
                    || yes
                    || json_output
                    || !is_tty
                {
                    "skip"
                } else {
                    "conflict"
                };
                if matches!(action, "create" | "overwrite") {
                    if let Some(existing_mp) = &same_origin_manifest_path {
                        if let Some(cands) = preview_other_owners_by_id.get(&manifest_id) {
                            for (other_key, other_path) in cands {
                                let Some(other_file) = preview_state
                                    .packages
                                    .get(other_key)
                                    .and_then(|r| r.files.get(other_path))
                                else {
                                    continue;
                                };
                                if other_file.layer == Some(max_layer)
                                    && other_file.installed_digest == current_digest
                                    && (other_path == existing_mp
                                        || other_path == &manifest_path
                                        || same_physical_manifest_file(
                                            &project_root_canonical,
                                            other_path,
                                            existing_mp,
                                        )?)
                                    && let Some(other_mut) = preview_state
                                        .packages
                                        .get_mut(other_key)
                                        .and_then(|r| r.files.get_mut(other_path))
                                {
                                    other_mut.installed_digest = Some(incoming_digest.clone());
                                }
                            }
                        }
                        preview_written_paths.insert(manifest_path.clone());
                        preview_written_paths.insert(existing_mp.clone());
                        preview_surviving_tracked[item_idx].push((
                            existing_mp.clone(),
                            AddedSourceFile {
                                source: Some(PathBuf::from(&file.source_path)),
                                installed_digest: Some(incoming_digest),
                                action: Some(AddedSourceFileAction::Create),
                                backup_path: None,
                                backup_digest: None,
                                backup_mode: None,
                                layer: Some(max_layer),
                            },
                            PreviewTrackedOrigin::SyntheticWrite,
                        ));
                    } else {
                        let prev_match_owner_and_path: Option<(
                            &str,
                            &Path,
                            &AddedSourceFile,
                            bool,
                        )> = if let Some((old_path, old_file, _)) = &direct_match {
                            Some((resolved.key.as_str(), old_path.as_path(), *old_file, false))
                        } else if let Some((old_path, old_owner, old_file, _)) = &transferred_match
                        {
                            Some((old_owner.as_str(), old_path.as_path(), old_file, true))
                        } else {
                            None
                        };
                        let mut preview_relinked = false;
                        let mut preview_relink_joins_top = false;
                        if let Some((prev_owner, prev_old_path, prev_f, is_transferred)) =
                            prev_match_owner_and_path
                        {
                            if let Some(prev_act) = prev_f.action
                                && let Some(my_l) = prev_f.layer
                            {
                                enum PreviewRelinkPeer {
                                    OutOfGraph { pkg_key: String, path: PathBuf },
                                    InGraphPrev { other_idx: usize, path: PathBuf },
                                }
                                type PreviewRelinkOwner = (
                                    PreviewRelinkPeer,
                                    String,
                                    PathBuf,
                                    u64,
                                    AddedSourceFileAction,
                                    Option<String>,
                                    Option<String>,
                                    AddedSourceFile,
                                );
                                let mut other_owners: Vec<PreviewRelinkOwner> = Vec::new();
                                if let Some(cands) = preview_other_owners_by_id.get(&manifest_id) {
                                    for (other_key, other_path) in cands {
                                        let Some(f) = preview_state
                                            .packages
                                            .get(other_key)
                                            .and_then(|r| r.files.get(other_path))
                                        else {
                                            continue;
                                        };
                                        let Some(act) = f.action else {
                                            continue;
                                        };
                                        let same_file = other_path == &manifest_path
                                            || migrated_preview_old == Some(other_path.as_path())
                                            || same_physical_manifest_file(
                                                &project_root_canonical,
                                                other_path,
                                                &manifest_path,
                                            )?;
                                        if same_file {
                                            other_owners.push((
                                                PreviewRelinkPeer::OutOfGraph {
                                                    pkg_key: other_key.clone(),
                                                    path: other_path.clone(),
                                                },
                                                other_key.clone(),
                                                other_path.clone(),
                                                f.layer.unwrap_or(0),
                                                act,
                                                f.installed_digest.clone(),
                                                f.backup_digest.clone(),
                                                f.clone(),
                                            ));
                                        }
                                    }
                                }
                                for (other_idx, prev_rec) in
                                    preview_previous_records.iter().enumerate()
                                {
                                    if other_idx == item_idx {
                                        continue;
                                    }
                                    let Some(rec) = prev_rec.as_ref() else {
                                        continue;
                                    };
                                    let Some(paths) =
                                        preview_prev_record_by_id[other_idx].get(&manifest_id)
                                    else {
                                        continue;
                                    };
                                    let other_owner_key =
                                        &graph.items[planned_items[other_idx].resolved_idx].key;
                                    for other_path in paths {
                                        if preview_transferred_from.contains(&(
                                            other_owner_key.clone(),
                                            other_path.clone(),
                                        )) || (is_transferred
                                            && other_owner_key.as_str() == prev_owner
                                            && other_path == prev_old_path)
                                        {
                                            continue;
                                        }
                                        let Some(f) = rec.files.get(other_path) else {
                                            continue;
                                        };
                                        let Some(act) = f.action else {
                                            continue;
                                        };
                                        let same_file = other_path == &manifest_path
                                            || migrated_preview_old == Some(other_path.as_path())
                                            || same_physical_manifest_file(
                                                &project_root_canonical,
                                                other_path,
                                                &manifest_path,
                                            )?;
                                        if same_file {
                                            other_owners.push((
                                                PreviewRelinkPeer::InGraphPrev {
                                                    other_idx,
                                                    path: other_path.clone(),
                                                },
                                                other_owner_key.clone(),
                                                other_path.clone(),
                                                f.layer.unwrap_or(0),
                                                act,
                                                f.installed_digest.clone(),
                                                f.backup_digest.clone(),
                                                f.clone(),
                                            ));
                                        }
                                    }
                                }
                                let has_other_at_my_layer = other_owners
                                    .iter()
                                    .any(|(_, _, _, l, _, _, _, _)| *l == my_l);
                                let needs_relink =
                                    preview_shadowed || (!managed && has_other_at_my_layer);
                                if needs_relink {
                                    preview_relinked = true;
                                    let prev_has_local = validate_preview_file(
                                        prev_owner,
                                        prev_old_path,
                                        prev_f,
                                        &preview_virtual_has_local,
                                    )?;
                                    let mut same_layer_peers: Vec<usize> = other_owners
                                        .iter()
                                        .enumerate()
                                        .filter(|(_, (_, _, _, l, _, _, _, _))| *l == my_l)
                                        .map(|(i, _)| i)
                                        .collect();
                                    same_layer_peers.sort_by(|&a, &b| {
                                        (&other_owners[a].1, &other_owners[a].2)
                                            .cmp(&(&other_owners[b].1, &other_owners[b].2))
                                    });
                                    let mutate_preview_target =
                                        |peer: &PreviewRelinkPeer,
                                         out_state: &mut crate::added_sources_state::AddedSourcesState,
                                         in_prevs: &mut [Option<AddedSourceRecord>],
                                         update: &dyn Fn(&mut AddedSourceFile)| {
                                            match peer {
                                                PreviewRelinkPeer::OutOfGraph { pkg_key, path } => {
                                                    if let Some(f) = out_state
                                                        .packages
                                                        .get_mut(pkg_key)
                                                        .and_then(|r| r.files.get_mut(path))
                                                    {
                                                        update(f);
                                                    }
                                                }
                                                PreviewRelinkPeer::InGraphPrev {
                                                    other_idx,
                                                    path,
                                                } => {
                                                    if let Some(f) = in_prevs[*other_idx]
                                                        .as_mut()
                                                        .and_then(|r| r.files.get_mut(path))
                                                    {
                                                        update(f);
                                                    }
                                                }
                                            }
                                        };
                                    if !same_layer_peers.is_empty() {
                                        if prev_act == AddedSourceFileAction::Overwrite {
                                            if let Some(&peer_i) =
                                                same_layer_peers.iter().find(|&&i| {
                                                    other_owners[i].4
                                                        == AddedSourceFileAction::Create
                                                })
                                            {
                                                let dst_key = other_owners[peer_i].1.clone();
                                                let dst_path = other_owners[peer_i].2.clone();
                                                let _ = validate_preview_file(
                                                    &dst_key,
                                                    &dst_path,
                                                    &other_owners[peer_i].7,
                                                    &preview_virtual_has_local,
                                                )?;
                                                let new_bp =
                                                    crate::added_sources_state::backup_path_for_file(
                                                        &dst_key, &dst_path,
                                                    );
                                                mutate_preview_target(
                                                    &other_owners[peer_i].0,
                                                    &mut preview_state,
                                                    &mut preview_previous_records,
                                                    &|f| {
                                                        f.action =
                                                            Some(AddedSourceFileAction::Overwrite);
                                                        f.backup_path = Some(new_bp.clone());
                                                        f.backup_digest =
                                                            prev_f.backup_digest.clone();
                                                        f.backup_mode = prev_f.backup_mode;
                                                    },
                                                );
                                                preview_virtual_has_local
                                                    .insert((dst_key, dst_path), prev_has_local);
                                            } else if let Some(&peer_i) =
                                                same_layer_peers.iter().find(|&&i| {
                                                    other_owners[i].4
                                                        == AddedSourceFileAction::Overwrite
                                                        && other_owners[i].6 == prev_f.backup_digest
                                                })
                                            {
                                                let peer_local = validate_preview_file(
                                                    &other_owners[peer_i].1,
                                                    &other_owners[peer_i].2,
                                                    &other_owners[peer_i].7,
                                                    &preview_virtual_has_local,
                                                )?;
                                                let dst_key = other_owners[peer_i].1.clone();
                                                let dst_path = other_owners[peer_i].2.clone();
                                                mutate_preview_target(
                                                    &other_owners[peer_i].0,
                                                    &mut preview_state,
                                                    &mut preview_previous_records,
                                                    &|f| {
                                                        f.backup_mode =
                                                            f.backup_mode.or(prev_f.backup_mode);
                                                    },
                                                );
                                                preview_virtual_has_local.insert(
                                                    (dst_key, dst_path),
                                                    prev_has_local || peer_local,
                                                );
                                            } else {
                                                return Err(LpmError::SourcePackage(format!(
                                                    "source state has conflicting overwrite backups at the same layer for '{}'",
                                                    manifest_path.display()
                                                )));
                                            }
                                        }
                                    } else if let Some(next_l) = other_owners
                                        .iter()
                                        .filter(|(_, _, _, l, _, _, _, _)| *l > my_l)
                                        .map(|(_, _, _, l, _, _, _, _)| *l)
                                        .min()
                                    {
                                        let next_overwrites: Vec<usize> = other_owners
                                            .iter()
                                            .enumerate()
                                            .filter(|(_, (_, _, _, l, act, _, _, _))| {
                                                *l == next_l
                                                    && *act == AddedSourceFileAction::Overwrite
                                            })
                                            .map(|(i, _)| i)
                                            .collect();
                                        if next_overwrites.len() > 1 {
                                            return Err(LpmError::SourcePackage(format!(
                                                "source state has an ambiguous overwrite chain for '{}'",
                                                manifest_path.display()
                                            )));
                                        }
                                        if next_overwrites.len() == 1 {
                                            let succ_i = next_overwrites[0];
                                            let dst_key = other_owners[succ_i].1.clone();
                                            let dst_path = other_owners[succ_i].2.clone();
                                            if prev_act == AddedSourceFileAction::Overwrite
                                                && other_owners[succ_i].6 == prev_f.backup_digest
                                            {
                                                let succ_local = validate_preview_file(
                                                    &dst_key,
                                                    &dst_path,
                                                    &other_owners[succ_i].7,
                                                    &preview_virtual_has_local,
                                                )?;
                                                let prefer_src = other_owners[succ_i].6
                                                    == prev_f.installed_digest;
                                                mutate_preview_target(
                                                    &other_owners[succ_i].0,
                                                    &mut preview_state,
                                                    &mut preview_previous_records,
                                                    &|f| {
                                                        f.backup_mode = if prefer_src {
                                                            prev_f.backup_mode.or(f.backup_mode)
                                                        } else {
                                                            f.backup_mode.or(prev_f.backup_mode)
                                                        };
                                                    },
                                                );
                                                preview_virtual_has_local.insert(
                                                    (dst_key, dst_path),
                                                    prev_has_local || succ_local,
                                                );
                                            } else if other_owners[succ_i].6
                                                == prev_f.installed_digest
                                            {
                                                let _ = validate_preview_file(
                                                    &dst_key,
                                                    &dst_path,
                                                    &other_owners[succ_i].7,
                                                    &preview_virtual_has_local,
                                                )?;
                                                match prev_act {
                                                    AddedSourceFileAction::Overwrite => {
                                                        let new_bp = crate::added_sources_state::backup_path_for_file(
                                                            &dst_key, &dst_path,
                                                        );
                                                        mutate_preview_target(
                                                            &other_owners[succ_i].0,
                                                            &mut preview_state,
                                                            &mut preview_previous_records,
                                                            &|f| {
                                                                f.action = Some(
                                                                    AddedSourceFileAction::Overwrite,
                                                                );
                                                                f.backup_path =
                                                                    Some(new_bp.clone());
                                                                f.backup_digest =
                                                                    prev_f.backup_digest.clone();
                                                                f.backup_mode = prev_f.backup_mode;
                                                            },
                                                        );
                                                        preview_virtual_has_local.insert(
                                                            (dst_key, dst_path),
                                                            prev_has_local,
                                                        );
                                                    }
                                                    AddedSourceFileAction::Create => {
                                                        mutate_preview_target(
                                                            &other_owners[succ_i].0,
                                                            &mut preview_state,
                                                            &mut preview_previous_records,
                                                            &|f| {
                                                                f.action = Some(
                                                                    AddedSourceFileAction::Create,
                                                                );
                                                                f.backup_path = None;
                                                                f.backup_digest = None;
                                                                f.backup_mode = None;
                                                            },
                                                        );
                                                        preview_virtual_has_local
                                                            .insert((dst_key, dst_path), false);
                                                    }
                                                }
                                            }
                                        } else if prev_act == AddedSourceFileAction::Overwrite
                                            && let Some(target_i) = other_owners
                                                .iter()
                                                .enumerate()
                                                .filter(|(_, (_, _, _, l, act, _, _, _))| {
                                                    *l == next_l
                                                        && *act == AddedSourceFileAction::Create
                                                })
                                                .min_by(|(_, a), (_, b)| {
                                                    (&a.1, &a.2).cmp(&(&b.1, &b.2))
                                                })
                                                .map(|(i, _)| i)
                                        {
                                            let dst_key = other_owners[target_i].1.clone();
                                            let dst_path = other_owners[target_i].2.clone();
                                            let _ = validate_preview_file(
                                                &dst_key,
                                                &dst_path,
                                                &other_owners[target_i].7,
                                                &preview_virtual_has_local,
                                            )?;
                                            let new_bp =
                                                crate::added_sources_state::backup_path_for_file(
                                                    &dst_key, &dst_path,
                                                );
                                            mutate_preview_target(
                                                &other_owners[target_i].0,
                                                &mut preview_state,
                                                &mut preview_previous_records,
                                                &|f| {
                                                    f.action =
                                                        Some(AddedSourceFileAction::Overwrite);
                                                    f.backup_path = Some(new_bp.clone());
                                                    f.backup_digest = prev_f.backup_digest.clone();
                                                    f.backup_mode = prev_f.backup_mode;
                                                },
                                            );
                                            preview_virtual_has_local
                                                .insert((dst_key, dst_path), prev_has_local);
                                        }
                                    }
                                    if current_digest.as_deref() == Some(incoming_digest.as_str())
                                        && other_owners.iter().any(|(_, _, _, l, _, d, _, _)| {
                                            *l == max_layer
                                                && d.as_deref() == current_digest.as_deref()
                                        })
                                    {
                                        preview_relink_joins_top = true;
                                    }
                                } else {
                                    let _ = validate_preview_file(
                                        prev_owner,
                                        prev_old_path,
                                        prev_f,
                                        &preview_virtual_has_local,
                                    )?;
                                }
                            } else if prev_f.action.is_some() {
                                let _ = validate_preview_file(
                                    prev_owner,
                                    prev_old_path,
                                    prev_f,
                                    &preview_virtual_has_local,
                                )?;
                            } else if prev_f.backup_path.is_some()
                                || prev_f.backup_digest.is_some()
                                || prev_f.backup_mode.is_some()
                            {
                                return Err(LpmError::SourcePackage(format!(
                                    "source state for '{}' has backup metadata without overwrite ownership",
                                    manifest_path.display()
                                )));
                            }
                        }
                        let (written_file, written_origin) = if preview_relink_joins_top {
                            (
                                AddedSourceFile {
                                    source: Some(PathBuf::from(&file.source_path)),
                                    installed_digest: Some(incoming_digest),
                                    action: Some(AddedSourceFileAction::Create),
                                    backup_path: None,
                                    backup_digest: None,
                                    backup_mode: None,
                                    layer: Some(max_layer),
                                },
                                PreviewTrackedOrigin::SyntheticWrite,
                            )
                        } else if !preview_relinked
                            && let Some((prev_owner, prev_old_path, prev_f, _)) =
                                prev_match_owner_and_path
                            && prev_f.action.is_some()
                        {
                            if managed && !preview_shadowed {
                                let mut renamed_peers: Vec<(String, PathBuf, PathBuf, bool)> =
                                    Vec::new();
                                if let Some(cands) = preview_other_owners_by_id.get(&manifest_id) {
                                    for (other_key, other_path) in cands {
                                        let Some(other_file) = preview_state
                                            .packages
                                            .get(other_key)
                                            .and_then(|r| r.files.get(other_path))
                                        else {
                                            continue;
                                        };
                                        if other_file.layer != Some(max_layer)
                                            || other_file.installed_digest != current_digest
                                        {
                                            continue;
                                        }
                                        let same_phys = other_path == &manifest_path
                                            || migrated_preview_old == Some(other_path.as_path())
                                            || same_physical_manifest_file(
                                                &project_root_canonical,
                                                other_path,
                                                &manifest_path,
                                            )?;
                                        if !same_phys {
                                            continue;
                                        }
                                        if migrated_preview_old.is_some()
                                            && other_path != &manifest_path
                                            && other_file.action
                                                == Some(AddedSourceFileAction::Overwrite)
                                        {
                                            let peer_has_local = validate_preview_file(
                                                other_key,
                                                other_path,
                                                other_file,
                                                &preview_virtual_has_local,
                                            )?;
                                            renamed_peers.push((
                                                other_key.clone(),
                                                other_path.clone(),
                                                manifest_path.clone(),
                                                peer_has_local,
                                            ));
                                        } else if migrated_preview_old.is_some()
                                            && other_path != &manifest_path
                                        {
                                            renamed_peers.push((
                                                other_key.clone(),
                                                other_path.clone(),
                                                manifest_path.clone(),
                                                false,
                                            ));
                                        } else if let Some(other_mut) = preview_state
                                            .packages
                                            .get_mut(other_key)
                                            .and_then(|r| r.files.get_mut(other_path))
                                        {
                                            other_mut.installed_digest =
                                                Some(incoming_digest.clone());
                                        }
                                    }
                                }
                                for (other_key, old_p, new_p, peer_has_local) in renamed_peers {
                                    if let Some(rec) = preview_state.packages.get_mut(&other_key)
                                        && let Some(mut moved) = rec.files.remove(&old_p)
                                    {
                                        moved.installed_digest = Some(incoming_digest.clone());
                                        if moved.action == Some(AddedSourceFileAction::Overwrite) {
                                            moved.backup_path = Some(
                                                crate::added_sources_state::backup_path_for_file(
                                                    &other_key, &new_p,
                                                ),
                                            );
                                            preview_virtual_has_local.insert(
                                                (other_key.clone(), new_p.clone()),
                                                peer_has_local,
                                            );
                                        }
                                        rec.files.insert(new_p.clone(), moved);
                                        if let Some(cands) =
                                            preview_other_owners_by_id.get_mut(&manifest_id)
                                        {
                                            for (ck, cp) in cands.iter_mut() {
                                                if ck == &other_key && cp == &old_p {
                                                    *cp = new_p.clone();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let mut kept = prev_f.clone();
                            kept.source = Some(PathBuf::from(&file.source_path));
                            kept.installed_digest = Some(incoming_digest);
                            kept.layer = Some(prev_f.layer.unwrap_or_else(|| max_layer.max(1)));
                            (
                                kept,
                                PreviewTrackedOrigin::Existing {
                                    owner: prev_owner.to_string(),
                                    path: prev_old_path.to_path_buf(),
                                },
                            )
                        } else {
                            let next_l = checked_next_layer(max_layer)?;
                            let (act, bp, bd) = if current_digest.is_some() {
                                (
                                    AddedSourceFileAction::Overwrite,
                                    Some(crate::added_sources_state::backup_path_for_file(
                                        &resolved.key,
                                        &manifest_path,
                                    )),
                                    current_digest.clone(),
                                )
                            } else {
                                (AddedSourceFileAction::Create, None, None)
                            };
                            (
                                AddedSourceFile {
                                    source: Some(PathBuf::from(&file.source_path)),
                                    installed_digest: Some(incoming_digest),
                                    action: Some(act),
                                    backup_path: bp,
                                    backup_digest: bd,
                                    backup_mode: None,
                                    layer: Some(next_l),
                                },
                                PreviewTrackedOrigin::SyntheticWrite,
                            )
                        };
                        preview_surviving_tracked[item_idx].push((
                            manifest_path.clone(),
                            written_file,
                            written_origin,
                        ));
                        preview_written_paths.insert(manifest_path.clone());
                    }
                } else if co_owned_unchanged || same_origin_managed {
                    preview_surviving_tracked[item_idx].push((
                        manifest_path.clone(),
                        AddedSourceFile {
                            source: Some(PathBuf::from(&file.source_path)),
                            installed_digest: Some(incoming_digest),
                            action: Some(AddedSourceFileAction::Create),
                            backup_path: None,
                            backup_digest: None,
                            backup_mode: None,
                            layer: Some(max_layer),
                        },
                        PreviewTrackedOrigin::SyntheticWrite,
                    ));
                } else if let Some(prev_f) = previous_file
                    && prev_f.action.is_some()
                {
                    let case_only_rename_from = match &direct_match {
                        Some((_, _, PreviousFileMatchKind::SameFileNeedsRename(actual_rel))) => {
                            Some(actual_rel.clone())
                        }
                        _ => match &transferred_match {
                            Some((
                                _,
                                _,
                                _,
                                PreviousFileMatchKind::SameFileNeedsRename(actual_rel),
                            )) => Some(actual_rel.clone()),
                            _ => None,
                        },
                    };
                    let kept_path = case_only_rename_from.unwrap_or_else(|| manifest_path.clone());
                    let (orig_owner, orig_path, matched_old_path) =
                        if let Some((old_path, old_owner, old_file, _)) = &transferred_match {
                            let _ = validate_preview_file(
                                old_owner,
                                old_path,
                                old_file,
                                &preview_virtual_has_local,
                            )?;
                            (
                                old_owner.clone(),
                                old_path.clone(),
                                Some(old_path.as_path()),
                            )
                        } else if let Some((old_path, old_file, _)) = &direct_match {
                            if managed || **old_path != kept_path {
                                let _ = validate_preview_file(
                                    &resolved.key,
                                    old_path,
                                    old_file,
                                    &preview_virtual_has_local,
                                )?;
                            }
                            (
                                resolved.key.clone(),
                                old_path.to_path_buf(),
                                Some(old_path.as_path()),
                            )
                        } else {
                            (resolved.key.clone(), manifest_path.clone(), None)
                        };
                    let co_owner_target = if managed && migrated_preview_old.is_some() {
                        Some(manifest_path.as_path())
                    } else if !managed
                        && !preview_shadowed
                        && migrated_preview_old.is_some()
                        && matched_old_path.is_some_and(|op| op != kept_path.as_path())
                    {
                        Some(kept_path.as_path())
                    } else {
                        None
                    };
                    if let Some(target_p) = co_owner_target {
                        let mut renamed_peers: Vec<(String, PathBuf, PathBuf, bool)> = Vec::new();
                        if let Some(cands) = preview_other_owners_by_id.get(&manifest_id) {
                            for (other_key, other_path) in cands {
                                if other_path == target_p {
                                    continue;
                                }
                                let Some(other_file) = preview_state
                                    .packages
                                    .get(other_key)
                                    .and_then(|r| r.files.get(other_path))
                                else {
                                    continue;
                                };
                                if other_file.layer == Some(max_layer)
                                    && other_file.installed_digest == current_digest
                                    && (migrated_preview_old == Some(other_path.as_path())
                                        || same_physical_manifest_file(
                                            &project_root_canonical,
                                            other_path,
                                            &manifest_path,
                                        )?)
                                {
                                    let peer_has_local = if other_file.action
                                        == Some(AddedSourceFileAction::Overwrite)
                                    {
                                        validate_preview_file(
                                            other_key,
                                            other_path,
                                            other_file,
                                            &preview_virtual_has_local,
                                        )?
                                    } else {
                                        false
                                    };
                                    renamed_peers.push((
                                        other_key.clone(),
                                        other_path.clone(),
                                        target_p.to_path_buf(),
                                        peer_has_local,
                                    ));
                                }
                            }
                        }
                        for (other_key, old_p, new_p, peer_has_local) in renamed_peers {
                            if let Some(rec) = preview_state.packages.get_mut(&other_key)
                                && let Some(mut moved) = rec.files.remove(&old_p)
                            {
                                if moved.action == Some(AddedSourceFileAction::Overwrite) {
                                    moved.backup_path =
                                        Some(crate::added_sources_state::backup_path_for_file(
                                            &other_key, &new_p,
                                        ));
                                    preview_virtual_has_local
                                        .insert((other_key.clone(), new_p.clone()), peer_has_local);
                                }
                                rec.files.insert(new_p.clone(), moved);
                                if let Some(cands) =
                                    preview_other_owners_by_id.get_mut(&manifest_id)
                                {
                                    for (ck, cp) in cands.iter_mut() {
                                        if ck == &other_key && cp == &old_p {
                                            *cp = new_p.clone();
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let mut kept = prev_f.clone();
                    kept.layer = Some(prev_f.layer.unwrap_or_else(|| max_layer.max(1)));
                    let skip_tracked_path = if managed {
                        manifest_path.clone()
                    } else {
                        kept_path
                    };
                    preview_surviving_tracked[item_idx].push((
                        skip_tracked_path,
                        kept,
                        PreviewTrackedOrigin::Existing {
                            owner: orig_owner,
                            path: orig_path,
                        },
                    ));
                }
                preview_files.push(FileAction {
                    path: file.display_rel.clone(),
                    action,
                });
            }

            if !planned.missing_env_keys.is_empty() {
                preview_files.push(FileAction {
                    path: ".env.local".to_string(),
                    action: if existing_env_file.is_some() {
                        "append"
                    } else {
                        "create"
                    },
                });
            }
            preview_files_by_item.push(preview_files);
        }

        let sorted_preview_declared: BTreeSet<PathBuf> =
            graph_declared_manifest_paths.iter().cloned().collect();
        let mut preview_decl_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for p in &sorted_preview_declared {
            preview_decl_by_id
                .entry(portable_manifest_identity(p))
                .or_default()
                .push(p.clone());
        }
        let mut preview_alias_of_declared: HashMap<PathBuf, PathBuf> = HashMap::new();
        for prev in preview_previous_records.iter().flatten() {
            for old_path in prev.files.keys() {
                if graph_declared_manifest_paths.contains(old_path) {
                    continue;
                }
                if let Some(cands) = preview_decl_by_id.get(&portable_manifest_identity(old_path)) {
                    for decl_path in cands {
                        if same_physical_manifest_file(
                            &project_root_canonical,
                            old_path,
                            decl_path,
                        )? {
                            preview_alias_of_declared.insert(old_path.clone(), decl_path.clone());
                            break;
                        }
                    }
                }
            }
        }
        let mut preview_declared_paths = graph_declared_manifest_paths;
        preview_declared_paths.extend(preview_matched_old_paths);
        preview_declared_paths.extend(preview_alias_of_declared.keys().cloned());

        let is_shared_by_others_preview = |path: &Path| -> Result<bool, LpmError> {
            let id = portable_manifest_identity(path);
            let Some(cands) = preview_other_owners_by_id.get(&id) else {
                return Ok(false);
            };
            for (_, out_path) in cands {
                if same_physical_manifest_file(&project_root_canonical, out_path, path)? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        let preview_has_local_backup =
            |owner_key: &str, path: &Path, file: &AddedSourceFile| -> Result<bool, LpmError> {
                if let Some(&v) =
                    preview_virtual_has_local.get(&(owner_key.to_string(), path.to_path_buf()))
                {
                    return Ok(v);
                }
                if file.action == Some(AddedSourceFileAction::Create)
                    && (file.backup_path.is_some()
                        || file.backup_digest.is_some()
                        || file.backup_mode.is_some())
                {
                    return Err(LpmError::SourcePackage(format!(
                        "source state for '{}' has backup metadata without overwrite ownership",
                        path.display()
                    )));
                }
                if file.action != Some(AddedSourceFileAction::Overwrite) {
                    return Ok(false);
                }
                if file.backup_mode.is_some_and(|mode| mode & !0o7777 != 0) {
                    return Err(LpmError::SourcePackage(format!(
                        "source state for '{}' has an invalid backup mode",
                        path.display()
                    )));
                }
                let bp = file.backup_path.as_deref().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "source state for '{}' is missing its overwrite backup",
                        path.display()
                    ))
                })?;
                let rel =
                    crate::added_sources_state::validate_recorded_backup_path(owner_key, path, bp)?;
                let digest = file.backup_digest.as_deref().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "source overwrite backup '{}' has no recorded backup integrity",
                        rel.display()
                    ))
                })?;
                Ok(crate::added_sources_state::local_backup(
                    &project_root_canonical,
                    &rel,
                    Some(digest),
                )?
                .is_some())
            };

        // Mirror Pre-Pass-2 ascending-layer reduction on `preview_declared_paths`
        // so dry-run predicts exact restores/removes/preserves for multi-layer
        // drops, co-owned top-layer drops, out-of-graph lower owners, and
        // `Elsewhere` backups. Backup validation is evaluated lazily only when a
        // transfer, downgrade, or restore actually runs.
        let mut preview_dropped_entries: Vec<(usize, PathBuf, AddedSourceFile, Option<bool>)> =
            Vec::new();
        for (item_idx, prev) in preview_previous_records.iter().enumerate() {
            let Some(rec) = prev.as_ref() else {
                continue;
            };
            let owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
            for (old_path, old_file) in &rec.files {
                if old_file.action.is_none()
                    || !preview_declared_paths.contains(old_path)
                    || preview_migrated_old_by_item[item_idx].contains(old_path)
                    || preview_transferred_from.contains(&(owner_key.clone(), old_path.clone()))
                {
                    continue;
                }
                let canonical_decl = preview_alias_of_declared.get(old_path).unwrap_or(old_path);
                let item_still_declares = planned_items[item_idx].files.iter().any(|f| {
                    let mp = crate::added_sources_state::manifest_path_for_file(
                        &project_root_canonical,
                        &f.dest_path,
                    );
                    &mp == canonical_decl
                });
                if item_still_declares {
                    continue;
                }
                preview_dropped_entries.push((
                    item_idx,
                    old_path.clone(),
                    old_file.clone(),
                    preview_virtual_has_local
                        .get(&(owner_key.clone(), old_path.clone()))
                        .copied(),
                ));
            }
        }
        preview_dropped_entries.sort_by(|(ia, pa, fa, _), (ib, pb, fb, _)| {
            let la = fa.layer.unwrap_or(0);
            let lb = fb.layer.unwrap_or(0);
            let ow_a = u8::from(fa.action == Some(AddedSourceFileAction::Overwrite));
            let ow_b = u8::from(fb.action == Some(AddedSourceFileAction::Overwrite));
            let ka = &graph.items[planned_items[*ia].resolved_idx].key;
            let kb = &graph.items[planned_items[*ib].resolved_idx].key;
            (la, ow_a, ka, pa).cmp(&(lb, ow_b, kb, pb))
        });

        let mut preview_surviving_by_id: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
        for (other_idx, files) in preview_surviving_tracked.iter().enumerate() {
            for (file_idx, (p, _, _)) in files.iter().enumerate() {
                preview_surviving_by_id
                    .entry(portable_manifest_identity(p))
                    .or_default()
                    .push((other_idx, file_idx));
            }
        }
        let mut preview_dropped_by_id: HashMap<String, Vec<usize>> = HashMap::new();
        for (drop_idx, (_, p, _, _)) in preview_dropped_entries.iter().enumerate() {
            preview_dropped_by_id
                .entry(portable_manifest_identity(p))
                .or_default()
                .push(drop_idx);
        }

        enum PreviewPrePass2Target {
            Surviving { other_idx: usize, file_idx: usize },
            PendingDrop { drop_idx: usize },
            OutOfGraph { pkg_key: String, path: PathBuf },
        }
        let mut preview_dropped_resolved = vec![false; preview_dropped_entries.len()];
        let mut preview_prepass2_mutated_local: HashMap<(String, PathBuf), bool> = HashMap::new();
        let mut preview_top_layer_dropped_for_pass2: HashMap<
            (usize, PathBuf),
            (AddedSourceFile, Option<bool>),
        > = HashMap::new();
        for drop_idx in 0..preview_dropped_entries.len() {
            let (item_idx, old_path, old_file, old_has_local) =
                preview_dropped_entries[drop_idx].clone();
            let Some(old_action) = old_file.action else {
                preview_dropped_resolved[drop_idx] = true;
                continue;
            };
            let old_owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
            let my_l = old_file.layer.unwrap_or(0);
            let canonical_decl = preview_alias_of_declared
                .get(&old_path)
                .unwrap_or(&old_path);
            let old_id = portable_manifest_identity(&old_path);

            let mut other_targets: Vec<(
                PreviewPrePass2Target,
                String,
                u64,
                AddedSourceFileAction,
                Option<String>,
            )> = Vec::new();
            if let Some(cands) = preview_surviving_by_id.get(&old_id) {
                for &(other_idx, file_idx) in cands {
                    if other_idx == item_idx {
                        continue;
                    }
                    let (p, f, _) = &preview_surviving_tracked[other_idx][file_idx];
                    let Some(act) = f.action else {
                        continue;
                    };
                    if p == &old_path
                        || p == canonical_decl
                        || same_physical_manifest_file(&project_root_canonical, p, &old_path)?
                    {
                        let other_key = &graph.items[planned_items[other_idx].resolved_idx].key;
                        other_targets.push((
                            PreviewPrePass2Target::Surviving {
                                other_idx,
                                file_idx,
                            },
                            other_key.clone(),
                            f.layer.unwrap_or(0),
                            act,
                            f.backup_digest.clone(),
                        ));
                    }
                }
            }
            if let Some(cands) = preview_dropped_by_id.get(&old_id) {
                for &other_drop_idx in cands {
                    if other_drop_idx == drop_idx || preview_dropped_resolved[other_drop_idx] {
                        continue;
                    }
                    let (other_item_idx, other_path, other_file, _) =
                        &preview_dropped_entries[other_drop_idx];
                    let Some(act) = other_file.action else {
                        continue;
                    };
                    let other_canonical = preview_alias_of_declared
                        .get(other_path)
                        .unwrap_or(other_path);
                    if other_path == &old_path
                        || other_canonical == canonical_decl
                        || same_physical_manifest_file(
                            &project_root_canonical,
                            other_path,
                            &old_path,
                        )?
                    {
                        let other_key =
                            &graph.items[planned_items[*other_item_idx].resolved_idx].key;
                        other_targets.push((
                            PreviewPrePass2Target::PendingDrop {
                                drop_idx: other_drop_idx,
                            },
                            other_key.clone(),
                            other_file.layer.unwrap_or(0),
                            act,
                            other_file.backup_digest.clone(),
                        ));
                    }
                }
            }
            if let Some(cands) = preview_other_owners_by_id.get(&old_id) {
                for (k, out_path) in cands {
                    let Some(f) = preview_state
                        .packages
                        .get(k)
                        .and_then(|rec| rec.files.get(out_path))
                    else {
                        continue;
                    };
                    let Some(act) = f.action else {
                        continue;
                    };
                    if out_path == &old_path
                        || out_path == canonical_decl
                        || same_physical_manifest_file(
                            &project_root_canonical,
                            out_path,
                            &old_path,
                        )?
                    {
                        other_targets.push((
                            PreviewPrePass2Target::OutOfGraph {
                                pkg_key: k.clone(),
                                path: out_path.clone(),
                            },
                            k.clone(),
                            f.layer.unwrap_or(0),
                            act,
                            f.backup_digest.clone(),
                        ));
                    }
                }
            }

            let mut same_layer_peers: Vec<usize> = other_targets
                .iter()
                .enumerate()
                .filter(|(_, (_, _, l, _, _))| *l == my_l)
                .map(|(i, _)| i)
                .collect();
            same_layer_peers.sort_by(|&a, &b| other_targets[a].1.cmp(&other_targets[b].1));

            let apply_preview_transfer =
                |entries: &mut [(usize, PathBuf, AddedSourceFile, Option<bool>)],
                 surviving: &mut [Vec<(PathBuf, AddedSourceFile, PreviewTrackedOrigin)>],
                 out_state: &mut crate::added_sources_state::AddedSourcesState,
                 prepass2_mutated: &mut HashMap<(String, PathBuf), bool>,
                 target: &PreviewPrePass2Target|
                 -> Result<(), LpmError> {
                    let src_has_local = match old_has_local {
                        Some(v) => v,
                        None => preview_has_local_backup(old_owner_key, &old_path, &old_file)?,
                    };
                    match target {
                        PreviewPrePass2Target::PendingDrop {
                            drop_idx: dst_drop_idx,
                        } => {
                            let (dst_item_idx, dst_path, dst_file, dst_has_local) =
                                &mut entries[*dst_drop_idx];
                            let dst_key =
                                &graph.items[planned_items[*dst_item_idx].resolved_idx].key;
                            let same_backup_ow = dst_file.action
                                == Some(AddedSourceFileAction::Overwrite)
                                && dst_file.backup_digest == old_file.backup_digest;
                            if same_backup_ow {
                                let dst_local = match *dst_has_local {
                                    Some(v) => v,
                                    None => preview_has_local_backup(dst_key, dst_path, dst_file)?,
                                };
                                let prefer_src = dst_file.layer > old_file.layer
                                    && dst_file.backup_digest == old_file.installed_digest;
                                dst_file.backup_mode = if prefer_src {
                                    old_file.backup_mode.or(dst_file.backup_mode)
                                } else {
                                    dst_file.backup_mode.or(old_file.backup_mode)
                                };
                                *dst_has_local = Some(src_has_local || dst_local);
                            } else {
                                if dst_file.action.is_some() && dst_has_local.is_none() {
                                    let _ = preview_has_local_backup(dst_key, dst_path, dst_file)?;
                                }
                                dst_file.action = old_file.action;
                                dst_file.backup_digest = old_file.backup_digest.clone();
                                dst_file.backup_mode = old_file.backup_mode;
                                *dst_has_local = Some(src_has_local);
                            }
                        }
                        PreviewPrePass2Target::Surviving {
                            other_idx,
                            file_idx,
                        } => {
                            let (dst_path, dst_file, dst_origin) =
                                &mut surviving[*other_idx][*file_idx];
                            let dst_key = &graph.items[planned_items[*other_idx].resolved_idx].key;
                            let same_backup_ow = dst_file.action
                                == Some(AddedSourceFileAction::Overwrite)
                                && dst_file.backup_digest == old_file.backup_digest;
                            if same_backup_ow {
                                let dst_local = if let Some(&v) =
                                    prepass2_mutated.get(&(dst_key.clone(), dst_path.clone()))
                                {
                                    v
                                } else if let PreviewTrackedOrigin::Existing { owner, path } =
                                    dst_origin
                                {
                                    preview_has_local_backup(owner, path, dst_file)?
                                } else {
                                    true
                                };
                                let prefer_src = dst_file.layer > old_file.layer
                                    && dst_file.backup_digest == old_file.installed_digest;
                                dst_file.backup_mode = if prefer_src {
                                    old_file.backup_mode.or(dst_file.backup_mode)
                                } else {
                                    dst_file.backup_mode.or(old_file.backup_mode)
                                };
                                prepass2_mutated.insert(
                                    (dst_key.clone(), dst_path.clone()),
                                    src_has_local || dst_local,
                                );
                            } else {
                                if dst_file.action.is_some()
                                    && !prepass2_mutated
                                        .contains_key(&(dst_key.clone(), dst_path.clone()))
                                    && let PreviewTrackedOrigin::Existing { owner, path } =
                                        dst_origin
                                {
                                    let _ = preview_has_local_backup(owner, path, dst_file)?;
                                }
                                dst_file.action = old_file.action;
                                dst_file.backup_path = old_file.backup_path.clone();
                                dst_file.backup_digest = old_file.backup_digest.clone();
                                dst_file.backup_mode = old_file.backup_mode;
                                *dst_origin = PreviewTrackedOrigin::Existing {
                                    owner: old_owner_key.clone(),
                                    path: old_path.clone(),
                                };
                                prepass2_mutated
                                    .insert((dst_key.clone(), dst_path.clone()), src_has_local);
                            }
                        }
                        PreviewPrePass2Target::OutOfGraph { pkg_key, path } => {
                            if let Some(dst_file) = out_state
                                .packages
                                .get_mut(pkg_key)
                                .and_then(|rec| rec.files.get_mut(path))
                            {
                                let tk = (pkg_key.clone(), path.clone());
                                let same_backup_ow = dst_file.action
                                    == Some(AddedSourceFileAction::Overwrite)
                                    && dst_file.backup_digest == old_file.backup_digest;
                                if same_backup_ow {
                                    let dst_local = if let Some(&v) = prepass2_mutated.get(&tk) {
                                        v
                                    } else {
                                        preview_has_local_backup(pkg_key, path, dst_file)?
                                    };
                                    let prefer_src = dst_file.layer > old_file.layer
                                        && dst_file.backup_digest == old_file.installed_digest;
                                    dst_file.backup_mode = if prefer_src {
                                        old_file.backup_mode.or(dst_file.backup_mode)
                                    } else {
                                        dst_file.backup_mode.or(old_file.backup_mode)
                                    };
                                    prepass2_mutated.insert(tk, src_has_local || dst_local);
                                } else {
                                    if dst_file.action.is_some()
                                        && !prepass2_mutated.contains_key(&tk)
                                    {
                                        let _ = preview_has_local_backup(pkg_key, path, dst_file)?;
                                    }
                                    dst_file.action = old_file.action;
                                    dst_file.backup_path =
                                        Some(crate::added_sources_state::backup_path_for_file(
                                            pkg_key, path,
                                        ));
                                    dst_file.backup_digest = old_file.backup_digest.clone();
                                    dst_file.backup_mode = old_file.backup_mode;
                                    prepass2_mutated.insert(tk, src_has_local);
                                }
                            }
                        }
                    }
                    Ok(())
                };

            let apply_preview_downgrade =
                |entries: &mut [(usize, PathBuf, AddedSourceFile, Option<bool>)],
                 surviving: &mut [Vec<(PathBuf, AddedSourceFile, PreviewTrackedOrigin)>],
                 out_state: &mut crate::added_sources_state::AddedSourcesState,
                 prepass2_mutated: &mut HashMap<(String, PathBuf), bool>,
                 target: &PreviewPrePass2Target|
                 -> Result<(), LpmError> {
                    match target {
                        PreviewPrePass2Target::PendingDrop {
                            drop_idx: dst_drop_idx,
                        } => {
                            let (dst_item_idx, dst_path, dst_file, dst_has_local) =
                                &mut entries[*dst_drop_idx];
                            let dst_key =
                                &graph.items[planned_items[*dst_item_idx].resolved_idx].key;
                            if dst_has_local.is_none() {
                                let _ = preview_has_local_backup(dst_key, dst_path, dst_file)?;
                            }
                            dst_file.action = Some(AddedSourceFileAction::Create);
                            dst_file.backup_path = None;
                            dst_file.backup_digest = None;
                            dst_file.backup_mode = None;
                            *dst_has_local = Some(false);
                        }
                        PreviewPrePass2Target::Surviving {
                            other_idx,
                            file_idx,
                        } => {
                            let (dst_path, dst_file, dst_origin) =
                                &mut surviving[*other_idx][*file_idx];
                            let dst_key = &graph.items[planned_items[*other_idx].resolved_idx].key;
                            let tk = (dst_key.clone(), dst_path.clone());
                            if !prepass2_mutated.contains_key(&tk)
                                && let PreviewTrackedOrigin::Existing { owner, path } = dst_origin
                            {
                                let _ = preview_has_local_backup(owner, path, dst_file)?;
                            }
                            dst_file.action = Some(AddedSourceFileAction::Create);
                            dst_file.backup_path = None;
                            dst_file.backup_digest = None;
                            dst_file.backup_mode = None;
                            *dst_origin = PreviewTrackedOrigin::SyntheticWrite;
                            prepass2_mutated.insert(tk, false);
                        }
                        PreviewPrePass2Target::OutOfGraph { pkg_key, path } => {
                            if let Some(dst_file) = out_state
                                .packages
                                .get_mut(pkg_key)
                                .and_then(|rec| rec.files.get_mut(path))
                            {
                                let tk = (pkg_key.clone(), path.clone());
                                if !prepass2_mutated.contains_key(&tk) {
                                    let _ = preview_has_local_backup(pkg_key, path, dst_file)?;
                                }
                                dst_file.action = Some(AddedSourceFileAction::Create);
                                dst_file.backup_path = None;
                                dst_file.backup_digest = None;
                                dst_file.backup_mode = None;
                                prepass2_mutated.insert(tk, false);
                            }
                        }
                    }
                    Ok(())
                };

            if !same_layer_peers.is_empty() {
                match old_action {
                    AddedSourceFileAction::Create => {
                        preview_dropped_resolved[drop_idx] = true;
                    }
                    AddedSourceFileAction::Overwrite => {
                        if let Some(&peer_i) = same_layer_peers
                            .iter()
                            .find(|&&i| other_targets[i].3 == AddedSourceFileAction::Create)
                            .or_else(|| {
                                same_layer_peers.iter().find(|&&i| {
                                    other_targets[i].3 == AddedSourceFileAction::Overwrite
                                        && other_targets[i].4 == old_file.backup_digest
                                })
                            })
                        {
                            apply_preview_transfer(
                                &mut preview_dropped_entries,
                                &mut preview_surviving_tracked,
                                &mut preview_state,
                                &mut preview_prepass2_mutated_local,
                                &other_targets[peer_i].0,
                            )?;
                            preview_dropped_resolved[drop_idx] = true;
                        }
                    }
                }
            } else if let Some(next_l) = other_targets
                .iter()
                .filter(|(_, _, l, _, _)| *l > my_l)
                .map(|(_, _, l, _, _)| *l)
                .min()
            {
                let next_overwrites: Vec<usize> = other_targets
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, _, l, act, _))| {
                        *l == next_l && *act == AddedSourceFileAction::Overwrite
                    })
                    .map(|(i, _)| i)
                    .collect();
                if next_overwrites.len() == 1 {
                    let succ_i = next_overwrites[0];
                    if other_targets[succ_i].4 == old_file.installed_digest {
                        match old_action {
                            AddedSourceFileAction::Create => {
                                apply_preview_downgrade(
                                    &mut preview_dropped_entries,
                                    &mut preview_surviving_tracked,
                                    &mut preview_state,
                                    &mut preview_prepass2_mutated_local,
                                    &other_targets[succ_i].0,
                                )?;
                                preview_dropped_resolved[drop_idx] = true;
                            }
                            AddedSourceFileAction::Overwrite => {
                                apply_preview_transfer(
                                    &mut preview_dropped_entries,
                                    &mut preview_surviving_tracked,
                                    &mut preview_state,
                                    &mut preview_prepass2_mutated_local,
                                    &other_targets[succ_i].0,
                                )?;
                                preview_dropped_resolved[drop_idx] = true;
                            }
                        }
                    } else if old_action == AddedSourceFileAction::Overwrite
                        && other_targets[succ_i].4 == old_file.backup_digest
                    {
                        apply_preview_transfer(
                            &mut preview_dropped_entries,
                            &mut preview_surviving_tracked,
                            &mut preview_state,
                            &mut preview_prepass2_mutated_local,
                            &other_targets[succ_i].0,
                        )?;
                        preview_dropped_resolved[drop_idx] = true;
                    }
                }
            } else if !preview_written_paths.contains(canonical_decl) {
                preview_top_layer_dropped_for_pass2
                    .insert((item_idx, old_path.clone()), (old_file, old_has_local));
                preview_dropped_resolved[drop_idx] = true;
            }
        }
        let mut preview_unresolved_dropped_by_item: Vec<
            Vec<(PathBuf, AddedSourceFile, Option<bool>)>,
        > = (0..planned_items.len()).map(|_| Vec::new()).collect();
        for (drop_idx, (item_idx, old_path, old_file, old_has_local)) in
            preview_dropped_entries.into_iter().enumerate()
        {
            if !preview_dropped_resolved[drop_idx] {
                preview_unresolved_dropped_by_item[item_idx].push((
                    old_path,
                    old_file,
                    old_has_local,
                ));
            }
        }
        preview_virtual_has_local.extend(preview_prepass2_mutated_local);
        let preview_has_local_backup =
            |owner_key: &str, path: &Path, file: &AddedSourceFile| -> Result<bool, LpmError> {
                if let Some(&v) =
                    preview_virtual_has_local.get(&(owner_key.to_string(), path.to_path_buf()))
                {
                    return Ok(v);
                }
                if file.action == Some(AddedSourceFileAction::Create)
                    && (file.backup_path.is_some()
                        || file.backup_digest.is_some()
                        || file.backup_mode.is_some())
                {
                    return Err(LpmError::SourcePackage(format!(
                        "source state for '{}' has backup metadata without overwrite ownership",
                        path.display()
                    )));
                }
                if file.action != Some(AddedSourceFileAction::Overwrite) {
                    return Ok(false);
                }
                if file.backup_mode.is_some_and(|mode| mode & !0o7777 != 0) {
                    return Err(LpmError::SourcePackage(format!(
                        "source state for '{}' has an invalid backup mode",
                        path.display()
                    )));
                }
                let bp = file.backup_path.as_deref().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "source state for '{}' is missing its overwrite backup",
                        path.display()
                    ))
                })?;
                let rel =
                    crate::added_sources_state::validate_recorded_backup_path(owner_key, path, bp)?;
                let digest = file.backup_digest.as_deref().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "source overwrite backup '{}' has no recorded backup integrity",
                        rel.display()
                    ))
                })?;
                Ok(crate::added_sources_state::local_backup(
                    &project_root_canonical,
                    &rel,
                    Some(digest),
                )?
                .is_some())
            };

        // Mirror Pass 2 multi-item stale drop reduction in dry-run preview using
        // physical-file equivalence classes and the exact same layer-ordered
        // reducer as real delivery.
        let mut preview_batch_dropped: HashSet<(usize, PathBuf)> = HashSet::new();
        let mut preview_batch_updated: HashMap<(usize, PathBuf), (AddedSourceFile, Option<bool>)> =
            HashMap::new();
        let mut preview_batch_shared: HashSet<(usize, PathBuf)> = HashSet::new();
        {
            let mut by_id: std::collections::BTreeMap<String, Vec<BatchDropEntry>> =
                std::collections::BTreeMap::new();
            for (item_idx, prev) in preview_previous_records.iter().enumerate() {
                let Some(rec) = prev.as_ref() else {
                    continue;
                };
                let owner_key = graph.items[planned_items[item_idx].resolved_idx]
                    .key
                    .clone();
                for (manifest_path, file) in &rec.files {
                    if !preview_declared_paths.contains(manifest_path)
                        && !is_shared_by_others_preview(manifest_path)?
                    {
                        by_id
                            .entry(portable_manifest_identity(manifest_path))
                            .or_default()
                            .push(BatchDropEntry {
                                item_idx,
                                owner_key: owner_key.clone(),
                                manifest_path: manifest_path.clone(),
                                file: file.clone(),
                                has_local_backup: preview_virtual_has_local
                                    .get(&(owner_key.clone(), manifest_path.clone()))
                                    .copied(),
                            });
                    }
                }
            }
            for (_id, bucket) in by_id {
                let mut groups: Vec<Vec<BatchDropEntry>> = Vec::new();
                for entry in bucket {
                    let mut placed = false;
                    for group in &mut groups {
                        if same_physical_manifest_file(
                            &project_root_canonical,
                            &group[0].manifest_path,
                            &entry.manifest_path,
                        )? {
                            group.push(entry.clone());
                            placed = true;
                            break;
                        }
                    }
                    if !placed {
                        groups.push(vec![entry]);
                    }
                }
                for mut entries in groups {
                    if entries.len() < 2 {
                        continue;
                    }
                    let dropped =
                        reduce_batch_dropped_layers(&mut entries, |action| match action {
                            BatchReduceAction::Transfer {
                                src_key,
                                src_path,
                                src_file,
                                src_has_local_backup,
                                dst_key,
                                dst_path,
                                dst_file,
                                dst_has_local_backup,
                            } => {
                                let src_local = match src_has_local_backup {
                                    Some(v) => v,
                                    None => preview_has_local_backup(src_key, src_path, src_file)?,
                                };
                                let same_backup_ow = dst_file.action
                                    == Some(AddedSourceFileAction::Overwrite)
                                    && dst_file.backup_digest == src_file.backup_digest;
                                if same_backup_ow {
                                    let dst_local = match *dst_has_local_backup {
                                        Some(v) => v,
                                        None => {
                                            preview_has_local_backup(dst_key, dst_path, dst_file)?
                                        }
                                    };
                                    let prefer_src = dst_file.layer > src_file.layer
                                        && dst_file.backup_digest == src_file.installed_digest;
                                    dst_file.backup_mode = if prefer_src {
                                        src_file.backup_mode.or(dst_file.backup_mode)
                                    } else {
                                        dst_file.backup_mode.or(src_file.backup_mode)
                                    };
                                    *dst_has_local_backup = Some(src_local || dst_local);
                                } else {
                                    if dst_file.action.is_some() && dst_has_local_backup.is_none() {
                                        let _ =
                                            preview_has_local_backup(dst_key, dst_path, dst_file)?;
                                    }
                                    dst_file.action = src_file.action;
                                    dst_file.backup_path = if src_file.action
                                        == Some(AddedSourceFileAction::Overwrite)
                                    {
                                        Some(crate::added_sources_state::backup_path_for_file(
                                            dst_key, dst_path,
                                        ))
                                    } else {
                                        None
                                    };
                                    dst_file.backup_digest = src_file.backup_digest.clone();
                                    dst_file.backup_mode = src_file.backup_mode;
                                    *dst_has_local_backup = Some(src_local);
                                }
                                Ok(())
                            }
                            BatchReduceAction::Downgrade {
                                dst_key,
                                dst_path,
                                dst_file,
                                dst_has_local_backup,
                            } => {
                                if dst_has_local_backup.is_none() {
                                    let _ = preview_has_local_backup(dst_key, dst_path, dst_file)?;
                                }
                                dst_file.action = Some(AddedSourceFileAction::Create);
                                dst_file.backup_path = None;
                                dst_file.backup_digest = None;
                                dst_file.backup_mode = None;
                                *dst_has_local_backup = Some(false);
                                Ok(())
                            }
                        })?;
                    for (dropped_idx, dropped_path) in dropped {
                        preview_batch_dropped.insert((dropped_idx, dropped_path));
                    }
                    let is_shared = entries.len() > 1;
                    for entry in entries {
                        if is_shared {
                            preview_batch_shared
                                .insert((entry.item_idx, entry.manifest_path.clone()));
                        }
                        preview_batch_updated.insert(
                            (entry.item_idx, entry.manifest_path),
                            (entry.file, entry.has_local_backup),
                        );
                    }
                }
            }
        }

        let mut previews = Vec::with_capacity(planned_items.len());
        let mut all_warnings = Vec::new();
        let mut handoff_planned_files: Vec<(PathBuf, Option<String>)> = Vec::new();
        let mut handoff_mutated_targets: HashSet<(String, PathBuf)> =
            preview_virtual_has_local.keys().cloned().collect();
        let mut handoff_virtual_local_backups: HashMap<(String, PathBuf), bool> =
            preview_virtual_has_local.clone();
        for ((item_idx, planned), preview_files) in
            planned_items.iter().enumerate().zip(preview_files_by_item)
        {
            let resolved = &graph.items[planned.resolved_idx];
            let previous_record = preview_previous_records[item_idx].as_ref();

            // Compute stale files preview if updating an existing shadcn item.
            let mut stale_files = Vec::new();
            let mut preserved_stale_tracked: Vec<(PathBuf, AddedSourceFile)> = Vec::new();
            if let Some(prev) = previous_record {
                for (manifest_path, orig_file) in &prev.files {
                    let top_drop =
                        preview_top_layer_dropped_for_pass2.get(&(item_idx, manifest_path.clone()));
                    let is_top_drop = top_drop.is_some();
                    if (!is_top_drop && preview_declared_paths.contains(manifest_path))
                        || preview_batch_dropped.contains(&(item_idx, manifest_path.clone()))
                    {
                        continue;
                    }
                    let batch_entry = preview_batch_updated.get(&(item_idx, manifest_path.clone()));
                    let was_mutated_by_pass2 = top_drop.is_some() || batch_entry.is_some();
                    let (file, known_has_local) = if let Some((f, has_local)) = top_drop {
                        (f, *has_local)
                    } else if let Some((f, has_local)) = batch_entry {
                        (f, *has_local)
                    } else {
                        (orig_file, None)
                    };
                    let shared = !is_top_drop
                        && (is_shared_by_others_preview(manifest_path)?
                            || preview_batch_shared.contains(&(item_idx, manifest_path.clone())));
                    let dest = crate::added_sources_state::resolve_tracked_manifest_path_from_root(
                        &project_root_canonical,
                        manifest_path,
                    )?;
                    let current = match std::fs::symlink_metadata(&dest) {
                        Ok(meta)
                            if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() =>
                        {
                            preserved_stale_tracked.push((manifest_path.clone(), file.clone()));
                            if was_mutated_by_pass2 {
                                let tk = (resolved.key.clone(), manifest_path.clone());
                                let hl = match known_has_local {
                                    Some(v) => v,
                                    None => preview_has_local_backup(
                                        &resolved.key,
                                        manifest_path,
                                        file,
                                    )?,
                                };
                                handoff_mutated_targets.insert(tk.clone());
                                handoff_virtual_local_backups.insert(tk, hl);
                            }
                            stale_files.push(FileAction {
                                path: manifest_path.to_string_lossy().replace('\\', "/"),
                                action: plan::StaleFileAction::Preserve.as_str(),
                            });
                            continue;
                        }
                        Ok(_) => Some(crate::added_sources_state::digest_file(&dest)?),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => return Err(LpmError::Io(e)),
                    };
                    let mut action = plan::stale_file_action(shared, file, current.as_deref());
                    let mut resolved_has_local = known_has_local;
                    if action == plan::StaleFileAction::Restore {
                        let has_local = match known_has_local {
                            Some(v) => v,
                            None => preview_has_local_backup(&resolved.key, manifest_path, file)?,
                        };
                        resolved_has_local = Some(has_local);
                        if !has_local {
                            action = plan::StaleFileAction::Preserve;
                        }
                    }
                    match action {
                        plan::StaleFileAction::Remove => {
                            handoff_planned_files.push((dest.clone(), None));
                        }
                        plan::StaleFileAction::Restore => {
                            handoff_planned_files.push((dest.clone(), file.backup_digest.clone()));
                        }
                        plan::StaleFileAction::Preserve => {
                            preserved_stale_tracked.push((manifest_path.clone(), file.clone()));
                            if was_mutated_by_pass2 {
                                let tk = (resolved.key.clone(), manifest_path.clone());
                                let hl = match resolved_has_local {
                                    Some(v) => v,
                                    None => preview_has_local_backup(
                                        &resolved.key,
                                        manifest_path,
                                        file,
                                    )?,
                                };
                                handoff_mutated_targets.insert(tk.clone());
                                handoff_virtual_local_backups.insert(tk, hl);
                            }
                        }
                        plan::StaleFileAction::Forget => {}
                    }
                    stale_files.push(FileAction {
                        path: manifest_path.to_string_lossy().replace('\\', "/"),
                        action: action.as_str(),
                    });
                }
            }

            let mut item_tracked_files = Vec::with_capacity(
                preview_surviving_tracked[item_idx].len()
                    + preserved_stale_tracked.len()
                    + preview_unresolved_dropped_by_item[item_idx].len(),
            );
            let mut recorded_paths: HashSet<PathBuf> = HashSet::new();
            for (manifest_path, tracked_file, origin) in &preview_surviving_tracked[item_idx] {
                if preview_written_paths.contains(manifest_path) {
                    let abs = project_root_canonical.join(manifest_path);
                    handoff_planned_files.push((abs, tracked_file.installed_digest.clone()));
                }
                let tk = (resolved.key.clone(), manifest_path.clone());
                let mut persisted_file = tracked_file.clone();
                match origin {
                    PreviewTrackedOrigin::SyntheticWrite => {
                        handoff_mutated_targets.insert(tk.clone());
                        handoff_virtual_local_backups.insert(
                            tk,
                            tracked_file.action == Some(AddedSourceFileAction::Overwrite),
                        );
                    }
                    PreviewTrackedOrigin::Existing { owner, path } => {
                        if *owner != resolved.key
                            || path != manifest_path
                            || preview_virtual_has_local.contains_key(&tk)
                        {
                            let hl = if let Some(&v) = preview_virtual_has_local.get(&tk) {
                                v
                            } else if let Some(&v) =
                                preview_virtual_has_local.get(&(owner.clone(), path.clone()))
                            {
                                v
                            } else {
                                preview_has_local_backup(owner, path, tracked_file)?
                            };
                            if (*owner != resolved.key || path != manifest_path)
                                && persisted_file.action == Some(AddedSourceFileAction::Overwrite)
                            {
                                persisted_file.backup_path =
                                    Some(crate::added_sources_state::backup_path_for_file(
                                        &resolved.key,
                                        manifest_path,
                                    ));
                            }
                            handoff_mutated_targets.insert(tk.clone());
                            handoff_virtual_local_backups.insert(tk, hl);
                        }
                    }
                }
                recorded_paths.insert(manifest_path.clone());
                item_tracked_files.push((manifest_path.clone(), persisted_file));
            }
            for (manifest_path, file) in preserved_stale_tracked {
                if recorded_paths.insert(manifest_path.clone()) {
                    item_tracked_files.push((manifest_path, file));
                }
            }
            for (manifest_path, file, has_local) in &preview_unresolved_dropped_by_item[item_idx] {
                if recorded_paths.insert(manifest_path.clone()) {
                    if let Some(hl) = has_local {
                        let tk = (resolved.key.clone(), manifest_path.clone());
                        handoff_mutated_targets.insert(tk.clone());
                        handoff_virtual_local_backups.insert(tk, *hl);
                    }
                    item_tracked_files.push((manifest_path.clone(), file.clone()));
                }
            }
            let item_dep_names: HashSet<&str> = planned
                .planned_deps
                .iter()
                .map(|d| d.name.as_str())
                .collect();
            let tracked_dependencies: BTreeMap<
                String,
                crate::added_sources_state::AddedSourceDependency,
            > = previous_record
                .map(|record| {
                    record
                        .dependencies
                        .iter()
                        .filter(|(name, _)| {
                            no_install_deps || item_dep_names.contains(name.as_str())
                        })
                        .map(|(name, dep)| (name.clone(), dep.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let tracked_deps_opt = (!tracked_dependencies.is_empty())
                .then(|| tracked_dependencies.into_iter().collect());
            preview_state.record_package_delivery(
                &resolved.key,
                &resolved.item_digest,
                item_tracked_files,
                std::iter::empty(),
                tracked_deps_opt,
                None,
                lpm_source_config::Answers::new(),
            );
            let persisted_item_name = {
                let trimmed = resolved.item.name.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            };
            preview_state.record_source_origin(
                &resolved.key,
                AddedSourceOrigin {
                    kind: "shadcn".to_string(),
                    url: resolved.redacted_url.clone(),
                    item_digest: resolved.item_digest.clone(),
                    item_name: persisted_item_name,
                },
                resolved.required_by.clone(),
                resolved.direct,
                previous_record.is_some_and(|r| !r.transitive),
            );

            let mut dependencies_removed = Vec::new();
            if !no_install_deps && previous_record.is_some() {
                let stale = plan::stale_dependency_candidates(
                    &mut preview_state,
                    previous_record,
                    &desired_dep_names,
                );
                if !stale.is_empty() {
                    let Some(manifest) = preview_manifest.as_mut() else {
                        return Err(preview_manifest_error
                            .take()
                            .or_else(|| preview_manifest_missing_error.take())
                            .unwrap_or_else(|| {
                                LpmError::PackageJson("failed to read package.json".to_string())
                            }));
                    };
                    dependencies_removed = plan::remove_unchanged_dependencies(manifest, &stale)?;
                    if !dependencies_removed.is_empty() {
                        preview_manifest_bom_error = None;
                    }
                }
            }

            all_warnings.extend(planned.warnings.iter().cloned());
            previews.push(PackagePreview {
                success: true,
                dry_run: true,
                package: resolved.key.clone(),
                version: resolved.item_digest.clone(),
                target: planned.display_target.clone(),
                files: preview_files,
                dependencies_count: if no_install_deps {
                    0
                } else {
                    planned.planned_deps.len()
                },
                stale_files,
                dependencies_removed,
                source_dependencies: Vec::new(),
                firewall: None,
                socket_firewall: None,
                security: firewall_bypass_report.take().security_json(),
            });
        }

        // Mirror `handle_dependencies` section/spec/ownership resolution
        // (`UpdateOwned`, `YieldToProject`, `Promote`, `RetainExisting`) into
        // `preview_state` before orphan pruning so survivor matching agrees
        // with real delivery.
        if !no_install_deps && !coalesced_deps.is_empty() {
            if let Some(err) = preview_manifest_error.or(preview_manifest_bom_error) {
                return Err(err);
            }
            let graph_keys: HashSet<&str> = graph.items.iter().map(|i| i.key.as_str()).collect();
            let inserted_elsewhere: HashSet<String> = preview_state
                .packages
                .iter()
                .filter(|(k, _)| !graph_keys.contains(k.as_str()))
                .flat_map(|(_, record)| &record.dependencies)
                .filter(|(_, dep)| dep.inserted)
                .map(|(name, _)| name.clone())
                .collect();
            let mut combined_owned_deps: BTreeMap<
                String,
                crate::added_sources_state::AddedSourceDependency,
            > = BTreeMap::new();
            for prev in preview_previous_records.iter().flatten() {
                for (name, dep) in &prev.dependencies {
                    if dep.inserted && !inserted_elsewhere.contains(name.as_str()) {
                        combined_owned_deps.insert(name.clone(), dep.clone());
                    }
                }
            }
            let held_by_others: HashSet<String> = preview_state
                .packages
                .iter()
                .filter(|(k, _)| !graph_keys.contains(k.as_str()))
                .flat_map(|(_, record)| record.dependencies.keys().cloned())
                .collect();
            let placed_dev_by_others: HashMap<String, String> = preview_state
                .packages
                .iter()
                .filter(|(k, _)| !graph_keys.contains(k.as_str()))
                .flat_map(|(_, record)| &record.dependencies)
                .filter(|(_, dep)| dep.inserted && dep.section == "devDependencies")
                .map(|(name, dep)| (name.clone(), dep.spec.clone()))
                .collect();
            let direct_spec = |intent: &crate::save_spec::UserSaveIntent| -> Option<String> {
                match intent {
                    crate::save_spec::UserSaveIntent::Exact(v)
                    | crate::save_spec::UserSaveIntent::Range(v)
                    | crate::save_spec::UserSaveIntent::Workspace(v) => Some(v.clone()),
                    crate::save_spec::UserSaveIntent::Wildcard => Some("*".to_string()),
                    _ => None,
                }
            };
            fn ensure_section_object<'m>(
                manifest: &'m mut serde_json::Value,
                section: &str,
            ) -> Result<&'m mut serde_json::Map<String, serde_json::Value>, LpmError> {
                let root_obj = manifest.as_object_mut().ok_or_else(|| {
                    LpmError::PackageJson("package.json root must be a JSON object".to_string())
                })?;
                root_obj
                    .entry(section.to_string())
                    .or_insert_with(|| serde_json::json!({}))
                    .as_object_mut()
                    .ok_or_else(|| {
                        LpmError::PackageJson(format!("package.json {section} must be an object"))
                    })
            }
            let mut resolved_dep_info: HashMap<String, (String, String, bool)> = HashMap::new();
            let mut preview_yielded: Vec<plan::RemovedDependency> = Vec::new();
            if let Some(manifest) = preview_manifest.as_mut() {
                if !manifest.is_object() {
                    return Err(LpmError::PackageJson(
                        "package.json root must be a JSON object".to_string(),
                    ));
                }
                let read_section = |m: &serde_json::Value, section: &str, name: &str| {
                    m.get(section)
                        .and_then(serde_json::Value::as_object)
                        .and_then(|deps| deps.get(name))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                };
                for dep in &coalesced_deps {
                    let existing = [
                        "dependencies",
                        "devDependencies",
                        "optionalDependencies",
                        "peerDependencies",
                    ]
                    .into_iter()
                    .find_map(|section| {
                        read_section(manifest, section, &dep.name)
                            .map(|spec| (section.to_string(), spec))
                    });
                    let owned = combined_owned_deps.get(&dep.name).and_then(|previous| {
                        let section = match previous.section.as_str() {
                            "dependencies" => "dependencies",
                            "devDependencies" => "devDependencies",
                            _ => return None,
                        };
                        read_section(manifest, section, &dep.name)
                            .filter(|spec| *spec == previous.spec)
                            .map(|spec| (section, spec))
                    });
                    if let Some((section, spec)) = owned {
                        let shared = held_by_others.contains(&dep.name);
                        let desired_section = if shared && section == "dependencies" {
                            "dependencies"
                        } else {
                            match dep.kind {
                                lpm_source_config::DependencyKind::Development => "devDependencies",
                                lpm_source_config::DependencyKind::Runtime => "dependencies",
                            }
                        };
                        if section != desired_section
                            && let Some(kept_spec) =
                                read_section(manifest, desired_section, &dep.name)
                        {
                            if let Some(sec_obj) = manifest
                                .get_mut(section)
                                .and_then(serde_json::Value::as_object_mut)
                            {
                                sec_obj.remove(&dep.name);
                            }
                            if shared {
                                for record in preview_state.packages.values_mut() {
                                    if let Some(existing_dep) =
                                        record.dependencies.get_mut(&dep.name)
                                    {
                                        existing_dep.spec.clone_from(&kept_spec);
                                        desired_section.clone_into(&mut existing_dep.section);
                                    }
                                }
                            }
                            preview_yielded.push(plan::RemovedDependency {
                                name: dep.name.clone(),
                                section: section.to_string(),
                                spec,
                            });
                            resolved_dep_info.insert(
                                dep.name.clone(),
                                (desired_section.to_string(), kept_spec, false),
                            );
                        } else {
                            let desired_spec =
                                direct_spec(&dep.intent).unwrap_or_else(|| spec.clone());
                            if section != desired_section {
                                if let Some(sec_obj) = manifest
                                    .get_mut(section)
                                    .and_then(serde_json::Value::as_object_mut)
                                {
                                    sec_obj.remove(&dep.name);
                                }
                                ensure_section_object(manifest, desired_section)?.insert(
                                    dep.name.clone(),
                                    serde_json::Value::String(desired_spec.clone()),
                                );
                            } else if desired_spec != spec {
                                ensure_section_object(manifest, desired_section)?.insert(
                                    dep.name.clone(),
                                    serde_json::Value::String(desired_spec.clone()),
                                );
                            }
                            if shared && (section != desired_section || desired_spec != spec) {
                                for record in preview_state.packages.values_mut() {
                                    if let Some(existing_dep) =
                                        record.dependencies.get_mut(&dep.name)
                                    {
                                        existing_dep.spec.clone_from(&desired_spec);
                                        desired_section.clone_into(&mut existing_dep.section);
                                    }
                                }
                            }
                            resolved_dep_info.insert(
                                dep.name.clone(),
                                (desired_section.to_string(), desired_spec, true),
                            );
                        }
                        continue;
                    }
                    if let Some((section, spec)) = existing {
                        if dep.kind == lpm_source_config::DependencyKind::Runtime
                            && section == "devDependencies"
                            && placed_dev_by_others.get(&dep.name) == Some(&spec)
                        {
                            if let Some(dev_obj) = manifest
                                .get_mut("devDependencies")
                                .and_then(serde_json::Value::as_object_mut)
                            {
                                dev_obj.remove(&dep.name);
                            }
                            ensure_section_object(manifest, "dependencies")?
                                .insert(dep.name.clone(), serde_json::Value::String(spec.clone()));
                            for record in preview_state.packages.values_mut() {
                                if let Some(existing_dep) = record.dependencies.get_mut(&dep.name) {
                                    existing_dep.spec.clone_from(&spec);
                                    "dependencies".clone_into(&mut existing_dep.section);
                                }
                            }
                            resolved_dep_info.insert(
                                dep.name.clone(),
                                ("dependencies".to_string(), spec, false),
                            );
                        } else {
                            resolved_dep_info.insert(dep.name.clone(), (section, spec, false));
                        }
                    } else {
                        let desired_section = dep.kind.section();
                        if let Some(desired_spec) = direct_spec(&dep.intent) {
                            let section_map = ensure_section_object(manifest, desired_section)?;
                            section_map.insert(
                                dep.name.clone(),
                                serde_json::Value::String(desired_spec.clone()),
                            );
                            resolved_dep_info.insert(
                                dep.name.clone(),
                                (desired_section.to_string(), desired_spec, true),
                            );
                        } else if let Some(existing_sec) = manifest.get(desired_section)
                            && !existing_sec.is_object()
                        {
                            return Err(LpmError::PackageJson(format!(
                                "package.json {desired_section} must be an object"
                            )));
                        }
                    }
                }
            }
            for yielded in preview_yielded {
                if let Some(item_idx) =
                    preview_previous_records
                        .iter()
                        .enumerate()
                        .find_map(|(i, prev)| {
                            prev.as_ref()
                                .is_some_and(|rec| rec.dependencies.contains_key(&yielded.name))
                                .then_some(i)
                        })
                {
                    previews[item_idx].dependencies_removed.push(yielded);
                } else if let Some(first) = previews.first_mut() {
                    first.dependencies_removed.push(yielded);
                }
            }
            let mut claimed_inserted_deps: HashSet<String> = HashSet::new();
            for planned in &planned_items {
                let resolved = &graph.items[planned.resolved_idx];
                if let Some(rec) = preview_state.packages.get_mut(&resolved.key) {
                    if preview_manifest.is_none() {
                        rec.dependencies.clear();
                        continue;
                    }
                    for dep in &planned.planned_deps {
                        if let Some((sec, spec, dep_inserted)) = resolved_dep_info.get(&dep.name) {
                            let inserted =
                                *dep_inserted && claimed_inserted_deps.insert(dep.name.clone());
                            rec.dependencies.insert(
                                dep.name.clone(),
                                crate::added_sources_state::AddedSourceDependency {
                                    spec: spec.clone(),
                                    section: sec.clone(),
                                    inserted,
                                },
                            );
                        } else {
                            rec.dependencies.remove(&dep.name);
                        }
                    }
                }
            }
        }
        // Mirror real delivery's orphan transitive record pruning on
        // `preview_state` so subsequent native targets in a mixed `--dry-run`
        // observe the same surviving ownership state.
        {
            let graph_key_set: HashSet<&str> = graph.items.iter().map(|i| i.key.as_str()).collect();
            let mut newly_orphaned: std::collections::VecDeque<String> =
                std::collections::VecDeque::new();
            for resolved in &graph.items {
                for (other_key, other_record) in &mut preview_state.packages {
                    if other_key != &resolved.key
                        && !resolved.resolved_dependencies.contains(other_key)
                        && other_record.required_by.remove(&resolved.key)
                        && !graph_key_set.contains(other_key.as_str())
                        && other_record.transitive
                        && other_record.required_by.is_empty()
                        && other_record
                            .source
                            .as_ref()
                            .is_some_and(|src| src.kind == "shadcn")
                    {
                        newly_orphaned.push_back(other_key.clone());
                    }
                }
            }
            let mut visited_orphans: HashSet<String> = HashSet::new();
            while let Some(orphan_key) = newly_orphaned.pop_front() {
                if !visited_orphans.insert(orphan_key.clone()) {
                    continue;
                }
                let Some(orphan_record) = preview_state.packages.get(&orphan_key) else {
                    continue;
                };
                if !orphan_record.transitive
                    || !orphan_record.required_by.is_empty()
                    || orphan_record.files.is_empty()
                    || orphan_record.files.values().any(|f| f.action.is_none())
                {
                    continue;
                }
                let orphan_ids: HashSet<String> = orphan_record
                    .files
                    .keys()
                    .map(|p| portable_manifest_identity(p))
                    .collect();
                backfill_layers_for_touched_files(
                    &project_root_canonical,
                    &orphan_ids,
                    &mut preview_state.packages,
                    &[],
                    &mut [],
                )?;
                let Some(orphan_record) = preview_state.packages.get(&orphan_key) else {
                    continue;
                };
                enum PreviewOrphanHandoff {
                    KeepPeer,
                    DowngradeSuccessor {
                        target_key: String,
                        target_path: PathBuf,
                    },
                    TransferOverwrite {
                        target_key: String,
                        target_path: PathBuf,
                    },
                }
                let mut orphan_others_by_id: HashMap<String, Vec<(String, PathBuf)>> =
                    HashMap::new();
                for (k, rec) in &preview_state.packages {
                    if k.as_str() == orphan_key.as_str() {
                        continue;
                    }
                    for other_path in rec.files.keys() {
                        let id = portable_manifest_identity(other_path);
                        if orphan_ids.contains(&id) {
                            orphan_others_by_id
                                .entry(id)
                                .or_default()
                                .push((k.clone(), other_path.clone()));
                        }
                    }
                }
                let mut file_plans: Vec<(PathBuf, PreviewOrphanHandoff)> =
                    Vec::with_capacity(orphan_record.files.len());
                let mut can_drop = true;
                for (path, old_file) in &orphan_record.files {
                    let old_action = old_file.action.expect("checked above");
                    let my_l = old_file.layer.unwrap_or(0);
                    let mut others: Vec<(
                        String,
                        PathBuf,
                        u64,
                        AddedSourceFileAction,
                        Option<String>,
                    )> = Vec::new();
                    if let Some(cands) = orphan_others_by_id.get(&portable_manifest_identity(path))
                    {
                        for (k, other_path) in cands {
                            let Some(f) = preview_state
                                .packages
                                .get(k)
                                .and_then(|rec| rec.files.get(other_path))
                            else {
                                continue;
                            };
                            let Some(act) = f.action else {
                                continue;
                            };
                            if same_physical_manifest_file(
                                &project_root_canonical,
                                other_path,
                                path,
                            )? {
                                others.push((
                                    k.clone(),
                                    other_path.clone(),
                                    f.layer.unwrap_or(0),
                                    act,
                                    f.backup_digest.clone(),
                                ));
                            }
                        }
                    }
                    let same_layer_peers: Vec<&(
                        String,
                        PathBuf,
                        u64,
                        AddedSourceFileAction,
                        Option<String>,
                    )> = others.iter().filter(|(_, _, l, _, _)| *l == my_l).collect();
                    if !same_layer_peers.is_empty() {
                        match old_action {
                            AddedSourceFileAction::Create => {
                                file_plans.push((path.clone(), PreviewOrphanHandoff::KeepPeer));
                            }
                            AddedSourceFileAction::Overwrite => {
                                if let Some((target_key, target_path, _, _, _)) = same_layer_peers
                                    .iter()
                                    .find(|(_, _, _, act, _)| *act == AddedSourceFileAction::Create)
                                    .or_else(|| {
                                        same_layer_peers.iter().find(|(_, _, _, act, bd)| {
                                            *act == AddedSourceFileAction::Overwrite
                                                && *bd == old_file.backup_digest
                                        })
                                    })
                                {
                                    file_plans.push((
                                        path.clone(),
                                        PreviewOrphanHandoff::TransferOverwrite {
                                            target_key: target_key.clone(),
                                            target_path: target_path.clone(),
                                        },
                                    ));
                                } else {
                                    can_drop = false;
                                    break;
                                }
                            }
                        }
                    } else if let Some(next_l) = others
                        .iter()
                        .filter(|(_, _, l, _, _)| *l > my_l)
                        .map(|(_, _, l, _, _)| *l)
                        .min()
                    {
                        let next_overwrites: Vec<&(
                            String,
                            PathBuf,
                            u64,
                            AddedSourceFileAction,
                            Option<String>,
                        )> = others
                            .iter()
                            .filter(|(_, _, l, act, _)| {
                                *l == next_l && *act == AddedSourceFileAction::Overwrite
                            })
                            .collect();
                        if next_overwrites.len() == 1
                            && next_overwrites[0].4 == old_file.installed_digest
                        {
                            let (target_key, target_path, _, _, _) = next_overwrites[0];
                            match old_action {
                                AddedSourceFileAction::Create => {
                                    file_plans.push((
                                        path.clone(),
                                        PreviewOrphanHandoff::DowngradeSuccessor {
                                            target_key: target_key.clone(),
                                            target_path: target_path.clone(),
                                        },
                                    ));
                                }
                                AddedSourceFileAction::Overwrite => {
                                    file_plans.push((
                                        path.clone(),
                                        PreviewOrphanHandoff::TransferOverwrite {
                                            target_key: target_key.clone(),
                                            target_path: target_path.clone(),
                                        },
                                    ));
                                }
                            }
                        } else if next_overwrites.len() == 1
                            && old_action == AddedSourceFileAction::Overwrite
                            && next_overwrites[0].4 == old_file.backup_digest
                        {
                            let (target_key, target_path, _, _, _) = next_overwrites[0];
                            file_plans.push((
                                path.clone(),
                                PreviewOrphanHandoff::TransferOverwrite {
                                    target_key: target_key.clone(),
                                    target_path: target_path.clone(),
                                },
                            ));
                        } else {
                            can_drop = false;
                            break;
                        }
                    } else {
                        can_drop = false;
                        break;
                    }
                }
                if !can_drop {
                    continue;
                }
                let same_origin_survivor: Option<String> =
                    orphan_record.source.as_ref().and_then(|osrc| {
                        preview_state
                            .packages
                            .iter()
                            .find(|(k, rec)| {
                                k.as_str() != orphan_key.as_str()
                                    && !(orphan_key.starts_with('@') && k.starts_with('@'))
                                    && rec.source.as_ref().is_some_and(|rsrc| {
                                        rsrc.kind == "shadcn"
                                            && rsrc.url == osrc.url
                                            && rsrc.item_name == osrc.item_name
                                    })
                            })
                            .map(|(k, _)| k.clone())
                    });
                let mut dep_transfers: Vec<(
                    String,
                    crate::added_sources_state::AddedSourceDependency,
                    String,
                )> = Vec::new();
                let mut cached_orphan_manifest: Option<Result<Option<serde_json::Value>, ()>> =
                    None;
                for (dep_name, dep) in &orphan_record.dependencies {
                    if !dep.inserted {
                        continue;
                    }
                    let already_owned_elsewhere = preview_state.packages.iter().any(|(k, rec)| {
                        k.as_str() != orphan_key.as_str()
                            && rec.dependencies.get(dep_name).is_some_and(|d| d.inserted)
                    });
                    if already_owned_elsewhere {
                        continue;
                    }
                    let matching_survivor = preview_state
                        .packages
                        .iter()
                        .find(|(k, rec)| {
                            k.as_str() != orphan_key.as_str()
                                && rec
                                    .dependencies
                                    .get(dep_name)
                                    .is_some_and(|d| d.section == dep.section && d.spec == dep.spec)
                        })
                        .map(|(k, _)| k.clone())
                        .or_else(|| {
                            same_origin_survivor.as_ref().and_then(|k| {
                                preview_state
                                    .packages
                                    .get(k)
                                    .is_some_and(|rec| !rec.dependencies.contains_key(dep_name))
                                    .then(|| k.clone())
                            })
                        });
                    if let Some(target_key) = matching_survivor {
                        dep_transfers.push((dep_name.clone(), dep.clone(), target_key));
                    } else {
                        let manifest_state = if let Some(pm) =
                            preview_manifest.as_ref().or(initial_manifest.as_ref())
                        {
                            cached_orphan_manifest.get_or_insert_with(|| Ok(Some(pm.clone())))
                        } else {
                            cached_orphan_manifest.get_or_insert_with(|| {
                                match lpm_common::read_text_file_capped_nofollow(
                                    &project_dir.join("package.json"),
                                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                                ) {
                                    Ok(raw) => serde_json::from_str::<serde_json::Value>(
                                        lpm_common::strip_utf8_bom_str(&raw),
                                    )
                                    .map(Some)
                                    .map_err(|_| ()),
                                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                        Ok(None)
                                    }
                                    Err(_) => Err(()),
                                }
                            })
                        };
                        let dep_still_unchanged = match manifest_state {
                            Ok(Some(manifest)) => {
                                manifest
                                    .get(&dep.section)
                                    .and_then(serde_json::Value::as_object)
                                    .and_then(|sec| sec.get(dep_name))
                                    .and_then(serde_json::Value::as_str)
                                    == Some(dep.spec.as_str())
                            }
                            Ok(None) => false,
                            Err(()) => true,
                        };
                        if dep_still_unchanged {
                            can_drop = false;
                            break;
                        }
                    }
                }
                if !can_drop {
                    continue;
                }
                let orphan_files = orphan_record.files.clone();
                let orphan_created_dirs = orphan_record.created_directories.clone();
                for (path, plan_kind) in file_plans {
                    let old_file = &orphan_files[&path];
                    match plan_kind {
                        PreviewOrphanHandoff::KeepPeer => {}
                        PreviewOrphanHandoff::DowngradeSuccessor {
                            target_key,
                            target_path,
                        } => {
                            let tk = (target_key.clone(), target_path.clone());
                            if let Some(dst_file) = preview_state
                                .packages
                                .get(&target_key)
                                .and_then(|rec| rec.files.get(&target_path))
                                && !handoff_mutated_targets.contains(&tk)
                            {
                                let _ =
                                    preview_has_local_backup(&target_key, &target_path, dst_file)?;
                            }
                            if let Some(dst_file) = preview_state
                                .packages
                                .get_mut(&target_key)
                                .and_then(|rec| rec.files.get_mut(&target_path))
                            {
                                dst_file.action = Some(AddedSourceFileAction::Create);
                                dst_file.backup_path = None;
                                dst_file.backup_digest = None;
                                dst_file.backup_mode = None;
                                handoff_mutated_targets.insert(tk.clone());
                                handoff_virtual_local_backups.insert(tk, false);
                            }
                        }
                        PreviewOrphanHandoff::TransferOverwrite {
                            target_key,
                            target_path,
                        } => {
                            let src_local = if let Some(&v) = handoff_virtual_local_backups
                                .get(&(orphan_key.clone(), path.clone()))
                            {
                                v
                            } else {
                                preview_has_local_backup(&orphan_key, &path, old_file)?
                            };
                            let tk = (target_key.clone(), target_path.clone());
                            let dst_validated =
                                if let Some(&v) = handoff_virtual_local_backups.get(&tk) {
                                    Some(v)
                                } else if let Some(dst_file) = preview_state
                                    .packages
                                    .get(&target_key)
                                    .and_then(|rec| rec.files.get(&target_path))
                                {
                                    if dst_file.action.is_some() {
                                        Some(preview_has_local_backup(
                                            &target_key,
                                            &target_path,
                                            dst_file,
                                        )?)
                                    } else {
                                        Some(false)
                                    }
                                } else {
                                    None
                                };
                            if let Some(dst_file) = preview_state
                                .packages
                                .get_mut(&target_key)
                                .and_then(|rec| rec.files.get_mut(&target_path))
                            {
                                let same_bak = dst_file.action
                                    == Some(AddedSourceFileAction::Overwrite)
                                    && dst_file.backup_digest == old_file.backup_digest;
                                if same_bak {
                                    let dst_local = dst_validated.unwrap_or(false);
                                    let prefer_src = dst_file.layer > old_file.layer
                                        && dst_file.backup_digest == old_file.installed_digest;
                                    dst_file.backup_mode = if prefer_src {
                                        old_file.backup_mode.or(dst_file.backup_mode)
                                    } else {
                                        dst_file.backup_mode.or(old_file.backup_mode)
                                    };
                                    handoff_virtual_local_backups
                                        .insert(tk.clone(), src_local || dst_local);
                                } else {
                                    dst_file.action = old_file.action;
                                    dst_file.backup_path =
                                        Some(crate::added_sources_state::backup_path_for_file(
                                            &target_key,
                                            &target_path,
                                        ));
                                    dst_file.backup_digest = old_file.backup_digest.clone();
                                    dst_file.backup_mode = old_file.backup_mode;
                                    handoff_virtual_local_backups.insert(tk.clone(), src_local);
                                }
                                handoff_mutated_targets.insert(tk);
                            }
                        }
                    }
                }
                for (dep_name, dep, target_key) in dep_transfers {
                    if let Some(target_rec) = preview_state.packages.get_mut(&target_key) {
                        target_rec.dependencies.insert(dep_name, dep);
                    }
                }
                if !orphan_created_dirs.is_empty() {
                    let orphan_paths: Vec<&Path> =
                        orphan_files.keys().map(PathBuf::as_path).collect();
                    for (other_key, co_rec) in &mut preview_state.packages {
                        if other_key.as_str() == orphan_key.as_str() {
                            continue;
                        }
                        let mut shares_file = false;
                        'outer: for p in co_rec.files.keys() {
                            if !orphan_ids.contains(&portable_manifest_identity(p)) {
                                continue;
                            }
                            for op in &orphan_paths {
                                if same_physical_manifest_file(&project_root_canonical, p, op)? {
                                    shares_file = true;
                                    break 'outer;
                                }
                            }
                        }
                        if !shares_file {
                            continue;
                        }
                        let ancestors =
                            crate::added_sources_state::tracked_file_ancestor_directories(
                                co_rec.files.keys().map(PathBuf::as_path),
                            );
                        for dir in &orphan_created_dirs {
                            if ancestors.contains(dir) {
                                co_rec.created_directories.insert(dir.clone());
                            }
                        }
                    }
                }
                preview_state.packages.remove(&orphan_key);
                for (other_key, other_record) in &mut preview_state.packages {
                    if other_record.required_by.remove(&orphan_key)
                        && !graph_key_set.contains(other_key.as_str())
                        && other_record.transitive
                        && other_record.required_by.is_empty()
                        && other_record
                            .source
                            .as_ref()
                            .is_some_and(|src| src.kind == "shadcn")
                    {
                        newly_orphaned.push_back(other_key.clone());
                    }
                }
            }
        }
        let mut state_snapshots: Vec<(PathBuf, Option<String>)> = added_sources_state_snapshot
            .files
            .into_iter()
            .map(|(path, bytes)| {
                (
                    path,
                    bytes
                        .as_deref()
                        .map(crate::added_sources_state::digest_bytes),
                )
            })
            .collect();
        if let Some(pkg_snap) = preview_manifest_snapshot {
            state_snapshots.push(pkg_snap);
        }
        let handoff_dep_owners: HashSet<String> = if no_install_deps {
            HashSet::new()
        } else {
            desired_dep_names.iter().map(|s| (*s).to_string()).collect()
        };
        return Ok(ShadcnGraphOutcome {
            completion: crate::commands::install::InstallCompletion::confirmed(),
            item_jsons: Vec::new(),
            dry_run_previews: previews,
            dry_run_handoff: Some(ShadcnDryRunHandoff {
                state: preview_state,
                state_snapshots,
                manifest: preview_manifest,
                dependency_owners: handoff_dep_owners,
                planned_files: handoff_planned_files,
                mutated_targets: handoff_mutated_targets,
                virtual_local_backups: handoff_virtual_local_backups,
            }),
            warnings: all_warnings,
            ran_dependency_install: false,
        });
    }

    // Real delivery inside ONE transaction with coalesced npm install.
    if !json_output && let Some(first) = planned_items.first() {
        let buyer_alias = alias_override.map(String::from).or_else(|| {
            project_ctx.components_json.as_ref().and_then(|c| {
                c.aliases
                    .ui
                    .clone()
                    .or_else(|| c.aliases.components.clone())
            })
        });
        print_add_project_structure(
            &project_root_canonical,
            &first.primary_install_dir,
            &buyer_alias,
            "js",
            &project_ctx.framework,
        );
    }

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

    crate::install_recovery::enable_source_recovery();
    let mut file_dir_rollback = CreatedDirectoryRollback::new(&project_root_canonical)?;

    // Prepare ALL destination parent directories BEFORE writing any file,
    // record them in recovery + transaction rollback immediately, and resolve
    // final canonical destinations.
    let mut missing_directories: Vec<PathBuf> = all_dest_paths
        .iter()
        .filter_map(|p| p.parent())
        .flat_map(|parent| directories_to_create(&project_root_canonical, parent))
        .collect();
    missing_directories.sort_unstable();
    missing_directories.dedup();
    crate::install_recovery::record_source_directories(&missing_directories)?;

    let mut created_dirs_by_item: Vec<BTreeSet<PathBuf>> =
        vec![BTreeSet::new(); planned_items.len()];
    let mut created_canonical_dirs: Vec<PathBuf> = Vec::new();
    let mut final_dests_by_item: Vec<Vec<PathBuf>> = Vec::with_capacity(planned_items.len());
    let mut canonical_parents: HashMap<PathBuf, PathBuf> = HashMap::new();

    let prepare_result = (|| -> Result<(), LpmError> {
        for (item_idx, planned) in planned_items.iter().enumerate() {
            let mut item_finals = Vec::with_capacity(planned.files.len());
            for file in &planned.files {
                let parent = file.dest_path.parent().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "destination '{}' has no parent",
                        file.dest_path.display()
                    ))
                })?;
                let canonical_parent = if let Some(cached) = canonical_parents.get(parent) {
                    cached.clone()
                } else {
                    let canonical = prepare_safe_dest_parent_tracked(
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
                                created_dirs_by_item[item_idx].insert(rel_dir);
                            }
                        },
                    )?;
                    canonical_parents.insert(parent.to_path_buf(), canonical.clone());
                    canonical
                };
                let file_name = file.dest_path.file_name().ok_or_else(|| {
                    LpmError::SourcePackage(format!(
                        "destination '{}' has no file name",
                        file.dest_path.display()
                    ))
                })?;
                let final_dest = canonical_parent.join(file_name);
                if let Ok(meta) = final_dest.symlink_metadata()
                    && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_file())
                {
                    return Err(LpmError::SourcePackage(format!(
                        "refusing to overwrite non-regular destination '{}'",
                        lpm_common::sanitize_terminal_inline(&file.display_rel)
                    )));
                }
                validate_source_delivery_namespace(&project_root_canonical, &final_dest)?;
                let manifest_path = crate::added_sources_state::manifest_path_for_file(
                    &project_root_canonical,
                    &final_dest,
                );
                if !planned.owned_unchanged_sensitive.contains(&manifest_path) {
                    check_sensitive_root_action(
                        &project_root_canonical,
                        project_ctx.workspace_matcher.as_ref(),
                        &final_dest,
                        "write",
                        force,
                    )?;
                }
                item_finals.push(final_dest);
            }
            final_dests_by_item.push(item_finals);
        }
        Ok(())
    })();

    if let Err(error) = prepare_result {
        file_dir_rollback.rollback_best_effort();
        return Err(error);
    }
    if !created_canonical_dirs.is_empty() {
        created_canonical_dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
        created_canonical_dirs.dedup();
        crate::install_recovery::record_source_directories(&created_canonical_dirs)?;
        tx.remove_dirs_on_rollback(created_canonical_dirs);
    }

    // Recompute declared manifest paths from post-Pass-0 canonicalized
    // `final_dests_by_item` so directory-case canonicalization on APFS/NTFS
    // agrees identically between Pass 1 and Pass 2 stale reconciliation.
    let final_declared_manifest_paths: HashSet<PathBuf> = final_dests_by_item
        .iter()
        .flat_map(|item_finals| item_finals.iter())
        .map(|final_dest| {
            crate::added_sources_state::manifest_path_for_file(&project_root_canonical, final_dest)
        })
        .collect();

    // Take all previous records for items in this graph out of `added_sources_state`
    // before dependency & stale-file reconciliation, and index every previously
    // owned file across the graph so files moving between graph items on update
    // transfer ownership cleanly without being deleted as stale.
    let mut previous_records: Vec<Option<AddedSourceRecord>> =
        Vec::with_capacity(planned_items.len());
    let mut prev_record_by_id: Vec<HashMap<String, Vec<PathBuf>>> =
        Vec::with_capacity(planned_items.len());
    for planned in &planned_items {
        let resolved = &graph.items[planned.resolved_idx];
        let prev = added_sources_state.take_package(&resolved.key);
        let mut rec_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
        if let Some(rec) = &prev {
            for path in rec.files.keys() {
                rec_by_id
                    .entry(portable_manifest_identity(path))
                    .or_default()
                    .push(path.clone());
            }
        }
        prev_record_by_id.push(rec_by_id);
        previous_records.push(prev);
    }
    let mut touched_ids: HashSet<String> = final_declared_manifest_paths
        .iter()
        .map(|p| portable_manifest_identity(p))
        .collect();
    for rec in previous_records.iter().flatten() {
        for p in rec.files.keys() {
            touched_ids.insert(portable_manifest_identity(p));
        }
    }
    let prev_keys: Vec<&str> = planned_items
        .iter()
        .map(|p| graph.items[p.resolved_idx].key.as_str())
        .collect();
    backfill_layers_for_touched_files(
        &project_root_canonical,
        &touched_ids,
        &mut added_sources_state.packages,
        &prev_keys,
        &mut previous_records,
    )?;

    let previous_graph_indexes = build_previous_graph_file_indexes(
        &planned_items,
        &graph.items,
        &previous_records,
        &added_sources_state.packages,
    );
    let mut obsolete_transferred_backups: Vec<PathBuf> = Vec::new();
    let mut matched_old_manifest_paths: HashSet<PathBuf> = HashSet::new();
    let mut transferred_from_in_pass1: HashSet<(String, PathBuf)> = HashSet::new();
    let mut migrated_from_by_item: Vec<HashMap<PathBuf, PathBuf>> =
        vec![HashMap::new(); planned_items.len()];
    // Index out-of-graph tracked file owners once by portable identity so
    // co-ownership, version-drift updates, and digest refreshes stay O(1)
    // and handle case-insensitive aliases on macOS/Windows.
    let mut other_owners_by_id: HashMap<String, Vec<(String, PathBuf)>> = HashMap::new();
    for (other_key, other_rec) in &added_sources_state.packages {
        for other_path in other_rec.files.keys() {
            other_owners_by_id
                .entry(portable_manifest_identity(other_path))
                .or_default()
                .push((other_key.clone(), other_path.clone()));
        }
    }
    let mut co_owner_digest_updates: Vec<(String, PathBuf, PathBuf, String)> = Vec::new();
    let mut pass1_written_paths: HashSet<PathBuf> = HashSet::new();

    struct PerItemDeliveryStats {
        copied: usize,
        updated: usize,
        skipped: usize,
        file_actions: Vec<(String, String, &'static str)>,
        tracked_files: Vec<(PathBuf, AddedSourceFile)>,
        stale_changes: Vec<crate::commands::add::StaleChange>,
        stale_owned_directories: Vec<PathBuf>,
        added_env_keys: Vec<String>,
        removed_deps: Vec<plan::RemovedDependency>,
    }

    let mut per_item_stats: Vec<PerItemDeliveryStats> = Vec::with_capacity(planned_items.len());

    // Pass 1: write files across all items so `matched_old_manifest_paths` is
    // complete (including cross-item case-only transfers in any order) before
    // stale-file reconciliation runs.
    for (item_idx, planned) in planned_items.iter().enumerate() {
        let resolved = &graph.items[planned.resolved_idx];
        let rec_by_id = &prev_record_by_id[item_idx];
        let final_dests = &final_dests_by_item[item_idx];

        let mut copied = 0usize;
        let mut updated = 0usize;
        let mut skipped = 0usize;
        let mut file_actions: Vec<(String, String, &'static str)> =
            Vec::with_capacity(planned.files.len());
        let mut tracked_files: Vec<(PathBuf, AddedSourceFile)> =
            Vec::with_capacity(planned.files.len());

        if !json_output && !planned.files.is_empty() {
            install_ui::phase_line(crate::install_ui::terminal_line!(
                "Adding {}",
                install_ui::yellow(&lpm_common::sanitize_terminal_inline(&resolved.key))
            ));
        }

        for (file, dest_path) in planned.files.iter().zip(final_dests.iter()) {
            let manifest_path = crate::added_sources_state::manifest_path_for_file(
                &project_root_canonical,
                dest_path,
            );
            let direct_previous_match = match previous_records[item_idx].as_ref() {
                Some(record) => find_previous_file_for_dest(
                    &project_root_canonical,
                    record,
                    rec_by_id,
                    &final_declared_manifest_paths,
                    &manifest_path,
                    dest_path,
                )?
                .map(|(old_path, old_file, kind)| (old_path.clone(), old_file.clone(), kind)),
                None => None,
            };
            let direct_previous_file = direct_previous_match.as_ref().map(|(_, f, _)| f.clone());
            let transferred_previous = if direct_previous_file.is_none() {
                find_transferred_previous_file(
                    &project_root_canonical,
                    &resolved.key,
                    &previous_graph_indexes,
                    &final_declared_manifest_paths,
                    &manifest_path,
                    dest_path,
                )?
            } else {
                None
            };
            let case_only_rename_from = direct_previous_match
                .as_ref()
                .and_then(|(_, _, kind)| match kind {
                    PreviousFileMatchKind::SameFileNeedsRename(actual_rel) => {
                        Some(actual_rel.clone())
                    }
                    _ => None,
                })
                .or_else(|| {
                    transferred_previous
                        .as_ref()
                        .and_then(|(_, _, _, kind)| match kind {
                            PreviousFileMatchKind::SameFileNeedsRename(actual_rel) => {
                                Some(actual_rel.clone())
                            }
                            _ => None,
                        })
                });
            let migrated_old_manifest_path = direct_previous_match
                .as_ref()
                .filter(|(_, _, kind)| *kind != PreviousFileMatchKind::Exact)
                .map(|(old_path, _, _)| old_path.clone())
                .or_else(|| {
                    transferred_previous
                        .as_ref()
                        .filter(|(_, _, _, kind)| *kind != PreviousFileMatchKind::Exact)
                        .map(|(old_path, _, _, _)| old_path.clone())
                });
            if let Some(old_path) = &migrated_old_manifest_path {
                matched_old_manifest_paths.insert(old_path.clone());
            }
            let effective_previous = direct_previous_file
                .as_ref()
                .or_else(|| transferred_previous.as_ref().map(|(_, _, f, _)| f));

            let dest_existed = match std::fs::symlink_metadata(dest_path) {
                Ok(meta) => {
                    if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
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

            let manifest_id = portable_manifest_identity(&manifest_path);
            let current_digest = (dest_existed
                && (effective_previous.is_some()
                    || other_owners_by_id.contains_key(&manifest_id)
                    || previous_records.iter().enumerate().any(|(j, _)| {
                        j != item_idx && prev_record_by_id[j].contains_key(&manifest_id)
                    })))
            .then(|| crate::added_sources_state::digest_file(dest_path))
            .transpose()?;
            let max_other_layer = max_other_owner_layer(
                &project_root_canonical,
                &manifest_path,
                migrated_old_manifest_path.as_deref(),
                &manifest_id,
                Some(item_idx),
                &planned_items,
                &graph.items,
                &other_owners_by_id,
                &added_sources_state.packages,
                &previous_records,
                &prev_record_by_id,
                &transferred_from_in_pass1,
            )?;
            let my_prev_layer = effective_previous
                .filter(|p| p.action.is_some())
                .and_then(|p| p.layer);
            let max_layer = max_other_layer.max(my_prev_layer.unwrap_or(0));
            let shadowed_by_other_overwrite = my_prev_layer.is_some_and(|l| max_other_layer > l);
            let previous_is_current = !shadowed_by_other_overwrite
                && plan::managed_file_matches(effective_previous, current_digest.as_deref());
            let incoming_digest = crate::added_sources_state::digest_bytes(file.content.as_bytes());

            // Collect out-of-graph active owners at `max_layer` whose digest
            // matches the live on-disk file (never buried lower layers).
            let mut top_layer_matching_other_owners: Vec<(String, PathBuf)> = Vec::new();
            if let Some(disk_digest) = current_digest.as_deref()
                && max_layer > 0
                && let Some(candidates) = other_owners_by_id.get(&manifest_id)
            {
                for (other_key, other_path) in candidates {
                    let Some(other_file) = added_sources_state
                        .packages
                        .get(other_key)
                        .and_then(|rec| rec.files.get(other_path))
                    else {
                        continue;
                    };
                    if other_file.action.is_none()
                        || other_file.layer != Some(max_layer)
                        || other_file.installed_digest.as_deref() != Some(disk_digest)
                    {
                        continue;
                    }
                    let same_file = other_path == &manifest_path
                        || migrated_old_manifest_path.as_deref() == Some(other_path.as_path())
                        || same_physical_manifest_file(
                            &project_root_canonical,
                            other_path,
                            &manifest_path,
                        )?;
                    if same_file {
                        top_layer_matching_other_owners
                            .push((other_key.clone(), other_path.clone()));
                    }
                }
            }
            let same_origin_co_owner: Option<(String, PathBuf)> = if effective_previous.is_none() {
                let item_name_trimmed = resolved.item.name.trim();
                top_layer_matching_other_owners
                    .iter()
                    .find(|(other_key, _)| {
                        !(resolved.key.starts_with('@') && other_key.starts_with('@'))
                            && added_sources_state
                                .packages
                                .get(other_key)
                                .and_then(|rec| rec.source.as_ref())
                                .is_some_and(|src| {
                                    src.kind == "shadcn"
                                        && src.url == resolved.redacted_url
                                        && src.item_name.as_deref() == Some(item_name_trimmed)
                                })
                    })
                    .cloned()
            } else {
                None
            };

            if previous_is_current {
                let previous = effective_previous.expect("checked above");
                if previous.installed_digest.as_deref() == Some(incoming_digest.as_str()) {
                    let keep_layer = Some(previous.layer.unwrap_or_else(|| max_layer.max(1)));
                    let mut tracked = if let Some((old_manifest_path, old_owner, old_file, _)) =
                        &transferred_previous
                    {
                        transferred_from_in_pass1
                            .insert((old_owner.clone(), old_manifest_path.clone()));
                        if old_manifest_path != &manifest_path {
                            migrated_from_by_item[item_idx]
                                .insert(manifest_path.clone(), old_manifest_path.clone());
                        }
                        transfer_file_provenance(
                            &project_root_canonical,
                            old_owner,
                            &resolved.key,
                            old_manifest_path,
                            &manifest_path,
                            Some(Path::new(&file.source_path)),
                            old_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?
                    } else if let Some(old_rel) = &migrated_old_manifest_path {
                        migrated_from_by_item[item_idx]
                            .insert(manifest_path.clone(), old_rel.clone());
                        transfer_file_provenance(
                            &project_root_canonical,
                            &resolved.key,
                            &resolved.key,
                            old_rel,
                            &manifest_path,
                            Some(Path::new(&file.source_path)),
                            previous,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?
                    } else {
                        validate_previous_file_provenance(
                            project_dir,
                            &resolved.key,
                            &manifest_path,
                            previous,
                        )?;
                        let mut tracked = previous.clone();
                        tracked.source = Some(PathBuf::from(&file.source_path));
                        tracked
                    };
                    tracked.layer = keep_layer;
                    if let Some(old_rel) = &case_only_rename_from {
                        rename_case_only_with_rollback(
                            &project_root_canonical.join(old_rel),
                            dest_path,
                            Some(file.content.as_bytes()),
                            &mut tx,
                        )?;
                    }
                    if migrated_old_manifest_path.is_some() {
                        for (other_key, other_path) in &top_layer_matching_other_owners {
                            if other_path != &manifest_path {
                                co_owner_digest_updates.push((
                                    other_key.clone(),
                                    other_path.clone(),
                                    manifest_path.clone(),
                                    incoming_digest.clone(),
                                ));
                            }
                        }
                    }
                    tracked_files.push((manifest_path, tracked));
                    skipped += 1;
                    file_actions.push((file.source_path.clone(), file.display_rel.clone(), "skip"));
                    continue;
                }
            }

            // When another tracked record already actively owns this exact file
            // at the top layer with the exact same bytes, join that top layer as
            // a clean `Create` co-owner (even under `--force`).
            if effective_previous.is_none()
                && dest_existed
                && current_digest.as_deref() == Some(incoming_digest.as_str())
                && let Some((_, existing_manifest_path)) = top_layer_matching_other_owners.first()
            {
                tracked_files.push((
                    existing_manifest_path.clone(),
                    AddedSourceFile {
                        source: Some(PathBuf::from(&file.source_path)),
                        installed_digest: Some(incoming_digest),
                        action: Some(AddedSourceFileAction::Create),
                        backup_path: None,
                        backup_digest: None,
                        backup_mode: None,
                        layer: Some(max_layer),
                    },
                ));
                skipped += 1;
                file_actions.push((file.source_path.clone(), file.display_rel.clone(), "skip"));
                continue;
            }

            if !force && planned.owned_unchanged_sensitive.contains(&manifest_path) {
                check_sensitive_root_action(
                    &project_root_canonical,
                    project_ctx.workspace_matcher.as_ref(),
                    dest_path,
                    "write",
                    force,
                )?;
            }

            if dest_existed && !previous_is_current && same_origin_co_owner.is_none() {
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
                        file_actions.push((
                            file.source_path.clone(),
                            file.display_rel.clone(),
                            "skip",
                        ));
                        if let Some(prev) = direct_previous_file {
                            let kept_path = case_only_rename_from.unwrap_or(manifest_path);
                            if let Some(old_rel) = &migrated_old_manifest_path
                                && old_rel != &kept_path
                                && prev.action.is_some()
                            {
                                migrated_from_by_item[item_idx]
                                    .insert(kept_path.clone(), old_rel.clone());
                                if !shadowed_by_other_overwrite {
                                    for (other_key, other_path) in &top_layer_matching_other_owners
                                    {
                                        if other_path != &kept_path
                                            && let Some(other_digest) = added_sources_state
                                                .packages
                                                .get(other_key)
                                                .and_then(|r| r.files.get(other_path))
                                                .and_then(|f| f.installed_digest.clone())
                                        {
                                            co_owner_digest_updates.push((
                                                other_key.clone(),
                                                other_path.clone(),
                                                kept_path.clone(),
                                                other_digest,
                                            ));
                                        }
                                    }
                                }
                                let adopted = transfer_file_provenance(
                                    &project_root_canonical,
                                    &resolved.key,
                                    &resolved.key,
                                    old_rel,
                                    &kept_path,
                                    Some(Path::new(&file.source_path)),
                                    &prev,
                                    &mut tx,
                                    &mut obsolete_transferred_backups,
                                )?;
                                tracked_files.push((kept_path, adopted));
                            } else {
                                tracked_files.push((kept_path, prev));
                            }
                        } else if let Some((old_manifest_path, old_owner, old_file, _)) =
                            transferred_previous
                                .as_ref()
                                .filter(|(_, _, f, _)| f.action.is_some())
                        {
                            transferred_from_in_pass1
                                .insert((old_owner.clone(), old_manifest_path.clone()));
                            let kept_path = case_only_rename_from.unwrap_or(manifest_path);
                            if old_manifest_path != &kept_path {
                                migrated_from_by_item[item_idx]
                                    .insert(kept_path.clone(), old_manifest_path.clone());
                                if !shadowed_by_other_overwrite {
                                    for (other_key, other_path) in &top_layer_matching_other_owners
                                    {
                                        if other_path != &kept_path
                                            && let Some(other_digest) = added_sources_state
                                                .packages
                                                .get(other_key)
                                                .and_then(|r| r.files.get(other_path))
                                                .and_then(|f| f.installed_digest.clone())
                                        {
                                            co_owner_digest_updates.push((
                                                other_key.clone(),
                                                other_path.clone(),
                                                kept_path.clone(),
                                                other_digest,
                                            ));
                                        }
                                    }
                                }
                            }
                            let adopted = transfer_file_provenance(
                                &project_root_canonical,
                                old_owner,
                                &resolved.key,
                                old_manifest_path,
                                &kept_path,
                                Some(Path::new(&file.source_path)),
                                old_file,
                                &mut tx,
                                &mut obsolete_transferred_backups,
                            )?;
                            tracked_files.push((kept_path, adopted));
                        } else if matches!(action, ConflictAction::Unchanged)
                            && let Some((_, existing_manifest_path)) =
                                top_layer_matching_other_owners.first()
                        {
                            tracked_files.push((
                                existing_manifest_path.clone(),
                                AddedSourceFile {
                                    source: Some(PathBuf::from(&file.source_path)),
                                    installed_digest: Some(incoming_digest),
                                    action: Some(AddedSourceFileAction::Create),
                                    backup_path: None,
                                    backup_digest: None,
                                    backup_mode: None,
                                    layer: Some(max_layer),
                                },
                            ));
                        }
                        continue;
                    }
                }
            }

            // Same-origin shadcn co-owner (e.g. `@t/button` already installed at
            // v1 and now `http://.../r/button.json` arrives at v1 or v2): join
            // `max_layer` and refresh every owner at `max_layer` (never buried
            // lower layers).
            if let Some((_, existing_manifest_path)) = &same_origin_co_owner {
                if current_digest.as_deref() == Some(incoming_digest.as_str()) {
                    tracked_files.push((
                        existing_manifest_path.clone(),
                        AddedSourceFile {
                            source: Some(PathBuf::from(&file.source_path)),
                            installed_digest: Some(incoming_digest),
                            action: Some(AddedSourceFileAction::Create),
                            backup_path: None,
                            backup_digest: None,
                            backup_mode: None,
                            layer: Some(max_layer),
                        },
                    ));
                    skipped += 1;
                    file_actions.push((file.source_path.clone(), file.display_rel.clone(), "skip"));
                    continue;
                }
                let write_target = project_root_canonical.join(existing_manifest_path);
                if !force {
                    check_sensitive_root_action(
                        &project_root_canonical,
                        project_ctx.workspace_matcher.as_ref(),
                        &write_target,
                        "write",
                        force,
                    )?;
                }
                tx.snapshot_optional_path(&write_target).map_err(|error| {
                    LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!(
                            "failed to snapshot destination '{}': {error}",
                            write_target.display()
                        ),
                    ))
                })?;
                crate::install_recovery::write_source_with(&write_target, None, |writer| {
                    writer.write_all(file.content.as_bytes())
                })
                .map_err(LpmError::Io)?;
                tx.restore_only_if_unchanged(&write_target, file.content.as_bytes())
                    .map_err(LpmError::Io)?;
                for (other_key, other_path) in &top_layer_matching_other_owners {
                    co_owner_digest_updates.push((
                        other_key.clone(),
                        other_path.clone(),
                        other_path.clone(),
                        incoming_digest.clone(),
                    ));
                }
                pass1_written_paths.insert(manifest_path.clone());
                pass1_written_paths.insert(existing_manifest_path.clone());
                tracked_files.push((
                    existing_manifest_path.clone(),
                    AddedSourceFile {
                        source: Some(PathBuf::from(&file.source_path)),
                        installed_digest: Some(incoming_digest),
                        action: Some(AddedSourceFileAction::Create),
                        backup_path: None,
                        backup_digest: None,
                        backup_mode: None,
                        layer: Some(max_layer),
                    },
                ));
                updated += 1;
                file_actions.push((
                    file.source_path.clone(),
                    file.display_rel.clone(),
                    "overwrite",
                ));
                if !json_output {
                    print_add_file(&file.display_rel);
                }
                continue;
            }

            // When a forced/interactive update overwrites disk from a buried
            // lower layer (`my_l < max_layer`) or from a non-current layer that
            // still has co-owners at `my_l` (or recreates a deleted file when
            // co-owned/shadowed), unwind `prev` cleanly out of `my_l` across
            // BOTH out-of-graph `added_sources_state` and other in-graph
            // `previous_records`, then place `resolved.key` at the top of the
            // stack (`max_layer` as `Create` if bytes match `max_layer`, or
            // `max_layer + 1`).
            enum RelinkPeer {
                OutOfGraph { pkg_key: String, path: PathBuf },
                InGraphPrev { other_idx: usize, path: PathBuf },
            }
            let mut relinked_to_top = false;
            let mut join_top_layer_peer_path: Option<PathBuf> = None;
            let relink_source: Option<(&str, PathBuf, AddedSourceFile, bool)> = if let Some(prev) =
                direct_previous_file.as_ref().filter(|p| p.action.is_some())
            {
                let prev_old_path = migrated_old_manifest_path
                    .clone()
                    .unwrap_or_else(|| manifest_path.clone());
                Some((resolved.key.as_str(), prev_old_path, prev.clone(), false))
            } else if let Some((old_manifest_path, old_owner, old_file, _)) = transferred_previous
                .as_ref()
                .filter(|(_, _, f, _)| f.action.is_some())
            {
                Some((
                    old_owner.as_str(),
                    old_manifest_path.clone(),
                    old_file.clone(),
                    true,
                ))
            } else {
                None
            };
            if let Some((prev_owner_key, prev_old_path, prev, is_transferred)) = relink_source
                && let Some(my_l) = prev.layer
            {
                type RelinkOwnerEntry = (
                    RelinkPeer,
                    String,
                    PathBuf,
                    u64,
                    AddedSourceFileAction,
                    Option<String>,
                    Option<String>,
                );
                let mut other_owners_on_file: Vec<RelinkOwnerEntry> = Vec::new();
                if let Some(cands) = other_owners_by_id.get(&manifest_id) {
                    for (other_key, other_path) in cands {
                        let Some(f) = added_sources_state
                            .packages
                            .get(other_key)
                            .and_then(|r| r.files.get(other_path))
                        else {
                            continue;
                        };
                        let Some(act) = f.action else {
                            continue;
                        };
                        let same_file = other_path == &manifest_path
                            || migrated_old_manifest_path.as_deref() == Some(other_path.as_path())
                            || same_physical_manifest_file(
                                &project_root_canonical,
                                other_path,
                                &manifest_path,
                            )?;
                        if same_file {
                            other_owners_on_file.push((
                                RelinkPeer::OutOfGraph {
                                    pkg_key: other_key.clone(),
                                    path: other_path.clone(),
                                },
                                other_key.clone(),
                                other_path.clone(),
                                f.layer.unwrap_or(0),
                                act,
                                f.installed_digest.clone(),
                                f.backup_digest.clone(),
                            ));
                        }
                    }
                }
                for (other_idx, prev_rec) in previous_records.iter().enumerate() {
                    if other_idx == item_idx {
                        continue;
                    }
                    let Some(rec) = prev_rec.as_ref() else {
                        continue;
                    };
                    let Some(paths) = prev_record_by_id[other_idx].get(&manifest_id) else {
                        continue;
                    };
                    let other_owner_key = &graph.items[planned_items[other_idx].resolved_idx].key;
                    for other_path in paths {
                        if transferred_from_in_pass1
                            .contains(&(other_owner_key.clone(), other_path.clone()))
                            || (is_transferred
                                && other_owner_key.as_str() == prev_owner_key
                                && other_path == &prev_old_path)
                        {
                            continue;
                        }
                        let Some(f) = rec.files.get(other_path) else {
                            continue;
                        };
                        let Some(act) = f.action else {
                            continue;
                        };
                        let same_file = other_path == &manifest_path
                            || migrated_old_manifest_path.as_deref() == Some(other_path.as_path())
                            || same_physical_manifest_file(
                                &project_root_canonical,
                                other_path,
                                &manifest_path,
                            )?;
                        if same_file {
                            other_owners_on_file.push((
                                RelinkPeer::InGraphPrev {
                                    other_idx,
                                    path: other_path.clone(),
                                },
                                other_owner_key.clone(),
                                other_path.clone(),
                                f.layer.unwrap_or(0),
                                act,
                                f.installed_digest.clone(),
                                f.backup_digest.clone(),
                            ));
                        }
                    }
                }

                let has_other_at_my_layer = other_owners_on_file
                    .iter()
                    .any(|(_, _, _, l, _, _, _)| *l == my_l);
                let needs_relink =
                    shadowed_by_other_overwrite || (!previous_is_current && has_other_at_my_layer);
                if needs_relink {
                    validate_previous_file_provenance(
                        &project_root_canonical,
                        prev_owner_key,
                        &prev_old_path,
                        &prev,
                    )?;
                    if is_transferred {
                        transferred_from_in_pass1
                            .insert((prev_owner_key.to_string(), prev_old_path.clone()));
                        if prev_old_path != manifest_path {
                            migrated_from_by_item[item_idx]
                                .insert(manifest_path.clone(), prev_old_path.clone());
                        }
                    } else if let Some(old_rel) = &migrated_old_manifest_path {
                        migrated_from_by_item[item_idx]
                            .insert(manifest_path.clone(), old_rel.clone());
                    }

                    // Case A: another owner exists at `my_l`.
                    let mut same_layer_peers: Vec<usize> = other_owners_on_file
                        .iter()
                        .enumerate()
                        .filter(|(_, (_, _, _, l, _, _, _))| *l == my_l)
                        .map(|(i, _)| i)
                        .collect();
                    same_layer_peers.sort_by(|&a, &b| {
                        (&other_owners_on_file[a].1, &other_owners_on_file[a].2)
                            .cmp(&(&other_owners_on_file[b].1, &other_owners_on_file[b].2))
                    });
                    if !same_layer_peers.is_empty() {
                        match prev.action.expect("checked above") {
                            AddedSourceFileAction::Create => {}
                            AddedSourceFileAction::Overwrite => {
                                if let Some(&peer_i) = same_layer_peers.iter().find(|&&i| {
                                    other_owners_on_file[i].4 == AddedSourceFileAction::Create
                                }) {
                                    match &other_owners_on_file[peer_i].0 {
                                        RelinkPeer::OutOfGraph { pkg_key, path } => {
                                            let peer_src = if let Some(pf) = added_sources_state
                                                .packages
                                                .get(pkg_key)
                                                .and_then(|r| r.files.get(path))
                                            {
                                                validate_previous_file_provenance(
                                                    &project_root_canonical,
                                                    pkg_key,
                                                    path,
                                                    pf,
                                                )?;
                                                pf.source.clone()
                                            } else {
                                                None
                                            };
                                            let adopted = transfer_file_provenance(
                                                &project_root_canonical,
                                                prev_owner_key,
                                                pkg_key,
                                                &prev_old_path,
                                                path,
                                                peer_src.as_deref(),
                                                &prev,
                                                &mut tx,
                                                &mut obsolete_transferred_backups,
                                            )?;
                                            if let Some(pf) = added_sources_state
                                                .packages
                                                .get_mut(pkg_key)
                                                .and_then(|r| r.files.get_mut(path))
                                            {
                                                pf.action = adopted.action;
                                                pf.backup_path = adopted.backup_path;
                                                pf.backup_digest = adopted.backup_digest;
                                                pf.backup_mode = adopted.backup_mode;
                                            }
                                        }
                                        RelinkPeer::InGraphPrev { other_idx, path } => {
                                            let peer_key = &graph.items
                                                [planned_items[*other_idx].resolved_idx]
                                                .key;
                                            let peer_src = if let Some(pf) = previous_records
                                                [*other_idx]
                                                .as_ref()
                                                .and_then(|r| r.files.get(path))
                                            {
                                                validate_previous_file_provenance(
                                                    &project_root_canonical,
                                                    peer_key,
                                                    path,
                                                    pf,
                                                )?;
                                                pf.source.clone()
                                            } else {
                                                None
                                            };
                                            let adopted = transfer_file_provenance(
                                                &project_root_canonical,
                                                prev_owner_key,
                                                peer_key,
                                                &prev_old_path,
                                                path,
                                                peer_src.as_deref(),
                                                &prev,
                                                &mut tx,
                                                &mut obsolete_transferred_backups,
                                            )?;
                                            if let Some(pf) = previous_records[*other_idx]
                                                .as_mut()
                                                .and_then(|r| r.files.get_mut(path))
                                            {
                                                pf.action = adopted.action;
                                                pf.backup_path = adopted.backup_path;
                                                pf.backup_digest = adopted.backup_digest;
                                                pf.backup_mode = adopted.backup_mode;
                                            }
                                        }
                                    }
                                } else if let Some(&peer_i) = same_layer_peers.iter().find(|&&i| {
                                    other_owners_on_file[i].4 == AddedSourceFileAction::Overwrite
                                        && other_owners_on_file[i].6 == prev.backup_digest
                                }) {
                                    // Another Overwrite at `my_l` already protects
                                    // the exact same original backup; hand our local
                                    // copy to it (preserving its local copy and
                                    // backup mode if it already has one) or retire ours.
                                    match &other_owners_on_file[peer_i].0 {
                                        RelinkPeer::OutOfGraph { pkg_key, path } => {
                                            if let Some(pf) = added_sources_state
                                                .packages
                                                .get_mut(pkg_key)
                                                .and_then(|r| r.files.get_mut(path))
                                            {
                                                transfer_same_backup_overwrite_provenance(
                                                    &project_root_canonical,
                                                    prev_owner_key,
                                                    pkg_key,
                                                    &prev_old_path,
                                                    path,
                                                    &prev,
                                                    pf,
                                                    &mut tx,
                                                    &mut obsolete_transferred_backups,
                                                )?;
                                            }
                                        }
                                        RelinkPeer::InGraphPrev { other_idx, path } => {
                                            let peer_key = &graph.items
                                                [planned_items[*other_idx].resolved_idx]
                                                .key;
                                            if let Some(pf) = previous_records[*other_idx]
                                                .as_mut()
                                                .and_then(|r| r.files.get_mut(path))
                                            {
                                                transfer_same_backup_overwrite_provenance(
                                                    &project_root_canonical,
                                                    prev_owner_key,
                                                    peer_key,
                                                    &prev_old_path,
                                                    path,
                                                    &prev,
                                                    pf,
                                                    &mut tx,
                                                    &mut obsolete_transferred_backups,
                                                )?;
                                            }
                                        }
                                    }
                                } else {
                                    return Err(LpmError::SourcePackage(format!(
                                        "source state has conflicting overwrite backups at the same layer for '{}'",
                                        manifest_path.display()
                                    )));
                                }
                            }
                        }
                    } else if let Some(next_l) = other_owners_on_file
                        .iter()
                        .filter(|(_, _, _, l, _, _, _)| *l > my_l)
                        .map(|(_, _, _, l, _, _, _)| *l)
                        .min()
                    {
                        // Case B: splice into the unique Overwrite at `next_l`
                        // when no manual edit separates `my_l` from `next_l`.
                        let next_overwrites: Vec<usize> = other_owners_on_file
                            .iter()
                            .enumerate()
                            .filter(|(_, (_, _, _, l, act, _, _))| {
                                *l == next_l && *act == AddedSourceFileAction::Overwrite
                            })
                            .map(|(i, _)| i)
                            .collect();
                        if next_overwrites.len() > 1 {
                            return Err(LpmError::SourcePackage(format!(
                                "source state has an ambiguous overwrite chain for '{}'",
                                manifest_path.display()
                            )));
                        }
                        if next_overwrites.len() == 1 {
                            let succ_i = next_overwrites[0];
                            if prev.action == Some(AddedSourceFileAction::Overwrite)
                                && other_owners_on_file[succ_i].6 == prev.backup_digest
                            {
                                match &other_owners_on_file[succ_i].0 {
                                    RelinkPeer::OutOfGraph { pkg_key, path } => {
                                        if let Some(sf) = added_sources_state
                                            .packages
                                            .get_mut(pkg_key)
                                            .and_then(|r| r.files.get_mut(path))
                                        {
                                            transfer_same_backup_overwrite_provenance(
                                                &project_root_canonical,
                                                prev_owner_key,
                                                pkg_key,
                                                &prev_old_path,
                                                path,
                                                &prev,
                                                sf,
                                                &mut tx,
                                                &mut obsolete_transferred_backups,
                                            )?;
                                        }
                                    }
                                    RelinkPeer::InGraphPrev { other_idx, path } => {
                                        let succ_key = &graph.items
                                            [planned_items[*other_idx].resolved_idx]
                                            .key;
                                        if let Some(sf) = previous_records[*other_idx]
                                            .as_mut()
                                            .and_then(|r| r.files.get_mut(path))
                                        {
                                            transfer_same_backup_overwrite_provenance(
                                                &project_root_canonical,
                                                prev_owner_key,
                                                succ_key,
                                                &prev_old_path,
                                                path,
                                                &prev,
                                                sf,
                                                &mut tx,
                                                &mut obsolete_transferred_backups,
                                            )?;
                                        }
                                    }
                                }
                            } else if other_owners_on_file[succ_i].6 == prev.installed_digest {
                                match prev.action.expect("checked above") {
                                    AddedSourceFileAction::Overwrite => {
                                        match &other_owners_on_file[succ_i].0 {
                                            RelinkPeer::OutOfGraph { pkg_key, path } => {
                                                let succ_src = if let Some(sf) = added_sources_state
                                                    .packages
                                                    .get(pkg_key)
                                                    .and_then(|r| r.files.get(path))
                                                {
                                                    validate_previous_file_provenance(
                                                        &project_root_canonical,
                                                        pkg_key,
                                                        path,
                                                        sf,
                                                    )?;
                                                    sf.source.clone()
                                                } else {
                                                    None
                                                };
                                                let adopted = transfer_file_provenance(
                                                    &project_root_canonical,
                                                    prev_owner_key,
                                                    pkg_key,
                                                    &prev_old_path,
                                                    path,
                                                    succ_src.as_deref(),
                                                    &prev,
                                                    &mut tx,
                                                    &mut obsolete_transferred_backups,
                                                )?;
                                                if let Some(sf) = added_sources_state
                                                    .packages
                                                    .get_mut(pkg_key)
                                                    .and_then(|r| r.files.get_mut(path))
                                                {
                                                    sf.action = adopted.action;
                                                    sf.backup_path = adopted.backup_path;
                                                    sf.backup_digest = adopted.backup_digest;
                                                    sf.backup_mode = adopted.backup_mode;
                                                }
                                            }
                                            RelinkPeer::InGraphPrev { other_idx, path } => {
                                                let succ_key = &graph.items
                                                    [planned_items[*other_idx].resolved_idx]
                                                    .key;
                                                let succ_src = if let Some(sf) = previous_records
                                                    [*other_idx]
                                                    .as_ref()
                                                    .and_then(|r| r.files.get(path))
                                                {
                                                    validate_previous_file_provenance(
                                                        &project_root_canonical,
                                                        succ_key,
                                                        path,
                                                        sf,
                                                    )?;
                                                    sf.source.clone()
                                                } else {
                                                    None
                                                };
                                                let adopted = transfer_file_provenance(
                                                    &project_root_canonical,
                                                    prev_owner_key,
                                                    succ_key,
                                                    &prev_old_path,
                                                    path,
                                                    succ_src.as_deref(),
                                                    &prev,
                                                    &mut tx,
                                                    &mut obsolete_transferred_backups,
                                                )?;
                                                if let Some(sf) = previous_records[*other_idx]
                                                    .as_mut()
                                                    .and_then(|r| r.files.get_mut(path))
                                                {
                                                    sf.action = adopted.action;
                                                    sf.backup_path = adopted.backup_path;
                                                    sf.backup_digest = adopted.backup_digest;
                                                    sf.backup_mode = adopted.backup_mode;
                                                }
                                            }
                                        }
                                    }
                                    AddedSourceFileAction::Create => {
                                        match &other_owners_on_file[succ_i].0 {
                                            RelinkPeer::OutOfGraph { pkg_key, path } => {
                                                if let Some(sf) = added_sources_state
                                                    .packages
                                                    .get_mut(pkg_key)
                                                    .and_then(|r| r.files.get_mut(path))
                                                {
                                                    retire_validated_backup(
                                                        &project_root_canonical,
                                                        pkg_key,
                                                        path,
                                                        sf,
                                                        &mut obsolete_transferred_backups,
                                                    )?;
                                                }
                                            }
                                            RelinkPeer::InGraphPrev { other_idx, path } => {
                                                let succ_key = &graph.items
                                                    [planned_items[*other_idx].resolved_idx]
                                                    .key;
                                                if let Some(sf) = previous_records[*other_idx]
                                                    .as_mut()
                                                    .and_then(|r| r.files.get_mut(path))
                                                {
                                                    retire_validated_backup(
                                                        &project_root_canonical,
                                                        succ_key,
                                                        path,
                                                        sf,
                                                        &mut obsolete_transferred_backups,
                                                    )?;
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if prev.action == Some(AddedSourceFileAction::Overwrite) {
                                // A manual user edit sits between `my_l` and
                                // `next_l`, so `next_l` already protects the
                                // user's newer edit. Retire `prev`'s superseded
                                // backup before pushing `prev` on top.
                                let mut retired = prev.clone();
                                retire_validated_backup(
                                    &project_root_canonical,
                                    prev_owner_key,
                                    &prev_old_path,
                                    &mut retired,
                                    &mut obsolete_transferred_backups,
                                )?;
                            }
                        } else if prev.action == Some(AddedSourceFileAction::Overwrite) {
                            // `next_l` is a pure `Create` layer (e.g. user
                            // deleted the file and another package recreated
                            // it): hand `prev`'s original backup onto the first
                            // `Create` owner at `next_l` so removing both later
                            // still restores the user's original file.
                            if let Some(target_i) = other_owners_on_file
                                .iter()
                                .enumerate()
                                .filter(|(_, (_, _, _, l, act, _, _))| {
                                    *l == next_l && *act == AddedSourceFileAction::Create
                                })
                                .min_by(|(_, a), (_, b)| (&a.1, &a.2).cmp(&(&b.1, &b.2)))
                                .map(|(i, _)| i)
                            {
                                match &other_owners_on_file[target_i].0 {
                                    RelinkPeer::OutOfGraph { pkg_key, path } => {
                                        let dst_src = if let Some(sf) = added_sources_state
                                            .packages
                                            .get(pkg_key)
                                            .and_then(|r| r.files.get(path))
                                        {
                                            validate_previous_file_provenance(
                                                &project_root_canonical,
                                                pkg_key,
                                                path,
                                                sf,
                                            )?;
                                            sf.source.clone()
                                        } else {
                                            None
                                        };
                                        let adopted = transfer_file_provenance(
                                            &project_root_canonical,
                                            prev_owner_key,
                                            pkg_key,
                                            &prev_old_path,
                                            path,
                                            dst_src.as_deref(),
                                            &prev,
                                            &mut tx,
                                            &mut obsolete_transferred_backups,
                                        )?;
                                        if let Some(sf) = added_sources_state
                                            .packages
                                            .get_mut(pkg_key)
                                            .and_then(|r| r.files.get_mut(path))
                                        {
                                            sf.action = adopted.action;
                                            sf.backup_path = adopted.backup_path;
                                            sf.backup_digest = adopted.backup_digest;
                                            sf.backup_mode = adopted.backup_mode;
                                        }
                                    }
                                    RelinkPeer::InGraphPrev { other_idx, path } => {
                                        let dst_key = &graph.items
                                            [planned_items[*other_idx].resolved_idx]
                                            .key;
                                        let dst_src = if let Some(sf) = previous_records[*other_idx]
                                            .as_ref()
                                            .and_then(|r| r.files.get(path))
                                        {
                                            validate_previous_file_provenance(
                                                &project_root_canonical,
                                                dst_key,
                                                path,
                                                sf,
                                            )?;
                                            sf.source.clone()
                                        } else {
                                            None
                                        };
                                        let adopted = transfer_file_provenance(
                                            &project_root_canonical,
                                            prev_owner_key,
                                            dst_key,
                                            &prev_old_path,
                                            path,
                                            dst_src.as_deref(),
                                            &prev,
                                            &mut tx,
                                            &mut obsolete_transferred_backups,
                                        )?;
                                        if let Some(sf) = previous_records[*other_idx]
                                            .as_mut()
                                            .and_then(|r| r.files.get_mut(path))
                                        {
                                            sf.action = adopted.action;
                                            sf.backup_path = adopted.backup_path;
                                            sf.backup_digest = adopted.backup_digest;
                                            sf.backup_mode = adopted.backup_mode;
                                        }
                                    }
                                }
                            } else {
                                let mut retired = prev.clone();
                                retire_validated_backup(
                                    &project_root_canonical,
                                    prev_owner_key,
                                    &prev_old_path,
                                    &mut retired,
                                    &mut obsolete_transferred_backups,
                                )?;
                            }
                        }
                    }

                    relinked_to_top = true;
                    if dest_existed && current_digest.as_deref() == Some(incoming_digest.as_str()) {
                        join_top_layer_peer_path = other_owners_on_file
                            .iter()
                            .filter(|(_, _, _, l, _, d, _)| {
                                *l == max_layer && d.as_deref() == current_digest.as_deref()
                            })
                            .min_by(|a, b| (&a.1, &a.2).cmp(&(&b.1, &b.2)))
                            .map(|(_, _, p, _, _, _, _)| p.clone());
                        if let Some(peer_path) = &join_top_layer_peer_path
                            && peer_path != &prev_old_path
                        {
                            migrated_from_by_item[item_idx]
                                .insert(peer_path.clone(), prev_old_path.clone());
                            matched_old_manifest_paths.insert(prev_old_path.clone());
                        }
                    }
                }
            }

            let (
                source_action,
                backup_path,
                backup_digest,
                backup_mode,
                file_layer,
                destination_snapshot,
            ) = if join_top_layer_peer_path.is_some() {
                (
                    AddedSourceFileAction::Create,
                    None,
                    None,
                    None,
                    Some(max_layer),
                    None,
                )
            } else if !relinked_to_top
                && let Some(prev) = direct_previous_file.as_ref().filter(|p| p.action.is_some())
            {
                let keep_layer = Some(prev.layer.unwrap_or_else(|| max_layer.max(1)));
                if let Some(old_rel) = &migrated_old_manifest_path {
                    migrated_from_by_item[item_idx].insert(manifest_path.clone(), old_rel.clone());
                    let adopted = transfer_file_provenance(
                        &project_root_canonical,
                        &resolved.key,
                        &resolved.key,
                        old_rel,
                        &manifest_path,
                        Some(Path::new(&file.source_path)),
                        prev,
                        &mut tx,
                        &mut obsolete_transferred_backups,
                    )?;
                    (
                        adopted.action.unwrap_or(AddedSourceFileAction::Create),
                        adopted.backup_path,
                        adopted.backup_digest,
                        adopted.backup_mode,
                        keep_layer,
                        None,
                    )
                } else {
                    let (action, bp, bd, bm) = validate_previous_file_provenance(
                        project_dir,
                        &resolved.key,
                        &manifest_path,
                        prev,
                    )?;
                    (action, bp, bd, bm, keep_layer, None)
                }
            } else if !relinked_to_top
                && let Some((old_manifest_path, old_owner, old_file, _)) = transferred_previous
                    .as_ref()
                    .filter(|(_, _, f, _)| f.action.is_some())
            {
                let keep_layer = Some(old_file.layer.unwrap_or_else(|| max_layer.max(1)));
                transferred_from_in_pass1.insert((old_owner.clone(), old_manifest_path.clone()));
                if old_manifest_path != &manifest_path {
                    migrated_from_by_item[item_idx]
                        .insert(manifest_path.clone(), old_manifest_path.clone());
                }
                let adopted = transfer_file_provenance(
                    &project_root_canonical,
                    old_owner,
                    &resolved.key,
                    old_manifest_path,
                    &manifest_path,
                    Some(Path::new(&file.source_path)),
                    old_file,
                    &mut tx,
                    &mut obsolete_transferred_backups,
                )?;
                (
                    adopted.action.unwrap_or(AddedSourceFileAction::Create),
                    adopted.backup_path,
                    adopted.backup_digest,
                    adopted.backup_mode,
                    keep_layer,
                    None,
                )
            } else {
                let stray_backup_holder = direct_previous_file
                    .as_ref()
                    .or_else(|| transferred_previous.as_ref().map(|(_, _, f, _)| f));
                if !relinked_to_top
                    && stray_backup_holder.is_some_and(|p| {
                        p.action.is_none()
                            && (p.backup_path.is_some()
                                || p.backup_digest.is_some()
                                || p.backup_mode.is_some())
                    })
                {
                    return Err(LpmError::SourcePackage(format!(
                        "source state for '{}' has backup metadata without overwrite ownership",
                        manifest_path.display()
                    )));
                }
                if dest_existed {
                    let backup_path = crate::added_sources_state::backup_path_for_file(
                        &resolved.key,
                        &manifest_path,
                    );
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
                    let written_backup = crate::added_sources_state::write_backup(
                        &project_root_canonical,
                        &backup_path,
                        dest_path,
                    )?;
                    tx.restore_only_if_current(&absolute_backup)
                        .map_err(LpmError::Io)?;
                    let snapshot_file =
                        std::fs::File::open(&absolute_backup).map_err(LpmError::Io)?;
                    (
                        AddedSourceFileAction::Overwrite,
                        Some(backup_path),
                        Some(written_backup.digest),
                        written_backup.original_mode,
                        Some(checked_next_layer(max_layer)?),
                        Some(snapshot_file),
                    )
                } else {
                    (
                        AddedSourceFileAction::Create,
                        None,
                        None,
                        None,
                        Some(checked_next_layer(max_layer)?),
                        None,
                    )
                }
            };

            let tracked_manifest_path = join_top_layer_peer_path
                .clone()
                .unwrap_or_else(|| manifest_path.clone());
            let write_target = if let Some(peer_path) = &join_top_layer_peer_path {
                project_root_canonical.join(peer_path)
            } else {
                case_only_rename_from.as_ref().map_or_else(
                    || dest_path.clone(),
                    |old_rel| project_root_canonical.join(old_rel),
                )
            };
            let snap = if let Some(snapshot_file) = destination_snapshot {
                tx.snapshot_optional_path_from_file(&write_target, snapshot_file)
            } else {
                tx.snapshot_optional_path(&write_target)
            };
            snap.map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to snapshot destination '{}': {error}",
                        write_target.display()
                    ),
                ))
            })?;

            crate::install_recovery::write_source_with(&write_target, None, |writer| {
                writer.write_all(file.content.as_bytes())
            })
            .map_err(LpmError::Io)?;
            tx.restore_only_if_unchanged(&write_target, file.content.as_bytes())
                .map_err(LpmError::Io)?;

            if join_top_layer_peer_path.is_none() && case_only_rename_from.is_some() {
                rename_case_only_with_rollback(
                    &write_target,
                    dest_path,
                    Some(file.content.as_bytes()),
                    &mut tx,
                )?;
            }

            // Refresh out-of-graph co-owners at the EXACT same top layer
            // (`max_layer`) when this write is a managed in-place update.
            // Never mutates buried lower layers (`layer < max_layer`).
            if previous_is_current
                && !relinked_to_top
                && !top_layer_matching_other_owners.is_empty()
            {
                for (other_key, other_path) in &top_layer_matching_other_owners {
                    let updated_path = if migrated_old_manifest_path.is_some() {
                        manifest_path.clone()
                    } else {
                        other_path.clone()
                    };
                    co_owner_digest_updates.push((
                        other_key.clone(),
                        other_path.clone(),
                        updated_path,
                        incoming_digest.clone(),
                    ));
                }
            }

            pass1_written_paths.insert(manifest_path);
            tracked_files.push((
                tracked_manifest_path,
                AddedSourceFile {
                    source: Some(PathBuf::from(&file.source_path)),
                    installed_digest: Some(incoming_digest),
                    action: Some(source_action),
                    backup_path,
                    backup_digest,
                    backup_mode,
                    layer: file_layer,
                },
            ));

            if dest_existed {
                updated += 1;
                file_actions.push((
                    file.source_path.clone(),
                    file.display_rel.clone(),
                    "overwrite",
                ));
            } else {
                copied += 1;
                file_actions.push((file.source_path.clone(), file.display_rel.clone(), "create"));
            }
            if !json_output {
                print_add_file(&file.display_rel);
            }
        }

        per_item_stats.push(PerItemDeliveryStats {
            copied,
            updated,
            skipped,
            file_actions,
            tracked_files,
            stale_changes: Vec::new(),
            stale_owned_directories: Vec::new(),
            added_env_keys: Vec::new(),
            removed_deps: Vec::new(),
        });
    }

    // Apply co-owner digest (and case-rename path) refreshes for out-of-graph
    // co-owners at the same top layer whose files were updated by Pass 1.
    for (other_key, old_path, new_path, new_digest) in co_owner_digest_updates {
        if let Some(other_rec) = added_sources_state.packages.get_mut(&other_key)
            && let Some(mut other_file) = other_rec.files.remove(&old_path)
        {
            if new_path != old_path && other_file.action == Some(AddedSourceFileAction::Overwrite) {
                let source_opt = other_file.source.clone();
                other_file = transfer_file_provenance(
                    &project_root_canonical,
                    &other_key,
                    &other_key,
                    &old_path,
                    &new_path,
                    source_opt.as_deref(),
                    &other_file,
                    &mut tx,
                    &mut obsolete_transferred_backups,
                )?;
            }
            other_file.installed_digest = Some(new_digest);
            other_rec.files.insert(new_path, other_file);
        }
    }

    // Pass 2: build deterministic alias mapping from post-Pass-0
    // `final_declared_manifest_paths` FIRST (before adding `matched_old_manifest_paths`)
    // so every old casing maps cleanly to its canonical final declared spelling.
    let sorted_final_declared: BTreeSet<PathBuf> =
        final_declared_manifest_paths.iter().cloned().collect();
    let mut decl_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for p in &sorted_final_declared {
        decl_by_id
            .entry(portable_manifest_identity(p))
            .or_default()
            .push(p.clone());
    }
    let mut alias_of_declared: HashMap<PathBuf, PathBuf> = HashMap::new();
    for prev in previous_records.iter().flatten() {
        for old_path in prev.files.keys() {
            if final_declared_manifest_paths.contains(old_path) {
                continue;
            }
            if let Some(cands) = decl_by_id.get(&portable_manifest_identity(old_path)) {
                for decl_path in cands {
                    if same_physical_manifest_file(&project_root_canonical, old_path, decl_path)?
                        || migrated_from_by_item
                            .iter()
                            .any(|m| m.get(decl_path) == Some(old_path))
                    {
                        alias_of_declared.insert(old_path.clone(), decl_path.clone());
                        break;
                    }
                }
            }
        }
    }
    let mut all_declared_paths = final_declared_manifest_paths;
    all_declared_paths.extend(matched_old_manifest_paths);
    all_declared_paths.extend(alias_of_declared.keys().cloned());

    // Pre-Pass-2: unwind ALL dropped in-graph entries (Create and Overwrite)
    // whose physical file is in `all_declared_paths`, in strict ascending layer
    // order, across surviving in-graph `per_item_stats`, remaining dropped
    // entries, and out-of-graph `added_sources_state` (including case aliases).
    let mut dropped_entries: Vec<(usize, PathBuf, AddedSourceFile)> = Vec::new();
    for (item_idx, previous_record) in previous_records.iter().enumerate() {
        let Some(prev) = previous_record.as_ref() else {
            continue;
        };
        let old_owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
        for (old_path, old_file) in &prev.files {
            if old_file.action.is_none()
                || !all_declared_paths.contains(old_path)
                || transferred_from_in_pass1.contains(&(old_owner_key.clone(), old_path.clone()))
            {
                continue;
            }
            if per_item_stats[item_idx].tracked_files.iter().any(|(p, _)| {
                p == old_path || migrated_from_by_item[item_idx].get(p) == Some(old_path)
            }) {
                continue;
            }
            dropped_entries.push((item_idx, old_path.clone(), old_file.clone()));
        }
    }
    dropped_entries.sort_by(|(ia, pa, fa), (ib, pb, fb)| {
        let la = fa.layer.unwrap_or(0);
        let lb = fb.layer.unwrap_or(0);
        let ow_a = u8::from(fa.action == Some(AddedSourceFileAction::Overwrite));
        let ow_b = u8::from(fb.action == Some(AddedSourceFileAction::Overwrite));
        let ka = &graph.items[planned_items[*ia].resolved_idx].key;
        let kb = &graph.items[planned_items[*ib].resolved_idx].key;
        (la, ow_a, ka, pa).cmp(&(lb, ow_b, kb, pb))
    });

    let mut in_graph_tracked_by_id: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (other_idx, stats) in per_item_stats.iter().enumerate() {
        for (file_idx, (p, _)) in stats.tracked_files.iter().enumerate() {
            in_graph_tracked_by_id
                .entry(portable_manifest_identity(p))
                .or_default()
                .push((other_idx, file_idx));
        }
    }
    let mut dropped_by_id: HashMap<String, Vec<usize>> = HashMap::new();
    for (drop_idx, (_, p, _)) in dropped_entries.iter().enumerate() {
        dropped_by_id
            .entry(portable_manifest_identity(p))
            .or_default()
            .push(drop_idx);
    }
    let mut out_of_graph_by_id: HashMap<String, Vec<(String, PathBuf)>> = HashMap::new();
    for (k, rec) in &added_sources_state.packages {
        for out_path in rec.files.keys() {
            out_of_graph_by_id
                .entry(portable_manifest_identity(out_path))
                .or_default()
                .push((k.clone(), out_path.clone()));
        }
    }

    enum PrePass2Target {
        InGraphTracked { item_idx: usize, file_idx: usize },
        PendingDrop { drop_idx: usize },
        OutOfGraph { pkg_key: String, path: PathBuf },
    }
    let mut dropped_resolved: Vec<bool> = vec![false; dropped_entries.len()];
    let mut top_layer_dropped_for_pass2: HashMap<(usize, PathBuf), AddedSourceFile> =
        HashMap::new();

    for drop_idx in 0..dropped_entries.len() {
        let (item_idx, old_path, old_file) = dropped_entries[drop_idx].clone();
        let Some(old_action) = old_file.action else {
            dropped_resolved[drop_idx] = true;
            continue;
        };
        let my_l = old_file.layer.unwrap_or(0);
        let old_owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
        let canonical_decl = alias_of_declared.get(&old_path).unwrap_or(&old_path);
        let old_id = portable_manifest_identity(&old_path);

        let mut other_targets: Vec<(
            PrePass2Target,
            String,
            u64,
            AddedSourceFileAction,
            Option<String>,
        )> = Vec::new();
        if let Some(cands) = in_graph_tracked_by_id.get(&old_id) {
            for &(other_idx, file_idx) in cands {
                if other_idx == item_idx {
                    continue;
                }
                let (p, f) = &per_item_stats[other_idx].tracked_files[file_idx];
                let Some(act) = f.action else {
                    continue;
                };
                let same_file = p == &old_path
                    || p == canonical_decl
                    || migrated_from_by_item[other_idx].get(p) == Some(&old_path)
                    || same_physical_manifest_file(&project_root_canonical, p, &old_path)?;
                if same_file {
                    let other_key = &graph.items[planned_items[other_idx].resolved_idx].key;
                    other_targets.push((
                        PrePass2Target::InGraphTracked {
                            item_idx: other_idx,
                            file_idx,
                        },
                        other_key.clone(),
                        f.layer.unwrap_or(0),
                        act,
                        f.backup_digest.clone(),
                    ));
                }
            }
        }
        if let Some(cands) = dropped_by_id.get(&old_id) {
            for &other_drop_idx in cands {
                if other_drop_idx == drop_idx || dropped_resolved[other_drop_idx] {
                    continue;
                }
                let (other_item_idx, other_path, other_file) = &dropped_entries[other_drop_idx];
                let Some(act) = other_file.action else {
                    continue;
                };
                let other_key = &graph.items[planned_items[*other_item_idx].resolved_idx].key;
                let other_canonical = alias_of_declared.get(other_path).unwrap_or(other_path);
                let same_file = other_path == &old_path
                    || other_canonical == canonical_decl
                    || same_physical_manifest_file(&project_root_canonical, other_path, &old_path)?;
                if same_file {
                    other_targets.push((
                        PrePass2Target::PendingDrop {
                            drop_idx: other_drop_idx,
                        },
                        other_key.clone(),
                        other_file.layer.unwrap_or(0),
                        act,
                        other_file.backup_digest.clone(),
                    ));
                }
            }
        }
        if let Some(cands) = out_of_graph_by_id.get(&old_id) {
            for (k, out_path) in cands {
                let Some(f) = added_sources_state
                    .packages
                    .get(k)
                    .and_then(|rec| rec.files.get(out_path))
                else {
                    continue;
                };
                let Some(act) = f.action else {
                    continue;
                };
                let same_file = out_path == &old_path
                    || out_path == canonical_decl
                    || same_physical_manifest_file(&project_root_canonical, out_path, &old_path)?;
                if same_file {
                    other_targets.push((
                        PrePass2Target::OutOfGraph {
                            pkg_key: k.clone(),
                            path: out_path.clone(),
                        },
                        k.clone(),
                        f.layer.unwrap_or(0),
                        act,
                        f.backup_digest.clone(),
                    ));
                }
            }
        }

        let mut same_layer_peers: Vec<usize> = other_targets
            .iter()
            .enumerate()
            .filter(|(_, (_, _, l, _, _))| *l == my_l)
            .map(|(i, _)| i)
            .collect();
        same_layer_peers.sort_by(|&a, &b| other_targets[a].1.cmp(&other_targets[b].1));

        // Helper closure to transfer `old_file`'s backup provenance onto a target.
        let mut transfer_to_target = |target: &PrePass2Target| -> Result<(), LpmError> {
            match target {
                PrePass2Target::InGraphTracked {
                    item_idx: dst_idx,
                    file_idx,
                } => {
                    let dst_key = &graph.items[planned_items[*dst_idx].resolved_idx].key;
                    let (dst_path, dst_file) =
                        &mut per_item_stats[*dst_idx].tracked_files[*file_idx];
                    if dst_file.action == Some(AddedSourceFileAction::Overwrite)
                        && dst_file.backup_digest == old_file.backup_digest
                    {
                        transfer_same_backup_overwrite_provenance(
                            &project_root_canonical,
                            old_owner_key,
                            dst_key,
                            &old_path,
                            dst_path,
                            &old_file,
                            dst_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                    } else {
                        if dst_file.action.is_some() {
                            validate_previous_file_provenance(
                                &project_root_canonical,
                                dst_key,
                                dst_path,
                                dst_file,
                            )?;
                        }
                        let dst_src = dst_file.source.clone();
                        let adopted = transfer_file_provenance(
                            &project_root_canonical,
                            old_owner_key,
                            dst_key,
                            &old_path,
                            dst_path,
                            dst_src.as_deref(),
                            &old_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                        dst_file.action = adopted.action;
                        dst_file.backup_path = adopted.backup_path;
                        dst_file.backup_digest = adopted.backup_digest;
                        dst_file.backup_mode = adopted.backup_mode;
                    }
                }
                PrePass2Target::PendingDrop {
                    drop_idx: dst_drop_idx,
                } => {
                    let (dst_item_idx, dst_path, dst_file) = &mut dropped_entries[*dst_drop_idx];
                    let dst_key = &graph.items[planned_items[*dst_item_idx].resolved_idx].key;
                    if dst_file.action == Some(AddedSourceFileAction::Overwrite)
                        && dst_file.backup_digest == old_file.backup_digest
                    {
                        transfer_same_backup_overwrite_provenance(
                            &project_root_canonical,
                            old_owner_key,
                            dst_key,
                            &old_path,
                            dst_path,
                            &old_file,
                            dst_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                    } else {
                        if dst_file.action.is_some() {
                            validate_previous_file_provenance(
                                &project_root_canonical,
                                dst_key,
                                dst_path,
                                dst_file,
                            )?;
                        }
                        let dst_src = dst_file.source.clone();
                        let adopted = transfer_file_provenance(
                            &project_root_canonical,
                            old_owner_key,
                            dst_key,
                            &old_path,
                            dst_path,
                            dst_src.as_deref(),
                            &old_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                        dst_file.action = adopted.action;
                        dst_file.backup_path = adopted.backup_path;
                        dst_file.backup_digest = adopted.backup_digest;
                        dst_file.backup_mode = adopted.backup_mode;
                    }
                }
                PrePass2Target::OutOfGraph { pkg_key, path } => {
                    if let Some(dst_file) = added_sources_state
                        .packages
                        .get_mut(pkg_key)
                        .and_then(|r| r.files.get_mut(path))
                    {
                        if dst_file.action == Some(AddedSourceFileAction::Overwrite)
                            && dst_file.backup_digest == old_file.backup_digest
                        {
                            transfer_same_backup_overwrite_provenance(
                                &project_root_canonical,
                                old_owner_key,
                                pkg_key,
                                &old_path,
                                path,
                                &old_file,
                                dst_file,
                                &mut tx,
                                &mut obsolete_transferred_backups,
                            )?;
                        } else {
                            if dst_file.action.is_some() {
                                validate_previous_file_provenance(
                                    &project_root_canonical,
                                    pkg_key,
                                    path,
                                    dst_file,
                                )?;
                            }
                            let dst_src = dst_file.source.clone();
                            let adopted = transfer_file_provenance(
                                &project_root_canonical,
                                old_owner_key,
                                pkg_key,
                                &old_path,
                                path,
                                dst_src.as_deref(),
                                &old_file,
                                &mut tx,
                                &mut obsolete_transferred_backups,
                            )?;
                            dst_file.action = adopted.action;
                            dst_file.backup_path = adopted.backup_path;
                            dst_file.backup_digest = adopted.backup_digest;
                            dst_file.backup_mode = adopted.backup_mode;
                        }
                    }
                }
            }
            Ok(())
        };

        if !same_layer_peers.is_empty() {
            // Case A: peer remains at `my_l`.
            match old_action {
                AddedSourceFileAction::Create => {
                    dropped_resolved[drop_idx] = true;
                }
                AddedSourceFileAction::Overwrite => {
                    if let Some(&peer_i) = same_layer_peers
                        .iter()
                        .find(|&&i| other_targets[i].3 == AddedSourceFileAction::Create)
                        .or_else(|| {
                            same_layer_peers.iter().find(|&&i| {
                                other_targets[i].3 == AddedSourceFileAction::Overwrite
                                    && other_targets[i].4 == old_file.backup_digest
                            })
                        })
                    {
                        transfer_to_target(&other_targets[peer_i].0)?;
                        dropped_resolved[drop_idx] = true;
                    }
                }
            }
        } else if let Some(next_l) = other_targets
            .iter()
            .filter(|(_, _, l, _, _)| *l > my_l)
            .map(|(_, _, l, _, _)| *l)
            .min()
        {
            // Case B: splice into the unique Overwrite at `next_l`.
            let next_overwrites: Vec<usize> = other_targets
                .iter()
                .enumerate()
                .filter(|(_, (_, _, l, act, _))| {
                    *l == next_l && *act == AddedSourceFileAction::Overwrite
                })
                .map(|(i, _)| i)
                .collect();
            if next_overwrites.len() == 1 {
                let succ_i = next_overwrites[0];
                if other_targets[succ_i].4 == old_file.installed_digest {
                    match old_action {
                        AddedSourceFileAction::Create => {
                            match &other_targets[succ_i].0 {
                                PrePass2Target::InGraphTracked {
                                    item_idx: dst_idx,
                                    file_idx,
                                } => {
                                    let dst_key =
                                        &graph.items[planned_items[*dst_idx].resolved_idx].key;
                                    let (dst_path, dst_file) =
                                        &mut per_item_stats[*dst_idx].tracked_files[*file_idx];
                                    retire_validated_backup(
                                        &project_root_canonical,
                                        dst_key,
                                        dst_path,
                                        dst_file,
                                        &mut obsolete_transferred_backups,
                                    )?;
                                }
                                PrePass2Target::PendingDrop {
                                    drop_idx: dst_drop_idx,
                                } => {
                                    let (dst_item_idx, dst_path, dst_file) =
                                        &mut dropped_entries[*dst_drop_idx];
                                    let dst_key =
                                        &graph.items[planned_items[*dst_item_idx].resolved_idx].key;
                                    retire_validated_backup(
                                        &project_root_canonical,
                                        dst_key,
                                        dst_path,
                                        dst_file,
                                        &mut obsolete_transferred_backups,
                                    )?;
                                }
                                PrePass2Target::OutOfGraph { pkg_key, path } => {
                                    if let Some(dst_file) = added_sources_state
                                        .packages
                                        .get_mut(pkg_key)
                                        .and_then(|r| r.files.get_mut(path))
                                    {
                                        retire_validated_backup(
                                            &project_root_canonical,
                                            pkg_key,
                                            path,
                                            dst_file,
                                            &mut obsolete_transferred_backups,
                                        )?;
                                    }
                                }
                            }
                            dropped_resolved[drop_idx] = true;
                        }
                        AddedSourceFileAction::Overwrite => {
                            transfer_to_target(&other_targets[succ_i].0)?;
                            dropped_resolved[drop_idx] = true;
                        }
                    }
                } else if old_action == AddedSourceFileAction::Overwrite
                    && other_targets[succ_i].4 == old_file.backup_digest
                {
                    transfer_to_target(&other_targets[succ_i].0)?;
                    dropped_resolved[drop_idx] = true;
                }
            }
        } else if !pass1_written_paths.contains(canonical_decl) {
            // Case C: solo top-layer dropped file (Overwrite or downgraded
            // Create) whose surviving lower layer skipped writing in Pass 1 —
            // hand its mutated record to Pass 2 so stale reconciliation
            // restores/deletes/preserves cleanly.
            top_layer_dropped_for_pass2.insert((item_idx, old_path.clone()), old_file);
            dropped_resolved[drop_idx] = true;
        }
    }

    for (drop_idx, (item_idx, old_path, old_file)) in dropped_entries.into_iter().enumerate() {
        if !dropped_resolved[drop_idx] {
            per_item_stats[item_idx]
                .tracked_files
                .push((old_path, old_file));
        }
    }

    // Reconcile multi-item stale drops for paths NOT in `all_declared_paths`
    // (when multiple in-graph items all drop the same previously shared
    // physical file and no out-of-graph package owns it), using physical-file
    // equivalence classes and the exact same layer-ordered reducer as dry-run.
    let mut batch_dropped_stale: HashSet<(usize, PathBuf)> = HashSet::new();
    let mut batch_updated_stale: HashMap<(usize, PathBuf), AddedSourceFile> = HashMap::new();
    let mut batch_shared_stale: HashSet<(usize, PathBuf)> = HashSet::new();
    let mut inherited_created_dirs_by_item: Vec<BTreeSet<PathBuf>> =
        vec![BTreeSet::new(); planned_items.len()];
    {
        let is_owned_out_of_graph = |path: &Path| -> Result<bool, LpmError> {
            let id = portable_manifest_identity(path);
            let Some(cands) = out_of_graph_by_id.get(&id) else {
                return Ok(false);
            };
            for (_, out_path) in cands {
                if same_physical_manifest_file(&project_root_canonical, out_path, path)? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        let mut stale_by_id: std::collections::BTreeMap<String, Vec<BatchDropEntry>> =
            std::collections::BTreeMap::new();
        for (item_idx, previous_record) in previous_records.iter().enumerate() {
            let Some(prev) = previous_record.as_ref() else {
                continue;
            };
            let owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
            for (old_path, old_file) in &prev.files {
                if all_declared_paths.contains(old_path)
                    || is_owned_out_of_graph(old_path)?
                    || transferred_from_in_pass1.contains(&(owner_key.clone(), old_path.clone()))
                    || per_item_stats[item_idx].tracked_files.iter().any(|(p, _)| {
                        p == old_path || migrated_from_by_item[item_idx].get(p) == Some(old_path)
                    })
                {
                    continue;
                }
                stale_by_id
                    .entry(portable_manifest_identity(old_path))
                    .or_default()
                    .push(BatchDropEntry {
                        item_idx,
                        owner_key: owner_key.clone(),
                        manifest_path: old_path.clone(),
                        file: old_file.clone(),
                        has_local_backup: None,
                    });
            }
        }
        for (_id, bucket) in stale_by_id {
            let mut groups: Vec<Vec<BatchDropEntry>> = Vec::new();
            for entry in bucket {
                let mut placed = false;
                for group in &mut groups {
                    if same_physical_manifest_file(
                        &project_root_canonical,
                        &group[0].manifest_path,
                        &entry.manifest_path,
                    )? {
                        group.push(entry.clone());
                        placed = true;
                        break;
                    }
                }
                if !placed {
                    groups.push(vec![entry]);
                }
            }
            for mut entries in groups {
                if entries.len() < 2 {
                    continue;
                }
                let dropped_for_group =
                    reduce_batch_dropped_layers(&mut entries, |action| match action {
                        BatchReduceAction::Transfer {
                            src_key,
                            src_path,
                            src_file,
                            dst_key,
                            dst_path,
                            dst_file,
                            ..
                        } => {
                            if dst_file.action == Some(AddedSourceFileAction::Overwrite)
                                && dst_file.backup_digest == src_file.backup_digest
                            {
                                transfer_same_backup_overwrite_provenance(
                                    &project_root_canonical,
                                    src_key,
                                    dst_key,
                                    src_path,
                                    dst_path,
                                    src_file,
                                    dst_file,
                                    &mut tx,
                                    &mut obsolete_transferred_backups,
                                )?;
                            } else {
                                if dst_file.action.is_some() {
                                    validate_previous_file_provenance(
                                        &project_root_canonical,
                                        dst_key,
                                        dst_path,
                                        dst_file,
                                    )?;
                                }
                                let dst_src = dst_file.source.clone();
                                let adopted = transfer_file_provenance(
                                    &project_root_canonical,
                                    src_key,
                                    dst_key,
                                    src_path,
                                    dst_path,
                                    dst_src.as_deref(),
                                    src_file,
                                    &mut tx,
                                    &mut obsolete_transferred_backups,
                                )?;
                                dst_file.action = adopted.action;
                                dst_file.backup_path = adopted.backup_path;
                                dst_file.backup_digest = adopted.backup_digest;
                                dst_file.backup_mode = adopted.backup_mode;
                            }
                            Ok(())
                        }
                        BatchReduceAction::Downgrade {
                            dst_key,
                            dst_path,
                            dst_file,
                            ..
                        } => retire_validated_backup(
                            &project_root_canonical,
                            dst_key,
                            dst_path,
                            dst_file,
                            &mut obsolete_transferred_backups,
                        ),
                    })?;
                for (dropped_idx, dropped_path) in &dropped_for_group {
                    batch_dropped_stale.insert((*dropped_idx, dropped_path.clone()));
                }
                if entries.len() > 1 {
                    for entry in &entries {
                        batch_shared_stale.insert((entry.item_idx, entry.manifest_path.clone()));
                    }
                } else if entries.len() == 1 {
                    let winner_idx = entries[0].item_idx;
                    for (dropped_idx, dropped_path) in dropped_for_group {
                        let path_ancestors =
                            crate::added_sources_state::tracked_file_ancestor_directories(
                                std::iter::once(dropped_path.as_path()),
                            );
                        if let Some(prev) = previous_records[dropped_idx].as_ref() {
                            for dir in &prev.created_directories {
                                if path_ancestors.contains(dir) {
                                    inherited_created_dirs_by_item[winner_idx].insert(dir.clone());
                                }
                            }
                        }
                    }
                }
                for entry in entries {
                    batch_updated_stale.insert((entry.item_idx, entry.manifest_path), entry.file);
                }
            }
        }
    }

    for (item_idx, planned) in planned_items.iter().enumerate() {
        let resolved = &graph.items[planned.resolved_idx];
        let previous_record = previous_records[item_idx].as_ref();
        let stats = &mut per_item_stats[item_idx];

        let mut adjusted_previous = previous_record.cloned();
        let mut item_declared = all_declared_paths.clone();
        let mut item_force_unshared: HashSet<PathBuf> = HashSet::new();
        let mut preserved_batch_shared: Vec<crate::commands::add::StaleChange> = Vec::new();
        if let Some(adj) = adjusted_previous.as_mut() {
            let paths: Vec<PathBuf> = adj.files.keys().cloned().collect();
            for p in paths {
                if let Some(mutated_top_file) =
                    top_layer_dropped_for_pass2.remove(&(item_idx, p.clone()))
                {
                    adj.files.insert(p.clone(), mutated_top_file);
                    item_declared.remove(&p);
                    item_force_unshared.insert(p);
                } else if batch_dropped_stale.contains(&(item_idx, p.clone())) {
                    adj.files.remove(&p);
                } else if let Some(updated_file) =
                    batch_updated_stale.remove(&(item_idx, p.clone()))
                {
                    if batch_shared_stale.contains(&(item_idx, p.clone())) {
                        stats.tracked_files.push((p.clone(), updated_file));
                        preserved_batch_shared.push(crate::commands::add::StaleChange {
                            path: p.clone(),
                            action: plan::StaleFileAction::Preserve,
                            changed_in_project: false,
                        });
                        item_declared.insert(p);
                    } else {
                        adj.files.insert(p, updated_file);
                    }
                }
            }
        }

        let mut stale_changes = reconcile_stale_source_files(
            &project_root_canonical,
            project_ctx.workspace_matcher.as_ref(),
            &resolved.key,
            &added_sources_state,
            adjusted_previous.as_ref(),
            &item_declared,
            &item_force_unshared,
            force,
            &mut tx,
            &mut stats.tracked_files,
        )?;
        stale_changes.extend(preserved_batch_shared);

        let tracked_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
            stats.tracked_files.iter().map(|(path, _)| path.as_path()),
        );
        let reconciled_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
            stale_changes
                .iter()
                .filter(|change| change.action != plan::StaleFileAction::Preserve)
                .map(|change| change.path.as_path()),
        );
        let mut stale_owned_directories = Vec::new();
        if let Some(prev) = previous_record {
            for dir in &prev.created_directories {
                if !tracked_ancestors.contains(dir) && reconciled_ancestors.contains(dir) {
                    stale_owned_directories.push(dir.clone());
                }
            }
        }
        for dir in &inherited_created_dirs_by_item[item_idx] {
            if !tracked_ancestors.contains(dir) && reconciled_ancestors.contains(dir) {
                stale_owned_directories.push(dir.clone());
            }
        }
        stats.stale_changes = stale_changes;
        stats.stale_owned_directories = stale_owned_directories;
    }

    // Apply all non-overwriting `.env.local` additions once across the graph,
    // reusing the single pre-read snapshot of `.env.local`.
    if !combined_env_vars.is_empty() {
        let missing_combined: Vec<(String, String)> = combined_env_vars
            .iter()
            .filter(|(k, _)| {
                !existing_env_file
                    .as_ref()
                    .is_some_and(|env| env.keys.contains(k.as_str()))
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let existing_bytes = existing_env_file.as_ref().map(|env| env.bytes.as_slice());
        let added_all = apply_env_local_additions(
            &project_root_canonical,
            existing_bytes,
            &missing_combined,
            &mut tx,
        )?;
        let added_set: HashSet<&str> = added_all.iter().map(String::as_str).collect();
        for (item_idx, planned) in planned_items.iter().enumerate() {
            for k in &planned.missing_env_keys {
                if added_set.contains(k.as_str()) {
                    per_item_stats[item_idx].added_env_keys.push(k.clone());
                }
            }
        }
        if !added_all.is_empty() && !json_output {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "{} Added {} to {}",
                install_ui::green("+"),
                added_all.join(", "),
                install_ui::dim(".env.local")
            ));
        }
    }

    // Compute union of exclusively-owned dependencies across updated graph items
    // (remember: all graph items were already taken out of `added_sources_state`).
    let mut combined_owned_deps: HashMap<String, AddedSourceDependency> = HashMap::new();
    for prev in previous_records.iter().flatten() {
        combined_owned_deps.extend(exclusively_owned_dependencies(
            &added_sources_state,
            Some(prev),
        ));
    }

    let mut total_removed_stale_deps: Vec<plan::RemovedDependency> = Vec::new();
    if !no_install_deps {
        for (item_idx, prev) in previous_records.iter().enumerate() {
            if prev.is_none() {
                continue;
            }
            let removed = reconcile_stale_dependencies(
                project_dir,
                &mut added_sources_state,
                prev.as_ref(),
                &desired_dep_names,
                &mut tx,
            )?;
            total_removed_stale_deps.extend(removed.iter().cloned());
            per_item_stats[item_idx].removed_deps.extend(removed);
        }
    }

    let dependency_outcome = if !no_install_deps && !coalesced_deps.is_empty() {
        handle_dependencies(
            client,
            route_table,
            project_dir,
            &coalesced_deps,
            &DependencyOwnership {
                owned: &combined_owned_deps,
                held_by_others: added_sources_state
                    .packages
                    .values()
                    .flat_map(|record| record.dependencies.keys().cloned())
                    .collect(),
                placed_dev_by_others: added_sources_state
                    .packages
                    .values()
                    .flat_map(|record| &record.dependencies)
                    .filter(|(_, dep)| dep.inserted && dep.section == "devDependencies")
                    .map(|(name, dep)| (name.clone(), dep.spec.clone()))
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
        if !coalesced_deps.is_empty() && !json_output {
            install_ui::skipped_untrusted(&format!(
                "Skipped {} dependencies (--no-install-deps)",
                coalesced_deps.len()
            ));
        }
        DependencyOutcome {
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

    let mut completion = dependency_outcome.completion;
    let ran_dependency_install =
        !total_removed_stale_deps.is_empty() || dependency_outcome.ran_install;
    if !total_removed_stale_deps.is_empty() && !dependency_outcome.ran_install {
        let lockfile_paths = snapshot_lockfiles_for_install(project_dir, &mut tx)?;
        completion.merge(
            refresh_dependency_install(
                client,
                project_dir,
                json_output,
                no_engine_strict,
                skills,
                firewall_bypass_report,
            )
            .await?,
        );
        guard_lockfiles_after_install(&lockfile_paths, &mut tx)?;
    }
    // Attribute yielded dependencies to their owning item(s) for `--json`
    // parity with human summary counts.
    for yielded in &dependency_outcome.yielded {
        if let Some(item_idx) = previous_records.iter().enumerate().find_map(|(i, prev)| {
            prev.as_ref()
                .is_some_and(|rec| rec.dependencies.contains_key(&yielded.name))
                .then_some(i)
        }) {
            per_item_stats[item_idx].removed_deps.push(yielded.clone());
        } else if let Some(first) = per_item_stats.first_mut() {
            first.removed_deps.push(yielded.clone());
        }
    }
    total_removed_stale_deps.extend(dependency_outcome.yielded);

    let req_by_name: HashMap<&str, _> = dependency_outcome
        .requirements
        .iter()
        .map(|r| (r.name.as_str(), r))
        .collect();
    let written_by_name: HashMap<&str, _> = dependency_outcome
        .written
        .iter()
        .map(|w| (w.name.as_str(), w))
        .collect();

    // Record each item's state in `added_sources_state`, restoring any kept
    // `requiredBy` edges from previous records and pruning obsolete edges when
    // an updated item dropped a `registryDependency`.
    let mut claimed_inserted_deps: HashSet<String> = HashSet::new();
    let mut all_stale_dirs: Vec<PathBuf> = Vec::new();
    let mut all_warnings: Vec<String> = Vec::new();

    for (item_idx, planned) in planned_items.iter().enumerate() {
        let resolved = &graph.items[planned.resolved_idx];
        let previous = previous_records[item_idx].as_ref();
        let stats = &per_item_stats[item_idx];

        let tracked_dependencies = if no_install_deps {
            previous.map(|r| {
                r.dependencies
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<Vec<_>>()
            })
        } else {
            Some(
                planned
                    .planned_deps
                    .iter()
                    .filter_map(|dep| {
                        let rec = req_by_name.get(dep.name.as_str())?;
                        // Honor `rec.inserted` directly from `handle_dependencies` so
                        // user-edited or yielded entries in `package.json` are never
                        // reclaimed, and attribute ownership to at most one graph item.
                        let inserted =
                            rec.inserted && claimed_inserted_deps.insert(dep.name.clone());
                        Some((
                            dep.name.clone(),
                            AddedSourceDependency {
                                spec: rec.spec.clone(),
                                section: rec.section.clone(),
                                inserted,
                            },
                        ))
                    })
                    .collect::<Vec<_>>(),
            )
        };

        let tracked_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
            stats.tracked_files.iter().map(|(path, _)| path.as_path()),
        );
        let mut all_created_dirs = previous
            .map(|r| r.created_directories.clone())
            .unwrap_or_default();
        all_created_dirs.extend(created_dirs_by_item[item_idx].iter().cloned());
        all_created_dirs.extend(inherited_created_dirs_by_item[item_idx].iter().cloned());
        all_created_dirs.retain(|dir| tracked_ancestors.contains(dir));
        all_stale_dirs.extend(stats.stale_owned_directories.iter().cloned());

        added_sources_state.record_package_delivery(
            &resolved.key,
            &resolved.item_digest,
            stats.tracked_files.clone(),
            all_created_dirs,
            tracked_dependencies,
            None,
            lpm_source_config::Answers::new(),
        );

        added_sources_state.record_package_paths(
            &resolved.key,
            planned.explicit_install_path.clone(),
            planned.used_slots.clone(),
        );

        // Merge any prior `required_by` edges from other packages not in this graph.
        let mut merged_required_by: BTreeSet<String> =
            previous.map(|r| r.required_by.clone()).unwrap_or_default();
        merged_required_by.extend(resolved.required_by.iter().cloned());
        let previously_direct = previous.is_some_and(|r| !r.transitive);

        let persisted_item_name = {
            let trimmed = resolved.item.name.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        };
        added_sources_state.record_source_origin(
            &resolved.key,
            AddedSourceOrigin {
                kind: "shadcn".to_string(),
                url: resolved.redacted_url.clone(),
                item_digest: resolved.item_digest.clone(),
                item_name: persisted_item_name,
            },
            merged_required_by,
            resolved.direct,
            previously_direct,
        );
        all_warnings.extend(planned.warnings.iter().cloned());
    }

    // Prune obsolete `requiredBy` edges on OTHER records when an updated item
    // dropped or re-keyed a `registryDependency` it previously required.
    let graph_key_set: HashSet<&str> = graph.items.iter().map(|i| i.key.as_str()).collect();
    let mut newly_orphaned_transitive: std::collections::VecDeque<String> =
        std::collections::VecDeque::new();
    for resolved in &graph.items {
        for (other_key, other_record) in &mut added_sources_state.packages {
            if other_key != &resolved.key
                && !resolved.resolved_dependencies.contains(other_key)
                && other_record.required_by.remove(&resolved.key)
                && !graph_key_set.contains(other_key.as_str())
                && other_record.transitive
                && other_record.required_by.is_empty()
                && other_record
                    .source
                    .as_ref()
                    .is_some_and(|src| src.kind == "shadcn")
            {
                newly_orphaned_transitive.push_back(other_key.clone());
            }
        }
    }

    // When a transitive shadcn record loses its last `requiredBy` edge (e.g.
    // after a batch re-key merged a URL dependency into `@ns/item`) and every
    // tracked file it owns is already co-owned by another surviving package,
    // transfer any `Overwrite` backup provenance to a surviving `Create`
    // co-owner, drop the superseded transitive record, and cascade-prune its
    // `requiredBy` edges so nothing stays stranded on future `lpm remove`.
    let mut visited_orphans: HashSet<String> = HashSet::new();
    // Lazily read & parse `package.json` once outside the orphan loop.
    // `Ok(Some(v))` = parsed, `Ok(None)` = `NotFound`, `Err(())` = read/parse error (fail closed).
    let mut cached_pkg_manifest: Option<Result<Option<serde_json::Value>, ()>> = None;
    while let Some(orphan_key) = newly_orphaned_transitive.pop_front() {
        if !visited_orphans.insert(orphan_key.clone()) {
            continue;
        }
        let Some(orphan_record) = added_sources_state.packages.get(&orphan_key) else {
            continue;
        };
        if !orphan_record.transitive
            || !orphan_record.required_by.is_empty()
            || orphan_record.files.is_empty()
            || orphan_record.files.values().any(|f| f.action.is_none())
        {
            continue;
        }

        // Backfill layers on any files owned by this orphan if any surviving
        // co-owner lacked `layer`.
        let orphan_ids: HashSet<String> = orphan_record
            .files
            .keys()
            .map(|p| portable_manifest_identity(p))
            .collect();
        backfill_layers_for_touched_files(
            &project_root_canonical,
            &orphan_ids,
            &mut added_sources_state.packages,
            &[],
            &mut [],
        )?;
        let Some(orphan_record) = added_sources_state.packages.get(&orphan_key) else {
            continue;
        };

        // Plan every file and `inserted: true` dependency handoff BEFORE
        // removing `orphan_key`. If any file or dependency cannot be handed off
        // cleanly without losing backups or dependency ownership, keep the
        // record in state intact.
        enum OrphanFileHandoff {
            KeepPeer,
            DowngradeSuccessor {
                target_key: String,
                target_path: PathBuf,
            },
            TransferOverwrite {
                target_key: String,
                target_path: PathBuf,
            },
        }
        let mut orphan_others_by_id: HashMap<String, Vec<(String, PathBuf)>> = HashMap::new();
        for (k, rec) in &added_sources_state.packages {
            if k.as_str() == orphan_key.as_str() {
                continue;
            }
            for other_path in rec.files.keys() {
                let id = portable_manifest_identity(other_path);
                if orphan_ids.contains(&id) {
                    orphan_others_by_id
                        .entry(id)
                        .or_default()
                        .push((k.clone(), other_path.clone()));
                }
            }
        }
        let mut file_plans: Vec<(PathBuf, OrphanFileHandoff)> =
            Vec::with_capacity(orphan_record.files.len());
        let mut can_drop = true;
        for (path, old_file) in &orphan_record.files {
            let old_action = old_file.action.expect("checked above");
            let my_l = old_file.layer.unwrap_or(0);
            let mut others: Vec<(String, PathBuf, u64, AddedSourceFileAction, Option<String>)> =
                Vec::new();
            if let Some(cands) = orphan_others_by_id.get(&portable_manifest_identity(path)) {
                for (k, other_path) in cands {
                    let Some(f) = added_sources_state
                        .packages
                        .get(k)
                        .and_then(|rec| rec.files.get(other_path))
                    else {
                        continue;
                    };
                    let Some(act) = f.action else {
                        continue;
                    };
                    if same_physical_manifest_file(&project_root_canonical, other_path, path)? {
                        others.push((
                            k.clone(),
                            other_path.clone(),
                            f.layer.unwrap_or(0),
                            act,
                            f.backup_digest.clone(),
                        ));
                    }
                }
            }
            let same_layer_peers: Vec<&(
                String,
                PathBuf,
                u64,
                AddedSourceFileAction,
                Option<String>,
            )> = others.iter().filter(|(_, _, l, _, _)| *l == my_l).collect();
            if !same_layer_peers.is_empty() {
                match old_action {
                    AddedSourceFileAction::Create => {
                        file_plans.push((path.clone(), OrphanFileHandoff::KeepPeer));
                    }
                    AddedSourceFileAction::Overwrite => {
                        if let Some((target_key, target_path, _, _, _)) = same_layer_peers
                            .iter()
                            .find(|(_, _, _, act, _)| *act == AddedSourceFileAction::Create)
                            .or_else(|| {
                                same_layer_peers.iter().find(|(_, _, _, act, bd)| {
                                    *act == AddedSourceFileAction::Overwrite
                                        && *bd == old_file.backup_digest
                                })
                            })
                        {
                            file_plans.push((
                                path.clone(),
                                OrphanFileHandoff::TransferOverwrite {
                                    target_key: target_key.clone(),
                                    target_path: target_path.clone(),
                                },
                            ));
                        } else {
                            can_drop = false;
                            break;
                        }
                    }
                }
            } else if let Some(next_l) = others
                .iter()
                .filter(|(_, _, l, _, _)| *l > my_l)
                .map(|(_, _, l, _, _)| *l)
                .min()
            {
                let next_overwrites: Vec<&(
                    String,
                    PathBuf,
                    u64,
                    AddedSourceFileAction,
                    Option<String>,
                )> = others
                    .iter()
                    .filter(|(_, _, l, act, _)| {
                        *l == next_l && *act == AddedSourceFileAction::Overwrite
                    })
                    .collect();
                if next_overwrites.len() == 1 && next_overwrites[0].4 == old_file.installed_digest {
                    let (target_key, target_path, _, _, _) = next_overwrites[0];
                    match old_action {
                        AddedSourceFileAction::Create => {
                            file_plans.push((
                                path.clone(),
                                OrphanFileHandoff::DowngradeSuccessor {
                                    target_key: target_key.clone(),
                                    target_path: target_path.clone(),
                                },
                            ));
                        }
                        AddedSourceFileAction::Overwrite => {
                            file_plans.push((
                                path.clone(),
                                OrphanFileHandoff::TransferOverwrite {
                                    target_key: target_key.clone(),
                                    target_path: target_path.clone(),
                                },
                            ));
                        }
                    }
                } else if next_overwrites.len() == 1
                    && old_action == AddedSourceFileAction::Overwrite
                    && next_overwrites[0].4 == old_file.backup_digest
                {
                    let (target_key, target_path, _, _, _) = next_overwrites[0];
                    file_plans.push((
                        path.clone(),
                        OrphanFileHandoff::TransferOverwrite {
                            target_key: target_key.clone(),
                            target_path: target_path.clone(),
                        },
                    ));
                } else {
                    can_drop = false;
                    break;
                }
            } else {
                can_drop = false;
                break;
            }
        }
        if !can_drop {
            continue;
        }

        // Verify every `inserted: true` npm dependency can be inherited by a
        // surviving record (either one declaring the exact same `(name, spec, section)`,
        // one already holding `inserted: true`, or a same-origin replacement
        // record that does NOT already record a different spec/section for `dep_name`).
        let same_origin_survivor: Option<String> = orphan_record.source.as_ref().and_then(|osrc| {
            added_sources_state
                .packages
                .iter()
                .find(|(k, rec)| {
                    k.as_str() != orphan_key.as_str()
                        && !(orphan_key.starts_with('@') && k.starts_with('@'))
                        && rec.source.as_ref().is_some_and(|rsrc| {
                            rsrc.kind == "shadcn"
                                && rsrc.url == osrc.url
                                && rsrc.item_name == osrc.item_name
                        })
                })
                .map(|(k, _)| k.clone())
        });
        let mut dep_transfers: Vec<(String, String, AddedSourceDependency)> = Vec::new();
        for (dep_name, dep_rec) in &orphan_record.dependencies {
            if !dep_rec.inserted {
                continue;
            }
            let already_owned_elsewhere = added_sources_state.packages.iter().any(|(k, rec)| {
                k.as_str() != orphan_key.as_str()
                    && rec.dependencies.get(dep_name).is_some_and(|d| d.inserted)
            });
            if already_owned_elsewhere {
                continue;
            }
            let matching_survivor = added_sources_state
                .packages
                .iter()
                .find(|(k, rec)| {
                    k.as_str() != orphan_key.as_str()
                        && rec
                            .dependencies
                            .get(dep_name)
                            .is_some_and(|d| d.spec == dep_rec.spec && d.section == dep_rec.section)
                })
                .map(|(k, _)| k.clone())
                .or_else(|| {
                    same_origin_survivor.as_ref().and_then(|k| {
                        added_sources_state
                            .packages
                            .get(k)
                            .is_some_and(|rec| !rec.dependencies.contains_key(dep_name))
                            .then(|| k.clone())
                    })
                });
            if let Some(target_key) = matching_survivor {
                dep_transfers.push((target_key, dep_name.clone(), dep_rec.clone()));
            } else {
                // If the user already removed or modified this dependency in
                // `package.json`, `inserted: true` is dead and does not need
                // transfer to safely drop the orphan record. Fail closed on
                // any non-`NotFound` read, symlink, size-cap, or parse error.
                let manifest_state = cached_pkg_manifest.get_or_insert_with(|| {
                    match lpm_common::read_text_file_capped_nofollow(
                        &project_dir.join("package.json"),
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    ) {
                        Ok(raw) => serde_json::from_str::<serde_json::Value>(
                            lpm_common::strip_utf8_bom_str(&raw),
                        )
                        .map(Some)
                        .map_err(|_| ()),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                        Err(_) => Err(()),
                    }
                });
                let dep_still_unchanged = match manifest_state {
                    Ok(Some(manifest)) => {
                        manifest
                            .get(&dep_rec.section)
                            .and_then(serde_json::Value::as_object)
                            .and_then(|sec| sec.get(dep_name))
                            .and_then(serde_json::Value::as_str)
                            == Some(dep_rec.spec.as_str())
                    }
                    Ok(None) => false,
                    Err(()) => true,
                };
                if dep_still_unchanged {
                    can_drop = false;
                    break;
                }
            }
        }
        if !can_drop {
            continue;
        }

        let Some(orphan_record) = added_sources_state.take_package(&orphan_key) else {
            continue;
        };
        for (path, plan) in file_plans {
            let Some(old_file) = orphan_record.files.get(&path) else {
                continue;
            };
            match plan {
                OrphanFileHandoff::KeepPeer => {}
                OrphanFileHandoff::DowngradeSuccessor {
                    target_key,
                    target_path,
                } => {
                    if let Some(co_file) = added_sources_state
                        .packages
                        .get_mut(&target_key)
                        .and_then(|rec| rec.files.get_mut(&target_path))
                    {
                        retire_validated_backup(
                            &project_root_canonical,
                            &target_key,
                            &target_path,
                            co_file,
                            &mut obsolete_transferred_backups,
                        )?;
                    }
                }
                OrphanFileHandoff::TransferOverwrite {
                    target_key,
                    target_path,
                } => {
                    if let Some(co_file) = added_sources_state
                        .packages
                        .get_mut(&target_key)
                        .and_then(|rec| rec.files.get_mut(&target_path))
                    {
                        if co_file.action == Some(AddedSourceFileAction::Overwrite)
                            && co_file.backup_digest == old_file.backup_digest
                        {
                            transfer_same_backup_overwrite_provenance(
                                &project_root_canonical,
                                &orphan_key,
                                &target_key,
                                &path,
                                &target_path,
                                old_file,
                                co_file,
                                &mut tx,
                                &mut obsolete_transferred_backups,
                            )?;
                        } else {
                            if co_file.action.is_some() {
                                validate_previous_file_provenance(
                                    &project_root_canonical,
                                    &target_key,
                                    &target_path,
                                    co_file,
                                )?;
                            }
                            let new_source = co_file.source.clone();
                            let adopted = transfer_file_provenance(
                                &project_root_canonical,
                                &orphan_key,
                                &target_key,
                                &path,
                                &target_path,
                                new_source.as_deref(),
                                old_file,
                                &mut tx,
                                &mut obsolete_transferred_backups,
                            )?;
                            co_file.action = adopted.action;
                            co_file.backup_path = adopted.backup_path;
                            co_file.backup_digest = adopted.backup_digest;
                            co_file.backup_mode = adopted.backup_mode;
                        }
                    }
                }
            }
        }
        for (target_key, dep_name, dep_rec) in dep_transfers {
            if let Some(target_rec) = added_sources_state.packages.get_mut(&target_key) {
                target_rec
                    .dependencies
                    .entry(dep_name)
                    .and_modify(|existing| {
                        if existing.spec == dep_rec.spec && existing.section == dep_rec.section {
                            existing.inserted = true;
                        }
                    })
                    .or_insert(dep_rec);
            }
        }
        if !orphan_record.created_directories.is_empty() {
            let orphan_paths: Vec<&Path> =
                orphan_record.files.keys().map(PathBuf::as_path).collect();
            for co_rec in added_sources_state.packages.values_mut() {
                let mut shares_file = false;
                'outer: for p in co_rec.files.keys() {
                    if !orphan_ids.contains(&portable_manifest_identity(p)) {
                        continue;
                    }
                    for op in &orphan_paths {
                        if same_physical_manifest_file(&project_root_canonical, p, op)? {
                            shares_file = true;
                            break 'outer;
                        }
                    }
                }
                if !shares_file {
                    continue;
                }
                let ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
                    co_rec.files.keys().map(PathBuf::as_path),
                );
                for dir in &orphan_record.created_directories {
                    if ancestors.contains(dir) {
                        co_rec.created_directories.insert(dir.clone());
                    }
                }
            }
        }
        for (other_key, other_record) in &mut added_sources_state.packages {
            if other_record.required_by.remove(&orphan_key)
                && !graph_key_set.contains(other_key.as_str())
                && other_record.transitive
                && other_record.required_by.is_empty()
                && other_record
                    .source
                    .as_ref()
                    .is_some_and(|src| src.kind == "shadcn")
            {
                newly_orphaned_transitive.push_back(other_key.clone());
            }
        }
    }

    delete_obsolete_backups(
        &project_root_canonical,
        &added_sources_state,
        obsolete_transferred_backups,
        &mut tx,
    )?;

    write_and_guard_source_state(
        project_dir,
        &added_sources_state,
        &added_sources_state_paths,
        &mut had_legacy_state,
        &mut tx,
    )?;

    let stale_directory_cleanup = crate::commands::remove::prune_owned_empty_directories(
        &project_root_canonical,
        all_stale_dirs,
    )?;
    stale_directory_cleanup.stage_in(&mut tx);

    crate::commands::install::workspace_lockfile::commit_manifest_transaction_checked(tx)?;

    if !json_output {
        for planned in &planned_items {
            let resolved = &graph.items[planned.resolved_idx];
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
        }
        if emit_human_summary {
            let total_added: usize = per_item_stats.iter().map(|s| s.copied).sum();
            let total_updated: usize = per_item_stats.iter().map(|s| s.updated).sum();
            let total_removed: usize = per_item_stats
                .iter()
                .flat_map(|s| &s.stale_changes)
                .filter(|c| c.action == plan::StaleFileAction::Remove)
                .count();
            let total_skipped: usize = per_item_stats.iter().map(|s| s.skipped).sum();
            let counts = ChangeCounts {
                files_added: total_added,
                files_updated: total_updated,
                files_removed: total_removed,
                dependencies_added: dependency_outcome
                    .written
                    .iter()
                    .filter(|d| d.change == DependencyChange::Added)
                    .count(),
                dependencies_updated: dependency_outcome
                    .written
                    .iter()
                    .filter(|d| d.change == DependencyChange::Updated)
                    .count(),
                dependencies_removed: total_removed_stale_deps.len(),
            };
            let summary = counts.describe();
            let detail = if summary.is_empty() {
                if total_skipped > 0 {
                    format!("{total_skipped} {} unchanged", files_word(total_skipped))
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

    let security_json = firewall_bypass_report.take().security_json();
    let mut item_jsons = Vec::new();
    if collect_item_json {
        let mut counted_written_deps: HashSet<String> = HashSet::new();
        for (item_idx, planned) in planned_items.iter().enumerate() {
            let resolved = &graph.items[planned.resolved_idx];
            let stats = &per_item_stats[item_idx];
            let json_files: Vec<serde_json::Value> = stats
                .file_actions
                .iter()
                .map(|(src, dest, action)| {
                    serde_json::json!({
                        "src": src,
                        "dest": dest,
                        "action": action,
                    })
                })
                .collect();
            let item_deps_installed = planned
                .planned_deps
                .iter()
                .filter(|dep| {
                    written_by_name.contains_key(dep.name.as_str())
                        && counted_written_deps.insert(dep.name.clone())
                })
                .count();
            let mut obj = serde_json::json!({
                "success": true,
                "package": {
                    "name": resolved.key,
                    "version": resolved.item_digest,
                    "ecosystem": "js",
                    "source": {
                        "kind": "shadcn",
                        "url": resolved.redacted_url,
                        "item_digest": resolved.item_digest,
                    }
                },
                "install_path": planned.display_target,
                "files_copied": stats.copied + stats.updated,
                "files_skipped": stats.skipped,
                "files": json_files,
                "dependencies_installed": item_deps_installed,
                "warnings": planned.warnings,
                "errors": [],
            });
            if !stats.stale_changes.is_empty() {
                let stale_json: Vec<FileAction> = stats
                    .stale_changes
                    .iter()
                    .map(|c| FileAction {
                        path: c.path.to_string_lossy().replace('\\', "/"),
                        action: c.action.as_str(),
                    })
                    .collect();
                obj["stale_files"] = serde_json::json!(stale_json);
            }
            if !stats.removed_deps.is_empty() {
                obj["dependencies_removed"] = serde_json::json!(stats.removed_deps);
            }
            if !stats.added_env_keys.is_empty() {
                obj["env_vars_added"] = serde_json::json!(stats.added_env_keys);
            }
            if let Some(docs) = resolved.item.docs.as_deref().map(str::trim)
                && !docs.is_empty()
            {
                obj["docs"] = serde_json::json!(docs);
            }
            if let Some(sec) = &security_json {
                obj["security"] = sec.clone();
            }
            item_jsons.push(obj);
        }
    }

    Ok(ShadcnGraphOutcome {
        completion,
        item_jsons,
        dry_run_previews: Vec::new(),
        dry_run_handoff: None,
        warnings: all_warnings,
        ran_dependency_install,
    })
}

fn emit_multiline_warning(warning: &str) {
    if let Some((headline, body)) = warning.split_once('\n') {
        output::warn(headline);
        for line in body.lines() {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "    {}",
                install_ui::dim(line)
            ));
        }
    } else {
        output::warn(warning);
    }
}

/// Splits a previously recorded manifest path into `(slot_base_rel, rel_inside_slot)`
/// while rejecting any non-normal path components (traversal, root, prefix).
fn split_preserved_manifest_path(
    prev_manifest_path: &Path,
    default_rel_inside_slot: &Path,
) -> Option<(PathBuf, PathBuf)> {
    let mut prev_parts: Vec<&std::ffi::OsStr> = Vec::new();
    for component in prev_manifest_path.components() {
        match component {
            Component::Normal(seg) => prev_parts.push(seg),
            _ => return None,
        }
    }
    if prev_parts.is_empty() {
        return None;
    }
    let rel_parts: Vec<&std::ffi::OsStr> = default_rel_inside_slot
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    if !rel_parts.is_empty()
        && prev_parts.len() >= rel_parts.len()
        && prev_parts[prev_parts.len() - rel_parts.len()..] == rel_parts[..]
    {
        let mut base_rel = PathBuf::new();
        for seg in &prev_parts[..prev_parts.len() - rel_parts.len()] {
            base_rel.push(seg);
        }
        return Some((base_rel, default_rel_inside_slot.to_path_buf()));
    }
    let file_name = prev_manifest_path.file_name()?;
    let base_rel = prev_manifest_path
        .parent()
        .unwrap_or(Path::new(""))
        .to_path_buf();
    Some((base_rel, PathBuf::from(file_name)))
}

/// Resolves all files declared by `item` into validated project destination
/// paths (portability, containment, namespace, intra-item dedup).
fn plan_item_destinations(
    project_root_canonical: &Path,
    project_ctx: &ProjectAddContext,
    item: &RegistryItem,
    explicit_target_path: Option<&Path>,
    preserved_previous_record: Option<&AddedSourceRecord>,
    remembered_slot_paths: Option<&BTreeMap<String, PathBuf>>,
) -> Result<(Vec<PlannedShadcnFile>, BTreeMap<String, PathBuf>), LpmError> {
    struct DefaultFilePlan<'a> {
        file: &'a RegistryItemFile,
        content: &'a str,
        normalized_source_path: String,
        slot: DestinationSlot,
        default_slot_base_dir: PathBuf,
        default_rel_inside_slot: PathBuf,
    }

    let mut default_plans: Vec<DefaultFilePlan<'_>> = Vec::with_capacity(item.files.len());
    for file in &item.files {
        let content = file.content.as_deref().ok_or_else(|| {
            LpmError::SourcePackage(format!(
                "shadcn item '{}' file '{}' has no inline content",
                lpm_common::sanitize_terminal_inline(&item.name),
                lpm_common::sanitize_terminal_inline(&file.path)
            ))
        })?;
        // Normalize `file.path` to a clean project-relative path upfront so
        // preserved-location lookup, `--dry-run`, and `lpm-sources.json` agree.
        let normalized_source_path = validate_relative_file_path(&file.path, &item.name)?
            .to_string_lossy()
            .replace('\\', "/");
        let (slot, default_slot_base_dir, default_rel_inside_slot) = resolve_file_destination(
            project_root_canonical,
            project_ctx,
            item,
            file,
            explicit_target_path,
            remembered_slot_paths,
        )?;
        default_plans.push(DefaultFilePlan {
            file,
            content,
            normalized_source_path,
            slot,
            default_slot_base_dir,
            default_rel_inside_slot,
        });
    }

    // Two-pass preserved-location reservation (ONLY executed when preserving an
    // existing shared item, adding zero syscalls on normal adds):
    //  - Pass 2a reserves ALL exact `default_manifest_path` matches first so
    //    earlier unmatched files can never steal a later file's exact target.
    //  - Pass 2b matches remaining files by relative suffix (`ends_with`) ranked
    //    by cached managed status and `remembered_slot_paths`.
    //  - Pass 2c falls back to remaining unconsumed candidates ONLY for implicit
    //    slot-routed files (or matching filename), never swapping explicit targets.
    let mut chosen_prev_paths: Vec<Option<PathBuf>> = vec![None; default_plans.len()];
    if let Some(record) = preserved_previous_record {
        let mut candidates_by_source: HashMap<String, Vec<(&PathBuf, &AddedSourceFile)>> =
            HashMap::new();
        for (prev_path, prev_file) in &record.files {
            if let Some(src) = &prev_file.source {
                let src_key = src.to_string_lossy().replace('\\', "/");
                candidates_by_source
                    .entry(src_key)
                    .or_default()
                    .push((prev_path, prev_file));
            }
        }

        if !candidates_by_source.is_empty() {
            let mut consumed_prev_paths: HashSet<&PathBuf> = HashSet::new();
            let mut managed_cache: HashMap<PathBuf, bool> = HashMap::new();
            let mut default_manifests: Vec<Option<PathBuf>> = vec![None; default_plans.len()];

            // Pass 2a: reserve ALL exact `default_manifest_path` matches first,
            // canonicalizing the parent of the joined destination so pre-existing
            // case-differing directories match their recorded paths cleanly.
            for (idx, dp) in default_plans.iter().enumerate() {
                let Some(candidates) = candidates_by_source.get(&dp.normalized_source_path) else {
                    continue;
                };
                let base_planned = planned_target_root(&dp.default_slot_base_dir)
                    .unwrap_or_else(|_| dp.default_slot_base_dir.clone());
                let joined = base_planned.join(&dp.default_rel_inside_slot);
                let canonical_joined = if let (Some(parent), Some(file_name)) =
                    (joined.parent(), joined.file_name())
                {
                    if parent == base_planned {
                        joined
                    } else {
                        planned_target_root(parent)
                            .map(|p| p.join(file_name))
                            .unwrap_or(joined)
                    }
                } else {
                    joined
                };
                let default_manifest = crate::added_sources_state::manifest_path_for_file(
                    project_root_canonical,
                    &canonical_joined,
                );
                if let Some((exact, _)) = candidates
                    .iter()
                    .find(|(p, _)| !consumed_prev_paths.contains(*p) && **p == default_manifest)
                {
                    consumed_prev_paths.insert(*exact);
                    chosen_prev_paths[idx] = Some((*exact).clone());
                } else {
                    default_manifests[idx] = Some(default_manifest);
                }
            }

            let check_managed =
                |prev_path: &PathBuf, prev_file: &AddedSourceFile, project_root: &Path| -> bool {
                    let Ok(resolved_abs) =
                        crate::added_sources_state::resolve_tracked_manifest_path_from_root(
                            project_root,
                            prev_path,
                        )
                    else {
                        return false;
                    };
                    let current = resolved_abs
                        .symlink_metadata()
                        .ok()
                        .filter(|m| !lpm_common::is_symlink_or_junction(m) && m.is_file())
                        .and_then(|_| crate::added_sources_state::digest_file(&resolved_abs).ok());
                    plan::managed_file_matches(Some(prev_file), current.as_deref())
                };

            let pick_best = |pool: &[(&PathBuf, &AddedSourceFile)],
                             slot: DestinationSlot,
                             cache: &mut HashMap<PathBuf, bool>|
             -> Option<PathBuf> {
                if pool.is_empty() {
                    return None;
                }
                if pool.len() == 1 {
                    return Some(pool[0].0.clone());
                }
                let managed_active: Vec<(&PathBuf, &AddedSourceFile)> = pool
                    .iter()
                    .copied()
                    .filter(|(p, f)| {
                        if let Some(&cached) = cache.get(*p) {
                            cached
                        } else {
                            let val = check_managed(p, f, project_root_canonical);
                            cache.insert((*p).clone(), val);
                            val
                        }
                    })
                    .collect();
                let active_pool = if !managed_active.is_empty() {
                    &managed_active
                } else {
                    pool
                };
                if let Some(remembered_dir) =
                    remembered_slot_paths.and_then(|slots| slots.get(slot.as_str()))
                    && let Some((matched, _)) = active_pool.iter().find(|(prev_path, _)| {
                        if remembered_dir == Path::new(".") {
                            prev_path.parent().is_none_or(|p| p.as_os_str().is_empty())
                        } else {
                            prev_path.starts_with(remembered_dir)
                        }
                    })
                {
                    return Some((*matched).clone());
                }
                Some(active_pool[0].0.clone())
            };

            // Pass 2b: suffix-matching (`ends_with(&default_rel_inside_slot)`),
            // ordered longest-suffix-first so nested `sub/widget.tsx` reserves its
            // path before shorter `widget.tsx`. For explicit `target:` files:
            //  - skip `DestinationSlot::Root` (root has no movable slot dir),
            //  - reject candidates whose implied slot base lies strictly inside
            //    the current slot base (including root-mapped `"."` slots) or
            //    strictly inside `remembered_slot_paths[slot]` (when not just
            //    the `--path` override) so upward moves like `@ui/v1/card.tsx`
            //    -> `@ui/card.tsx` are never hijacked, while exact remembered
            //    slot matches (mixed `--path` + `@slot/...`) stay preserved, and
            //  - reject candidates belonging to a different slot's directory so
            //    explicit cross-slot moves like `@lib/card.ts` -> `@ui/card.ts`
            //    are honored without poisoning `slotPaths`.
            let normalize_slot_rel = |p: &Path| -> PathBuf {
                if p.as_os_str().is_empty() || p == Path::new(".") {
                    PathBuf::from(".")
                } else {
                    p.to_path_buf()
                }
            };
            let is_strictly_inside = |cand_base: &Path, ancestor: &Path| -> bool {
                cand_base != ancestor
                    && (ancestor == Path::new(".") || cand_base.starts_with(ancestor))
            };
            let current_slot_rels: [(DestinationSlot, PathBuf); 5] = [
                DestinationSlot::Ui,
                DestinationSlot::Components,
                DestinationSlot::Hooks,
                DestinationSlot::Lib,
                DestinationSlot::Utils,
            ]
            .map(|slot| {
                let dir = resolve_slot_dir_with_tsconfig(
                    project_root_canonical,
                    slot,
                    project_ctx.add_paths.as_ref(),
                    project_ctx.components_json.as_ref(),
                    project_ctx.tsconfig.as_ref(),
                    &project_ctx.framework,
                    &project_ctx.default_js_install_dir,
                );
                let planned = planned_target_root(&dir).unwrap_or(dir);
                let rel = planned
                    .strip_prefix(project_root_canonical)
                    .map_or_else(|_| PathBuf::from("."), normalize_slot_rel);
                (slot, rel)
            });

            let mut pass2b_order: Vec<usize> = (0..default_plans.len())
                .filter(|&idx| chosen_prev_paths[idx].is_none() && default_manifests[idx].is_some())
                .collect();
            pass2b_order.sort_by_key(|&idx| {
                std::cmp::Reverse(
                    default_plans[idx]
                        .default_rel_inside_slot
                        .components()
                        .count(),
                )
            });
            for idx in pass2b_order {
                let dp = &default_plans[idx];
                let Some(candidates) = candidates_by_source.get(&dp.normalized_source_path) else {
                    continue;
                };
                let explicit_target = dp
                    .file
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if explicit_target.is_some() && dp.slot == DestinationSlot::Root {
                    continue;
                }
                let default_slot_base_rel = explicit_target.map(|_| {
                    let base_planned = planned_target_root(&dp.default_slot_base_dir)
                        .unwrap_or_else(|_| dp.default_slot_base_dir.clone());
                    base_planned
                        .strip_prefix(project_root_canonical)
                        .map_or_else(|_| PathBuf::from("."), normalize_slot_rel)
                });
                let remembered_slot_rel = explicit_target.and_then(|_| {
                    remembered_slot_paths
                        .and_then(|slots| slots.get(dp.slot.as_str()))
                        .map(|rel| normalize_slot_rel(rel))
                });
                let suffix_matches: Vec<(&PathBuf, &AddedSourceFile)> = candidates
                    .iter()
                    .copied()
                    .filter(|(p, _)| {
                        if consumed_prev_paths.contains(*p)
                            || !p.ends_with(&dp.default_rel_inside_slot)
                        {
                            return false;
                        }
                        if explicit_target.is_some() {
                            let cand_base =
                                split_preserved_manifest_path(p, &dp.default_rel_inside_slot)
                                    .map_or_else(
                                        || PathBuf::from("."),
                                        |(base, _)| normalize_slot_rel(&base),
                                    );
                            if let Some(slot_rel) = &default_slot_base_rel
                                && is_strictly_inside(&cand_base, slot_rel)
                            {
                                return false;
                            }
                            if let Some(rem_rel) = &remembered_slot_rel
                                && is_strictly_inside(&cand_base, rem_rel)
                            {
                                return false;
                            }
                            // Reject candidates that belong to a different slot's
                            // directory (preventing cross-slot moves such as
                            // `@lib/card.ts` -> `@ui/card.ts` or
                            // `@components/sub/card.tsx` -> `@ui/card.tsx` from
                            // being hijacked).
                            let matches_other_slot = |other_slot: DestinationSlot,
                                                      other_rel: &Path,
                                                      from_remembered: bool|
                             -> bool {
                                if other_slot == dp.slot
                                    || default_slot_base_rel.as_deref() == Some(other_rel)
                                    || remembered_slot_rel.as_deref() == Some(other_rel)
                                {
                                    return false;
                                }
                                // `Utils` defaults to the `Lib` directory;
                                // don't let an unchanged `Utils` slot reject
                                // a preserved `Lib` file when `Lib` moves.
                                if !from_remembered
                                    && dp.slot == DestinationSlot::Lib
                                    && other_slot == DestinationSlot::Utils
                                {
                                    return false;
                                }
                                if other_rel == Path::new(".") {
                                    return cand_base == Path::new(".");
                                }
                                let is_subslot = matches!(
                                    (dp.slot, other_slot),
                                    (DestinationSlot::Ui, DestinationSlot::Components)
                                        | (DestinationSlot::Utils, DestinationSlot::Lib)
                                );
                                if is_subslot {
                                    if cand_base == other_rel {
                                        return true;
                                    }
                                    // Reject nested subpaths of a remembered
                                    // parent slot (`@components/sub` -> `@ui/`)
                                    // whenever `cand_base` is not `dp.slot`'s
                                    // own remembered directory.
                                    return from_remembered
                                        && remembered_slot_rel.as_deref()
                                            != Some(cand_base.as_path())
                                        && cand_base.starts_with(other_rel);
                                }
                                cand_base == other_rel || cand_base.starts_with(other_rel)
                            };
                            if current_slot_rels
                                .iter()
                                .any(|(s, rel)| matches_other_slot(*s, rel, false))
                            {
                                return false;
                            }
                            if let Some(slots) = remembered_slot_paths
                                && slots.iter().any(|(slot_name, rel)| {
                                    let other_slot = match slot_name.as_str() {
                                        "ui" => Some(DestinationSlot::Ui),
                                        "components" => Some(DestinationSlot::Components),
                                        "hooks" => Some(DestinationSlot::Hooks),
                                        "lib" => Some(DestinationSlot::Lib),
                                        "utils" => Some(DestinationSlot::Utils),
                                        _ => None,
                                    };
                                    other_slot.is_some_and(|s| {
                                        let norm = normalize_slot_rel(rel);
                                        matches_other_slot(s, &norm, true)
                                    })
                                })
                            {
                                return false;
                            }
                        }
                        true
                    })
                    .collect();
                if let Some(picked) = pick_best(&suffix_matches, dp.slot, &mut managed_cache)
                    && let Some((key_ref, _)) = candidates.iter().find(|(p, _)| **p == picked)
                {
                    consumed_prev_paths.insert(*key_ref);
                    chosen_prev_paths[idx] = Some(picked);
                }
            }

            // Pass 2c: remaining unconsumed fallback ONLY for implicit slot-routed
            // files or the symmetric non-tilde Next.js `app/`/`pages/` `src/`
            // auto-prefix toggle. Never apply basename-only fallback to explicit
            // `target:` files so directory moves like `~/a/index.ts` -> `~/c/index.ts`
            // or `@ui/v1/card.tsx` -> `@ui/card.tsx` are never hijacked or swapped.
            for (idx, dp) in default_plans.iter().enumerate() {
                if chosen_prev_paths[idx].is_some() || default_manifests[idx].is_none() {
                    continue;
                }
                let Some(candidates) = candidates_by_source.get(&dp.normalized_source_path) else {
                    continue;
                };
                let explicit_target = dp
                    .file
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let remaining: Vec<(&PathBuf, &AddedSourceFile)> = candidates
                    .iter()
                    .copied()
                    .filter(|(p, _)| {
                        if consumed_prev_paths.contains(*p) {
                            return false;
                        }
                        match explicit_target {
                            None => true,
                            Some(raw_target) => {
                                let normalized_raw = raw_target.trim_start_matches("./");
                                let is_nextjs_app_or_pages = normalized_raw.starts_with("app/")
                                    || normalized_raw.starts_with("pages/");
                                dp.slot == DestinationSlot::Root
                                    && !raw_target.starts_with("~/")
                                    && is_nextjs_app_or_pages
                                    && (dp.default_rel_inside_slot.strip_prefix("src").ok()
                                        == Some(p.as_path())
                                        || p.strip_prefix("src").ok()
                                            == Some(dp.default_rel_inside_slot.as_path()))
                            }
                        }
                    })
                    .collect();
                if let Some(picked) = pick_best(&remaining, dp.slot, &mut managed_cache)
                    && let Some((key_ref, _)) = candidates.iter().find(|(p, _)| **p == picked)
                {
                    consumed_prev_paths.insert(*key_ref);
                    chosen_prev_paths[idx] = Some(picked);
                }
            }
        }
    }

    let mut planned = Vec::with_capacity(default_plans.len());
    let mut used_slots: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut seen_destinations: HashSet<String> = HashSet::new();
    let mut portability_pairs: Vec<(String, String)> = Vec::with_capacity(default_plans.len());

    for (dp, chosen_prev_path) in default_plans.into_iter().zip(chosen_prev_paths) {
        let (slot_base_dir, rel_inside_slot) = if dp.slot == DestinationSlot::Root {
            match chosen_prev_path {
                Some(prev_path) => (project_root_canonical.to_path_buf(), prev_path),
                None => (dp.default_slot_base_dir, dp.default_rel_inside_slot),
            }
        } else {
            chosen_prev_path
                .as_deref()
                .and_then(|prev_path| {
                    split_preserved_manifest_path(prev_path, &dp.default_rel_inside_slot)
                })
                .map_or(
                    (dp.default_slot_base_dir, dp.default_rel_inside_slot),
                    |(base_rel, rel)| {
                        let base_dir =
                            if base_rel.as_os_str().is_empty() || base_rel == Path::new(".") {
                                project_root_canonical.to_path_buf()
                            } else {
                                project_root_canonical.join(base_rel)
                            };
                        (base_dir, rel)
                    },
                )
        };

        let slot_base_planned = planned_target_root(&slot_base_dir).unwrap_or(slot_base_dir);
        let rel_str = rel_inside_slot.to_string_lossy().replace('\\', "/");

        // Validate containment, symlinks, and traversal BEFORE any file reads.
        let validated_dest =
            resolve_safe_dest_validate(project_root_canonical, &slot_base_planned, &rel_str)?;
        let planned_dest = if let (Some(parent), Some(file_name)) =
            (validated_dest.parent(), validated_dest.file_name())
        {
            let planned_parent = planned_target_root(parent)?;
            planned_parent.join(file_name)
        } else {
            planned_target_root(&validated_dest)?
        };
        validate_source_delivery_namespace(project_root_canonical, &planned_dest)?;

        let display_rel = planned_dest
            .strip_prefix(project_root_canonical)
            .unwrap_or(&planned_dest)
            .to_string_lossy()
            .replace('\\', "/");

        portability_pairs.push((dp.file.path.clone(), display_rel.clone()));

        let dedup_key = portable_destination_identity(&planned_dest);
        if !seen_destinations.insert(dedup_key) {
            return Err(LpmError::SourcePackage(format!(
                "shadcn item '{}' maps multiple files to '{}'",
                lpm_common::sanitize_terminal_inline(&item.name),
                lpm_common::sanitize_terminal_inline(&display_rel)
            )));
        }

        // Only record `slotPaths` for files whose slot directory was NOT
        // overridden by `--path` (implicit `--path` files already restore from
        // `installPath`, so explicit `@slot/...` files keep their true alias
        // slot directory cleanly in `slotPaths`).
        let has_explicit_target = dp
            .file
            .target
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if dp.slot != DestinationSlot::Root
            && (explicit_target_path.is_none() || has_explicit_target)
            && let Ok(slot_rel) = slot_base_planned.strip_prefix(project_root_canonical)
        {
            let slot_rel_buf = if slot_rel.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                slot_rel.to_path_buf()
            };
            used_slots
                .entry(dp.slot.as_str().to_string())
                .or_insert(slot_rel_buf);
        }

        let is_js_ts = is_js_ts_path(&planned_dest);
        planned.push(PlannedShadcnFile {
            source_path: dp.normalized_source_path,
            slot: dp.slot,
            rel_inside_slot,
            dest_path: planned_dest,
            display_rel,
            content: dp.content.to_string(),
            is_js_ts,
        });
    }

    ensure_portable_destinations(&portability_pairs)?;

    Ok((planned, used_slots))
}

/// Parses `dependencies` and `devDependencies` from a shadcn `RegistryItem`
/// into LPM's `PlannedDependency` list (deduplicating runtime over dev,
/// upgrading `Bare` intents to explicit specs, and rejecting conflicting
/// explicit specs when `strict_conflicts` is true).
fn collect_shadcn_dependencies_with_policy(
    item: &RegistryItem,
    strict_conflicts: bool,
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
                match merge_dependency_intent(&deps[index].intent, &intent) {
                    Some(merged) => deps[index].intent = merged,
                    None if !strict_conflicts => {}
                    None => {
                        return Err(LpmError::SourcePackage(format!(
                            "shadcn item '{}' declares conflicting version specs for npm dependency '{}'; pass `--no-install-deps` to skip dependency installation",
                            lpm_common::sanitize_terminal_inline(&item.name),
                            lpm_common::sanitize_terminal_inline(&name)
                        )));
                    }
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

fn resolve_file_destination(
    project_root_canonical: &Path,
    project_ctx: &ProjectAddContext,
    item: &RegistryItem,
    file: &RegistryItemFile,
    explicit_target_path: Option<&Path>,
    remembered_slot_paths: Option<&BTreeMap<String, PathBuf>>,
) -> Result<(DestinationSlot, PathBuf, PathBuf), LpmError> {
    let target = file
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(target_raw) = target {
        return resolve_explicit_file_target(
            project_root_canonical,
            project_ctx,
            item,
            target_raw,
            explicit_target_path,
            remembered_slot_paths,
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
    let stripped_rel =
        strip_registry_prefix(&file.path, slot, effective_type, project_root_canonical)?;

    let slot_dir = if let Some(override_path) = explicit_target_path {
        if slot == DestinationSlot::Root || override_path == Path::new(".") {
            project_root_canonical.to_path_buf()
        } else {
            project_root_canonical.join(override_path)
        }
    } else if slot != DestinationSlot::Root
        && let Some(remembered) = remembered_slot_paths.and_then(|s| s.get(slot.as_str()))
    {
        if remembered == Path::new(".") {
            project_root_canonical.to_path_buf()
        } else {
            project_root_canonical.join(remembered)
        }
    } else {
        resolve_slot_dir_with_tsconfig(
            project_root_canonical,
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
    project_root_canonical: &Path,
    project_ctx: &ProjectAddContext,
    item: &RegistryItem,
    target_raw: &str,
    explicit_target_path: Option<&Path>,
    remembered_slot_paths: Option<&BTreeMap<String, PathBuf>>,
) -> Result<(DestinationSlot, PathBuf, PathBuf), LpmError> {
    let fallback_dir = explicit_target_path.map_or_else(
        || project_ctx.default_js_install_dir.clone(),
        |p| {
            if p == Path::new(".") {
                project_root_canonical.to_path_buf()
            } else {
                project_root_canonical.join(p)
            }
        },
    );

    let (slot, remainder, explicit_tilde) = if let Some(rest) = target_raw.strip_prefix("~/") {
        (DestinationSlot::Root, rest, true)
    } else if let Some(rest) = target_raw.strip_prefix("@ui/") {
        (DestinationSlot::Ui, rest, false)
    } else if let Some(rest) = target_raw.strip_prefix("@components/") {
        (DestinationSlot::Components, rest, false)
    } else if let Some(rest) = target_raw.strip_prefix("@hooks/") {
        (DestinationSlot::Hooks, rest, false)
    } else if let Some(rest) = target_raw.strip_prefix("@lib/") {
        (DestinationSlot::Lib, rest, false)
    } else if let Some(rest) = target_raw.strip_prefix("@utils/") {
        (DestinationSlot::Utils, rest, false)
    } else {
        (DestinationSlot::Root, target_raw, false)
    };

    let mut rel = validate_relative_file_path(remainder, &item.name)?;
    // Next.js `src/` apps: a plain `app/...` or `pages/...` target (without
    // explicit `~/`) routes into `src/app/...` or `src/pages/...` when those
    // directories exist.
    if slot == DestinationSlot::Root && !explicit_tilde {
        let first = rel.components().next().and_then(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        });
        if (first == Some("app") && project_root_canonical.join("src/app").is_dir())
            || (first == Some("pages") && project_root_canonical.join("src/pages").is_dir())
        {
            rel = PathBuf::from("src").join(rel);
        }
    }

    let base_dir = if slot == DestinationSlot::Root {
        project_root_canonical.to_path_buf()
    } else if let Some(remembered) = remembered_slot_paths.and_then(|s| s.get(slot.as_str())) {
        if remembered == Path::new(".") {
            project_root_canonical.to_path_buf()
        } else {
            project_root_canonical.join(remembered)
        }
    } else {
        resolve_slot_dir_with_tsconfig(
            project_root_canonical,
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

    // Strip leading `registry/<style>/...` or `src/...` or `<slot>/...` prefixes.
    let mut slice: &[&str] = &parts[..];
    if slice.len() >= 4 && slice[0] == "registry" {
        let third = slice[2];
        if matches!(
            third,
            "ui" | "components" | "hooks" | "lib" | "blocks" | "examples"
        ) {
            slice = &slice[3..];
        } else {
            slice = &slice[2..];
        }
    } else if slice.len() >= 3 && slice[0] == "registry" {
        slice = &slice[2..];
    } else if slice.len() >= 2 && slice[0] == "src" {
        slice = &slice[1..];
    }

    // For `registry:ui`, strip `components/ui/...` or `ui/...` so files never
    // double-nest into `components/ui/components/ui/...`.
    if slot == DestinationSlot::Ui
        && slice.len() >= 3
        && slice[0] == "components"
        && slice[1] == "ui"
    {
        slice = &slice[2..];
    } else if slice.len() >= 2 && matches_slot_dir_name(slice[0], slot) {
        slice = &slice[1..];
    }

    let mut out = PathBuf::new();
    if *ty == RegistryItemType::Page
        && ((slice.first().copied() == Some("app") && project_dir.join("src/app").is_dir())
            || (slice.first().copied() == Some("pages") && project_dir.join("src/pages").is_dir()))
    {
        out.push("src");
    }
    for seg in slice {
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

fn pick_default_import_prefix(tsconfig: Option<&ResolvedTsconfigPaths>) -> String {
    if let Some(tsconfig) = tsconfig {
        // Prefer `@/*` or `~/*` root wildcard aliases; skip bare `"*"` or scoped `@org/*`.
        for preferred in ["@/*", "~/*"] {
            if tsconfig
                .paths
                .iter()
                .any(|(pattern, _)| pattern == preferred)
            {
                return preferred.trim_end_matches("/*").to_string();
            }
        }
        if let Some(prefix) = tsconfig.paths.iter().find_map(|(pattern, _)| {
            let head = pattern.strip_suffix("/*")?;
            if head.is_empty() || head.contains('/') {
                return None;
            }
            Some(head.to_string())
        }) {
            return prefix;
        }
    }
    "@".to_string()
}

fn split_js_ts_extension(spec: &str) -> (&str, Option<&str>) {
    for ext in [".tsx", ".ts", ".jsx", ".js", ".mts", ".cts", ".mjs", ".cjs"] {
        if let Some(without) = spec.strip_suffix(ext) {
            return (without, Some(ext));
        }
    }
    (spec, None)
}

/// Returns the non-literal NodeNext TS->JS runtime alias extensions for a file
/// with extension `ext` (literal extension is indexed separately so same-stem
/// `.ts` + `.js` pairs always prefer the exact literal file over a TS alias).
fn import_extension_runtime_aliases(ext: &str) -> &'static [&'static str] {
    match ext {
        ".ts" => &[".js"],
        ".tsx" => &[".js", ".jsx"],
        ".mts" => &[".mjs"],
        ".cts" => &[".cjs"],
        _ => &[],
    }
}

/// Reconciles an author's explicit import extension with `target_dest`'s actual
/// extension so e.g. `lib/w.mjs` remapped to `@lib/w.js` emits `.js` and
/// `lib/foo.ts` remapped to `@lib/bar.tsx` emits `.tsx`, while `lib/foo.ts`
/// imported as `.js` keeps `.js`.
fn reconcile_preserved_extension<'a>(preserved_ext: &'a str, target_dest: &Path) -> &'a str {
    let dest_str = target_dest.to_string_lossy();
    let Some(dest_ext) = split_js_ts_extension(&dest_str).1 else {
        return preserved_ext;
    };
    let is_ts_style = matches!(preserved_ext, ".ts" | ".tsx" | ".mts" | ".cts");
    match dest_ext {
        ".ts" => match preserved_ext {
            ".js" | ".ts" => preserved_ext,
            _ if is_ts_style => ".ts",
            _ => ".js",
        },
        ".tsx" => match preserved_ext {
            ".js" | ".jsx" | ".tsx" => preserved_ext,
            _ if is_ts_style => ".tsx",
            _ => ".js",
        },
        ".mts" => match preserved_ext {
            ".mjs" | ".mts" => preserved_ext,
            _ if is_ts_style => ".mts",
            _ => ".mjs",
        },
        ".cts" => match preserved_ext {
            ".cjs" | ".cts" => preserved_ext,
            _ if is_ts_style => ".cts",
            _ => ".cjs",
        },
        ".js" => ".js",
        ".jsx" => ".jsx",
        ".mjs" => ".mjs",
        ".cjs" => ".cjs",
        _ => preserved_ext,
    }
}

fn format_utils_alias_with_ext(
    buyer_utils: &str,
    exact_alias: bool,
    can_import_bare: bool,
    ext: &str,
) -> String {
    if exact_alias || split_js_ts_extension(buyer_utils).1.is_some() {
        buyer_utils.to_string()
    } else if !can_import_bare {
        format!("{buyer_utils}/index{ext}")
    } else {
        format!("{buyer_utils}{ext}")
    }
}

/// Returns `true` when `alias` can be imported as a bare specifier (without
/// appending `/index`) under `tsconfig.paths`. Returns `false` when `alias`
/// only matches a trailing-wildcard pattern like `"@ui/*"` or `"@acme/ui/*"`
/// (or when a shorter wildcard pattern like `"@acme/*"` would resolve bare
/// `"@acme/ui"` to a different directory than `"@acme/ui/*"`).
fn alias_can_import_bare(
    alias: &str,
    tsconfig: Option<&crate::commands::add::slots::ResolvedTsconfigPaths>,
) -> bool {
    let Some(cfg) = tsconfig else {
        return true;
    };
    let normalize = |raw: &str| -> PathBuf {
        let mut out = PathBuf::new();
        for comp in Path::new(raw).components() {
            match comp {
                Component::Normal(seg) => out.push(seg),
                Component::ParentDir => {
                    if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                        out.pop();
                    } else {
                        out.push("..");
                    }
                }
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            }
        }
        out
    };
    let mut best_direct: Option<(usize, Option<PathBuf>)> = None;
    let mut best_slash_fallback: Option<(usize, Option<PathBuf>)> = None;
    for (pattern, targets) in &cfg.paths {
        let Some(first_target) = targets.first() else {
            continue;
        };
        if !pattern.contains('*') {
            if pattern == alias {
                return true;
            }
            continue;
        }
        let Some((prefix, suffix)) = pattern.split_once('*') else {
            continue;
        };
        if suffix.contains('*') || (prefix.is_empty() && suffix.is_empty()) {
            continue;
        }
        if let Some(after) = alias.strip_prefix(prefix)
            && let Some(mid) = after.strip_suffix(suffix)
        {
            let resolved = first_target
                .as_deref()
                .map(|t| normalize(&t.replacen('*', mid, 1)));
            if best_direct
                .as_ref()
                .is_none_or(|(score, _)| prefix.len() > *score)
            {
                best_direct = Some((prefix.len(), resolved));
            }
        } else if suffix.is_empty() && prefix.strip_suffix('/') == Some(alias) {
            let resolved = first_target
                .as_deref()
                .map(|t| normalize(&t.replacen('*', "", 1)));
            if best_slash_fallback
                .as_ref()
                .is_none_or(|(score, _)| prefix.len() > *score)
            {
                best_slash_fallback = Some((prefix.len(), resolved));
            }
        }
    }
    match (best_slash_fallback, best_direct) {
        (None, _) => true,
        (Some((_, Some(fb_path))), Some((_, Some(dir_path)))) => fb_path == dir_path,
        (Some(_), _) => false,
    }
}

fn strip_js_ts_extension_preserving_index(path_str: &str) -> String {
    let normalized = path_str.replace('\\', "/");
    split_js_ts_extension(&normalized).0.to_string()
}

fn strip_js_ts_extension(path_str: &str) -> String {
    let without = strip_js_ts_extension_preserving_index(path_str);
    without
        .strip_suffix("/index")
        .unwrap_or(&without)
        .to_string()
}

fn resolve_relative_source_path(from_source_path: &str, specifier: &str) -> Option<String> {
    let parent = Path::new(from_source_path).parent()?;
    let mut parts: Vec<String> = parent
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    for seg in specifier.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other.to_string()),
        }
    }
    Some(parts.join("/"))
}

fn normalize_lexical_join(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !out.pop() {
                    return None;
                }
            }
            other => out.push(other),
        }
    }
    Some(out)
}

fn insert_unique_target(map: &mut HashMap<String, Option<PathBuf>>, key: String, dest: PathBuf) {
    match map.entry(key) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(Some(dest));
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            if entry.get().as_deref() != Some(dest.as_path()) {
                entry.insert(None);
            }
        }
    }
}

enum TargetLookup<'a> {
    Found(&'a PathBuf),
    Ambiguous,
    Missing,
}

fn lookup_relative_in_tables<'a>(
    file_targets: &'a HashMap<String, Option<PathBuf>>,
    dir_index_targets: &'a HashMap<String, Option<PathBuf>>,
    resolved_rel: &str,
    is_dir_only: bool,
    has_explicit_ext: bool,
) -> TargetLookup<'a> {
    if is_dir_only {
        let hit = if resolved_rel.is_empty() {
            file_targets.get("index")
        } else {
            dir_index_targets.get(resolved_rel)
        };
        return match hit {
            Some(Some(dest)) => TargetLookup::Found(dest),
            Some(None) => TargetLookup::Ambiguous,
            None => TargetLookup::Missing,
        };
    }
    let spec_no_ext = strip_js_ts_extension_preserving_index(resolved_rel);
    let explicit_index = spec_no_ext == "index" || spec_no_ext.ends_with("/index");
    if let Some(entry) = file_targets.get(&spec_no_ext) {
        return match entry {
            Some(dest) => TargetLookup::Found(dest),
            None => TargetLookup::Ambiguous,
        };
    }
    if !explicit_index
        && !has_explicit_ext
        && let Some(entry) = dir_index_targets.get(&spec_no_ext)
    {
        return match entry {
            Some(dest) => TargetLookup::Found(dest),
            None => TargetLookup::Ambiguous,
        };
    }
    TargetLookup::Missing
}

fn lookup_exact_ext<'a>(
    ext_targets: &'a HashMap<String, Option<PathBuf>>,
    key: &str,
) -> TargetLookup<'a> {
    match ext_targets.get(key) {
        Some(Some(dest)) => TargetLookup::Found(dest),
        Some(None) => TargetLookup::Ambiguous,
        None => TargetLookup::Missing,
    }
}

struct PerItemImportTables {
    exact_file_targets: HashMap<String, Option<PathBuf>>,
    exact_literal_ext_file_targets: HashMap<String, Option<PathBuf>>,
    exact_alias_ext_file_targets: HashMap<String, Option<PathBuf>>,
    exact_dir_index_targets: HashMap<String, Option<PathBuf>>,
    source_file_targets: HashMap<String, Option<PathBuf>>,
    source_literal_ext_file_targets: HashMap<String, Option<PathBuf>>,
    source_alias_ext_file_targets: HashMap<String, Option<PathBuf>>,
    source_dir_index_targets: HashMap<String, Option<PathBuf>>,
    dest_file_keys: HashSet<String>,
    dest_ext_file_keys: HashSet<String>,
    dest_dir_index_keys: HashSet<String>,
}

struct GraphImportContext {
    project_root_canonical: PathBuf,
    compiled_prefixes: crate::import_rewriter::CompiledPrefixRewriter,
    per_item: Vec<PerItemImportTables>,
    all_dest_file_keys: HashSet<String>,
    exact_file_targets: HashMap<String, Option<PathBuf>>,
    exact_literal_ext_file_targets: HashMap<String, Option<PathBuf>>,
    exact_alias_ext_file_targets: HashMap<String, Option<PathBuf>>,
    exact_dir_index_targets: HashMap<String, Option<PathBuf>>,
    source_file_targets: HashMap<String, Option<PathBuf>>,
    source_literal_ext_file_targets: HashMap<String, Option<PathBuf>>,
    source_alias_ext_file_targets: HashMap<String, Option<PathBuf>>,
    source_dir_index_targets: HashMap<String, Option<PathBuf>>,
    slot_alias_dirs: Vec<(PathBuf, String, bool)>,
    utils_file_alias: Option<(PathBuf, String)>,
    utils_alias_is_exact: bool,
    utils_can_import_bare: bool,
    tsconfig_wildcard_roots: Vec<(PathBuf, String)>,
    buyer_ui: String,
    buyer_ui_can_bare: bool,
    buyer_components: String,
    buyer_components_can_bare: bool,
    buyer_hooks: String,
    buyer_hooks_can_bare: bool,
    buyer_lib: String,
    buyer_lib_can_bare: bool,
    buyer_utils: String,
}

impl GraphImportContext {
    fn lookup_exact_target<'a>(
        &self,
        item_idx: usize,
        raw_key: &'a str,
    ) -> Option<(&PathBuf, bool, Option<&'a str>)> {
        if let Some(trimmed_dir) = raw_key.strip_suffix('/') {
            let dir_key = trimmed_dir.trim_end_matches('/');
            if let Some(item_tables) = self.per_item.get(item_idx)
                && let Some(entry) = item_tables.exact_dir_index_targets.get(dir_key)
            {
                return entry.as_ref().map(|d| (d, true, None));
            }
            if let Some(entry) = self.exact_dir_index_targets.get(dir_key) {
                return entry.as_ref().map(|d| (d, true, None));
            }
            return None;
        }
        let (key_no_ext, preserved_ext) = split_js_ts_extension(raw_key);
        let key = key_no_ext.replace('\\', "/");
        let explicit_index = key == "index" || key.ends_with("/index");
        if let Some(ext) = preserved_ext {
            // Scope explicit-extension lookup strictly per-item first
            // (`item literal -> item alias`), then graph-wide
            // (`graph literal -> graph alias`). Never fall back to
            // extensionless or directory tables so incompatible formats
            // (`.mjs` vs `.cjs`) or directory barrels are never hijacked.
            let ext_key = format!("{key}{ext}");
            if let Some(item_tables) = self.per_item.get(item_idx) {
                match lookup_exact_ext(&item_tables.exact_literal_ext_file_targets, &ext_key) {
                    TargetLookup::Found(d) => return Some((d, explicit_index, Some(ext))),
                    TargetLookup::Ambiguous => return None,
                    TargetLookup::Missing => {}
                }
                match lookup_exact_ext(&item_tables.exact_alias_ext_file_targets, &ext_key) {
                    TargetLookup::Found(d) => return Some((d, explicit_index, Some(ext))),
                    TargetLookup::Ambiguous => return None,
                    TargetLookup::Missing => {}
                }
            }
            match lookup_exact_ext(&self.exact_literal_ext_file_targets, &ext_key) {
                TargetLookup::Found(d) => return Some((d, explicit_index, Some(ext))),
                TargetLookup::Ambiguous => return None,
                TargetLookup::Missing => {}
            }
            match lookup_exact_ext(&self.exact_alias_ext_file_targets, &ext_key) {
                TargetLookup::Found(d) => return Some((d, explicit_index, Some(ext))),
                TargetLookup::Ambiguous => return None,
                TargetLookup::Missing => {}
            }
            return None;
        }
        if let Some(item_tables) = self.per_item.get(item_idx) {
            if let Some(entry) = item_tables.exact_file_targets.get(&key) {
                return entry.as_ref().map(|d| (d, explicit_index, None));
            }
            if !explicit_index && let Some(entry) = item_tables.exact_dir_index_targets.get(&key) {
                return entry.as_ref().map(|d| (d, false, None));
            }
        }
        if let Some(entry) = self.exact_file_targets.get(&key) {
            return entry.as_ref().map(|d| (d, explicit_index, None));
        }
        if !explicit_index && let Some(entry) = self.exact_dir_index_targets.get(&key) {
            return entry.as_ref().map(|d| (d, false, None));
        }
        None
    }

    fn rewrite(
        &self,
        item_idx: usize,
        from_source_path: &str,
        from_dest_path: &Path,
        content: &str,
    ) -> Option<String> {
        self.compiled_prefixes
            .rewrite_with_exact_resolver(content, |specifier| {
                let is_relative = specifier == "."
                    || specifier == ".."
                    || specifier.starts_with("./")
                    || specifier.starts_with("../");
                if is_relative {
                    let resolved_rel = resolve_relative_source_path(from_source_path, specifier)?;
                    let is_dir_only = specifier.ends_with('/')
                        || matches!(specifier.rsplit('/').next(), Some("." | ".."));
                    let (_, preserved_ext) = if is_dir_only {
                        (specifier, None)
                    } else {
                        split_js_ts_extension(specifier)
                    };
                    let spec_no_ext = strip_js_ts_extension_preserving_index(&resolved_rel);
                    let explicit_index =
                        !is_dir_only && (spec_no_ext == "index" || spec_no_ext.ends_with("/index"));

                    let item_tables = self.per_item.get(item_idx);
                    let hits_own_dest = |check_ext: bool| -> bool {
                        let Some(tables) = item_tables else {
                            return false;
                        };
                        let Some(from_dir) = from_dest_path.parent() else {
                            return false;
                        };
                        let Some(resolved_dest) = normalize_lexical_join(from_dir, specifier)
                        else {
                            return false;
                        };
                        let resolved_str = resolved_dest.to_string_lossy().replace('\\', "/");
                        if check_ext && preserved_ext.is_some() {
                            return tables.dest_ext_file_keys.contains(&resolved_str);
                        }
                        let dest_key = strip_js_ts_extension_preserving_index(&resolved_str);
                        if is_dir_only {
                            tables.dest_dir_index_keys.contains(&dest_key)
                        } else if explicit_index || preserved_ext.is_some() {
                            tables.dest_file_keys.contains(&dest_key)
                        } else {
                            tables.dest_file_keys.contains(&dest_key)
                                || tables.dest_dir_index_keys.contains(&dest_key)
                        }
                    };

                    let target_dest = if preserved_ext.is_some() {
                        // Resolve item-local tables completely (`item literal ->
                        // item alias`) BEFORE `hits_own_dest(true)` and graph-wide
                        // tables (`graph literal -> graph alias`), and never fall
                        // back to extensionless or directory-index tables.
                        let item_lookup = item_tables.map_or(TargetLookup::Missing, |tables| {
                            match lookup_exact_ext(
                                &tables.source_literal_ext_file_targets,
                                &resolved_rel,
                            ) {
                                TargetLookup::Missing => lookup_exact_ext(
                                    &tables.source_alias_ext_file_targets,
                                    &resolved_rel,
                                ),
                                other => other,
                            }
                        });
                        match item_lookup {
                            TargetLookup::Found(dest) => dest,
                            TargetLookup::Ambiguous => return None,
                            TargetLookup::Missing => {
                                if hits_own_dest(true) {
                                    return None;
                                }
                                let graph_lookup = match lookup_exact_ext(
                                    &self.source_literal_ext_file_targets,
                                    &resolved_rel,
                                ) {
                                    TargetLookup::Missing => lookup_exact_ext(
                                        &self.source_alias_ext_file_targets,
                                        &resolved_rel,
                                    ),
                                    other => other,
                                };
                                match graph_lookup {
                                    TargetLookup::Found(dest) => dest,
                                    TargetLookup::Ambiguous | TargetLookup::Missing => return None,
                                }
                            }
                        }
                    } else {
                        match item_tables.map(|tables| {
                            lookup_relative_in_tables(
                                &tables.source_file_targets,
                                &tables.source_dir_index_targets,
                                &resolved_rel,
                                is_dir_only,
                                false,
                            )
                        }) {
                            Some(TargetLookup::Found(dest)) => dest,
                            Some(TargetLookup::Ambiguous) => return None,
                            Some(TargetLookup::Missing) | None => {
                                if hits_own_dest(false) {
                                    return None;
                                }
                                match lookup_relative_in_tables(
                                    &self.source_file_targets,
                                    &self.source_dir_index_targets,
                                    &resolved_rel,
                                    is_dir_only,
                                    false,
                                ) {
                                    TargetLookup::Found(dest) => dest,
                                    TargetLookup::Ambiguous | TargetLookup::Missing => {
                                        return None;
                                    }
                                }
                            }
                        }
                    };

                    let still_resolves_to_same = from_dest_path
                        .parent()
                        .and_then(|dir| normalize_lexical_join(dir, specifier))
                        .is_some_and(|resolved_dest| {
                            let target_no_ext = strip_js_ts_extension_preserving_index(
                                &target_dest.to_string_lossy(),
                            );
                            let dest_str = resolved_dest.to_string_lossy().replace('\\', "/");
                            let dest_trimmed = dest_str.trim_end_matches('/');
                            if is_dir_only {
                                target_no_ext == format!("{dest_trimmed}/index")
                            } else if let Some(ext) = preserved_ext {
                                // Explicit file extensions never resolve to directory barrels
                                // and must still match the delivered file's extension class.
                                strip_js_ts_extension_preserving_index(dest_trimmed)
                                    == target_no_ext
                                    && reconcile_preserved_extension(ext, target_dest) == ext
                            } else if explicit_index {
                                strip_js_ts_extension_preserving_index(dest_trimmed)
                                    == target_no_ext
                            } else {
                                let dest_no_ext =
                                    strip_js_ts_extension_preserving_index(dest_trimmed);
                                dest_no_ext == target_no_ext
                                    || (format!("{dest_no_ext}/index") == target_no_ext
                                        && !self.all_dest_file_keys.contains(&dest_no_ext))
                            }
                        });
                    if !still_resolves_to_same {
                        return Some(self.buyer_specifier_for_dest(
                            from_dest_path,
                            target_dest,
                            explicit_index || is_dir_only,
                            preserved_ext,
                        ));
                    }
                    return None;
                }
                if let Some((target_dest, preserve_index, preserved_ext)) =
                    self.lookup_exact_target(item_idx, specifier)
                {
                    return Some(self.buyer_specifier_for_dest(
                        from_dest_path,
                        target_dest,
                        preserve_index,
                        preserved_ext,
                    ));
                }
                // Handle any third-party `@/registry/<ns>/...` or `~/registry/<ns>/...`
                // import in O(1) without expanding the prefix table per namespace.
                if let Some(after_reg) = specifier
                    .strip_prefix("@/registry/")
                    .or_else(|| specifier.strip_prefix("~/registry/"))
                    && let Some((ns, rest)) = after_reg.split_once('/')
                    && !ns.is_empty()
                {
                    // Always consult in-graph exact file targets FIRST so custom
                    // `--path` / `[add.paths]` destinations take precedence over
                    // default `buyer_*` aliases for arbitrary registry namespaces.
                    let rest_key = format!("@/{rest}");
                    if let Some((target_dest, preserve_index, preserved_ext)) =
                        self.lookup_exact_target(item_idx, &rest_key)
                    {
                        return Some(self.buyer_specifier_for_dest(
                            from_dest_path,
                            target_dest,
                            preserve_index,
                            preserved_ext,
                        ));
                    }
                    let format_fallback = |prefix: &str, sub: &str| {
                        if sub.is_empty() {
                            format!("{prefix}/index")
                        } else if let Some(dir_sub) = sub.strip_suffix('/') {
                            let clean = dir_sub.trim_end_matches('/');
                            if clean.is_empty() {
                                format!("{prefix}/index")
                            } else {
                                format!("{prefix}/{clean}/index")
                            }
                        } else {
                            format!("{prefix}/{sub}")
                        }
                    };
                    let (rest_no_ext, rest_ext) = split_js_ts_extension(rest);
                    if rest_no_ext == "lib/utils" {
                        return Some(match rest_ext {
                            Some(ext) => format_utils_alias_with_ext(
                                &self.buyer_utils,
                                self.utils_alias_is_exact,
                                self.utils_can_import_bare,
                                ext,
                            ),
                            None if !self.utils_can_import_bare => {
                                format!("{}/index", self.buyer_utils)
                            }
                            None => self.buyer_utils.clone(),
                        });
                    }
                    if let Some(sub) = rest.strip_prefix("lib/utils/") {
                        let (sub_no_ext, _) = split_js_ts_extension(sub);
                        if sub_no_ext == "index"
                            && (self.utils_alias_is_exact
                                || split_js_ts_extension(&self.buyer_utils).1.is_some())
                        {
                            return Some(self.buyer_utils.clone());
                        }
                        return Some(format_fallback(&self.buyer_utils, sub));
                    }
                    let barrel_for = |alias: &str, can_bare: bool| {
                        if can_bare {
                            alias.to_string()
                        } else {
                            format!("{alias}/index")
                        }
                    };
                    match rest {
                        "ui" | "components/ui" => {
                            return Some(barrel_for(&self.buyer_ui, self.buyer_ui_can_bare));
                        }
                        "components" => {
                            return Some(barrel_for(
                                &self.buyer_components,
                                self.buyer_components_can_bare,
                            ));
                        }
                        "hooks" => {
                            return Some(barrel_for(&self.buyer_hooks, self.buyer_hooks_can_bare));
                        }
                        "lib" => {
                            return Some(barrel_for(&self.buyer_lib, self.buyer_lib_can_bare));
                        }
                        _ => {}
                    }
                    if let Some(sub) = rest.strip_prefix("ui/") {
                        return Some(format_fallback(&self.buyer_ui, sub));
                    }
                    if let Some(sub) = rest.strip_prefix("components/ui/") {
                        return Some(format_fallback(&self.buyer_ui, sub));
                    }
                    if let Some(sub) = rest.strip_prefix("components/") {
                        return Some(format_fallback(&self.buyer_components, sub));
                    }
                    if let Some(sub) = rest.strip_prefix("hooks/") {
                        return Some(format_fallback(&self.buyer_hooks, sub));
                    }
                    if let Some(sub) = rest.strip_prefix("lib/") {
                        return Some(format_fallback(&self.buyer_lib, sub));
                    }
                }
                if !self.buyer_ui_can_bare
                    && matches!(specifier, "@/components/ui" | "~/components/ui" | "@ui")
                {
                    return Some(format!("{}/index", self.buyer_ui));
                }
                if !self.buyer_components_can_bare
                    && matches!(specifier, "@/components" | "~/components" | "@components")
                {
                    return Some(format!("{}/index", self.buyer_components));
                }
                if !self.buyer_hooks_can_bare
                    && matches!(specifier, "@/hooks" | "~/hooks" | "@hooks")
                {
                    return Some(format!("{}/index", self.buyer_hooks));
                }
                if !self.buyer_lib_can_bare && matches!(specifier, "@/lib" | "~/lib" | "@lib") {
                    return Some(format!("{}/index", self.buyer_lib));
                }
                if !self.utils_can_import_bare
                    && matches!(specifier, "@/lib/utils" | "~/lib/utils" | "@utils")
                {
                    return Some(format!("{}/index", self.buyer_utils));
                }
                let (spec_no_ext, spec_ext) = split_js_ts_extension(specifier);
                if matches!(
                    spec_no_ext,
                    "@/lib/utils/index" | "~/lib/utils/index" | "@utils/index"
                ) && (self.utils_alias_is_exact
                    || split_js_ts_extension(&self.buyer_utils).1.is_some())
                {
                    return Some(self.buyer_utils.clone());
                }
                if let Some(ext) = spec_ext
                    && matches!(spec_no_ext, "@/lib/utils" | "~/lib/utils" | "@utils")
                {
                    return Some(format_utils_alias_with_ext(
                        &self.buyer_utils,
                        self.utils_alias_is_exact,
                        self.utils_can_import_bare,
                        ext,
                    ));
                }
                None
            })
    }

    fn buyer_specifier_for_dest(
        &self,
        from_dest_path: &Path,
        target_dest: &Path,
        preserve_index: bool,
        preserved_ext: Option<&str>,
    ) -> String {
        let target_full_no_ext =
            strip_js_ts_extension_preserving_index(&target_dest.to_string_lossy());
        let target_is_index =
            target_full_no_ext == "index" || target_full_no_ext.ends_with("/index");
        let shadowed_by_sibling_file = target_full_no_ext
            .strip_suffix("/index")
            .is_some_and(|parent_stem| self.all_dest_file_keys.contains(parent_stem));
        // Always keep `/index` whenever reattaching an explicit extension so
        // e.g. `foo.ts` -> `foo/index.ts` emits `.../foo/index.js`, never `.../foo.js`.
        let keep_index = preserve_index || shadowed_by_sibling_file || preserved_ext.is_some();
        let effective_ext =
            preserved_ext.map(|ext| reconcile_preserved_extension(ext, target_dest));
        let strip_ext = |s: &str| {
            if keep_index {
                strip_js_ts_extension_preserving_index(s)
            } else {
                strip_js_ts_extension(s)
            }
        };
        let attach_ext = |mut spec: String| {
            if let Some(ext) = effective_ext
                && split_js_ts_extension(&spec).1.is_none()
            {
                spec.push_str(ext);
            }
            spec
        };
        if let Some((utils_path, alias)) = &self.utils_file_alias {
            let utils_path_str = utils_path.to_string_lossy();
            let utils_full_no_ext = strip_js_ts_extension_preserving_index(&utils_path_str);
            let utils_is_index =
                utils_full_no_ext == "index" || utils_full_no_ext.ends_with("/index");
            let alias_has_ext = split_js_ts_extension(alias).1.is_some();
            let utils_ext = split_js_ts_extension(&utils_path_str).1;
            let ext_compatible = utils_ext.is_none_or(|u_ext| {
                reconcile_preserved_extension(u_ext, target_dest).eq_ignore_ascii_case(u_ext)
            });
            if self.utils_alias_is_exact {
                let exact_ext_ok = match utils_ext {
                    Some(u_ext) => reconcile_preserved_extension(u_ext, target_dest)
                        .eq_ignore_ascii_case(u_ext),
                    None => !matches!(
                        split_js_ts_extension(&target_dest.to_string_lossy()).1,
                        Some(".mts" | ".cts" | ".mjs" | ".cjs")
                    ),
                };
                if target_full_no_ext == utils_full_no_ext && exact_ext_ok {
                    return alias.clone();
                }
            } else {
                let target_no_ext = strip_js_ts_extension(&target_dest.to_string_lossy());
                let utils_no_ext = strip_js_ts_extension(&utils_path_str);
                if target_no_ext == utils_no_ext
                    && (target_is_index || !utils_is_index)
                    && (!alias_has_ext || target_is_index == utils_is_index)
                    && ext_compatible
                {
                    if target_is_index
                        && (keep_index || !self.utils_can_import_bare)
                        && !utils_is_index
                        && !alias_has_ext
                    {
                        return attach_ext(format!("{alias}/index"));
                    }
                    if self.utils_can_import_bare {
                        return attach_ext(alias.clone());
                    }
                }
            }
        }
        for (dir, alias, can_import_bare) in &self.slot_alias_dirs {
            if let Ok(rel) = target_dest.strip_prefix(dir) {
                let rel_no_ext = strip_ext(&rel.to_string_lossy());
                if rel_no_ext.is_empty() || (!keep_index && rel_no_ext == "index") {
                    if *can_import_bare && !keep_index {
                        return attach_ext(alias.clone());
                    }
                    return attach_ext(format!("{alias}/index"));
                }
                return attach_ext(format!("{alias}/{rel_no_ext}"));
            }
        }
        for (root_dir, prefix) in &self.tsconfig_wildcard_roots {
            if let Ok(rel) = target_dest.strip_prefix(root_dir) {
                let rel_no_ext = strip_ext(&rel.to_string_lossy());
                if !rel_no_ext.is_empty() {
                    return attach_ext(format!("{prefix}/{rel_no_ext}"));
                }
            }
        }
        // Fallback for custom `--path` directories outside any `tsconfig` wildcard
        // root: emit an exact relative import path from the importing file.
        if let Some(from_dir) = from_dest_path.parent()
            && let Some(rel) = pathdiff::diff_paths(target_dest, from_dir)
        {
            let rel_no_ext = strip_ext(&rel.to_string_lossy());
            if rel_no_ext.starts_with("../") || rel_no_ext.starts_with("./") {
                return attach_ext(rel_no_ext);
            }
            return attach_ext(format!("./{rel_no_ext}"));
        }
        let rel = target_dest
            .strip_prefix(&self.project_root_canonical)
            .unwrap_or(target_dest);
        attach_ext(format!("./{}", strip_ext(&rel.to_string_lossy())))
    }
}

fn build_graph_import_context(
    project_root_canonical: &Path,
    project_ctx: &ProjectAddContext,
    planned_items: &[PlannedShadcnItem],
    alias_override: Option<&str>,
) -> GraphImportContext {
    let components_json = project_ctx.components_json.as_ref();
    let tsconfig = project_ctx.tsconfig.as_ref();
    let default_prefix = pick_default_import_prefix(tsconfig);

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
        ("@ui/".to_string(), format!("{buyer_ui}/")),
        ("@/components/".to_string(), format!("{buyer_components}/")),
        ("~/components/".to_string(), format!("{buyer_components}/")),
        ("@components/".to_string(), format!("{buyer_components}/")),
        ("@/hooks/".to_string(), format!("{buyer_hooks}/")),
        ("~/hooks/".to_string(), format!("{buyer_hooks}/")),
        ("@hooks/".to_string(), format!("{buyer_hooks}/")),
        ("@/lib/utils".to_string(), buyer_utils.clone()),
        ("~/lib/utils".to_string(), buyer_utils.clone()),
        ("@utils".to_string(), buyer_utils.clone()),
        ("@/lib/".to_string(), format!("{buyer_lib}/")),
        ("~/lib/".to_string(), format!("{buyer_lib}/")),
        ("@lib/".to_string(), format!("{buyer_lib}/")),
    ];

    // Emit directory-prefix rules ONLY for the configured style + official
    // standard styles (never Cartesian-multiplying arbitrary attacker-supplied
    // `registry/<ns>/` directory names across all files).
    let mut standard_styles: BTreeSet<String> = BTreeSet::new();
    if let Some(style) = components_json.and_then(|c| c.style.as_deref())
        && !style.trim().is_empty()
    {
        standard_styles.insert(style.trim().to_string());
    }
    standard_styles.insert("new-york-v4".to_string());
    standard_styles.insert("new-york".to_string());
    standard_styles.insert("default".to_string());
    for style in &standard_styles {
        rules.push((format!("@/registry/{style}/ui/"), format!("{buyer_ui}/")));
        rules.push((
            format!("@/registry/{style}/components/"),
            format!("{buyer_components}/"),
        ));
        rules.push((
            format!("@/registry/{style}/hooks/"),
            format!("{buyer_hooks}/"),
        ));
        rules.push((format!("@/registry/{style}/lib/utils"), buyer_utils.clone()));
        rules.push((format!("@/registry/{style}/lib/"), format!("{buyer_lib}/")));
    }

    let compiled_prefixes = crate::import_rewriter::CompiledPrefixRewriter::new(rules);

    // Exclude `DestinationSlot::Utils` from directory-prefix slot mapping so
    // a file alias like `@/helpers/cn` never turns into `@/helpers/cn/cn`, and
    // ONLY bind a `(dir, alias)` pair when `alias` actually resolves back to
    // `dir` in `tsconfig.json` (otherwise fall through to wildcard roots or
    // relative paths so overrides like `[add.paths] ui = "src/widgets"` or
    // external monorepo aliases never emit broken imports).
    let mut slot_alias_dirs: Vec<(PathBuf, String, bool)> = [
        (DestinationSlot::Ui, buyer_ui.clone()),
        (DestinationSlot::Components, buyer_components.clone()),
        (DestinationSlot::Hooks, buyer_hooks.clone()),
        (DestinationSlot::Lib, buyer_lib.clone()),
    ]
    .into_iter()
    .filter_map(|(slot, alias)| {
        let dir = resolve_slot_dir_with_tsconfig(
            project_root_canonical,
            slot,
            project_ctx.add_paths.as_ref(),
            components_json,
            tsconfig,
            &project_ctx.framework,
            &project_ctx.default_js_install_dir,
        );
        let planned = planned_target_root(&dir).unwrap_or(dir);
        let alias_matches_dir = crate::commands::add::slots::resolve_alias_to_project_path(
            project_root_canonical,
            &alias,
            tsconfig,
        )
        .is_some_and(|rel| {
            let abs = project_root_canonical.join(rel);
            let resolved = planned_target_root(&abs).unwrap_or(abs);
            resolved == planned
        });
        let can_import_bare = alias_can_import_bare(&alias, tsconfig);
        alias_matches_dir.then_some((planned, alias, can_import_bare))
    })
    .collect();
    slot_alias_dirs.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));

    let buyer_ui_can_bare = alias_can_import_bare(&buyer_ui, tsconfig);
    let buyer_components_can_bare = alias_can_import_bare(&buyer_components, tsconfig);
    let buyer_hooks_can_bare = alias_can_import_bare(&buyer_hooks, tsconfig);
    let buyer_lib_can_bare = alias_can_import_bare(&buyer_lib, tsconfig);
    let utils_can_import_bare = alias_can_import_bare(&buyer_utils, tsconfig);

    let utils_file_alias = crate::commands::add::slots::resolve_alias_to_project_path(
        project_root_canonical,
        &buyer_utils,
        tsconfig,
    )
    .map(|rel| {
        let abs = project_root_canonical.join(rel);
        (
            planned_target_root(&abs).unwrap_or(abs),
            buyer_utils.clone(),
        )
    });
    let utils_alias_is_exact = (!buyer_utils.contains('/') && buyer_utils.starts_with('#'))
        || tsconfig.is_some_and(|cfg| {
            cfg.paths
                .iter()
                .any(|(pattern, _)| !pattern.contains('*') && pattern == &buyer_utils)
        });

    // Extract `(target_root_dir, alias_prefix)` from `tsconfig.paths` wildcard
    // entries (e.g. `~/* -> ./src/*`, `@/* -> *`). `slots.rs::finalize_tsconfig`
    // already rebases every target relative to `project_root_canonical` (with
    // `baseUrl`, `extends`, and `${configDir}` baked in), so always join onto
    // `project_root_canonical` directly.
    let mut tsconfig_wildcard_roots: Vec<(PathBuf, String)> = Vec::new();
    if let Some(tsconfig) = tsconfig {
        for (pattern, targets) in &tsconfig.paths {
            let Some(prefix) = pattern.strip_suffix("/*") else {
                continue;
            };
            if prefix.is_empty() || prefix.contains('/') {
                continue;
            }
            if let Some(Some(first_target)) = targets.first() {
                let target_dir_raw = if first_target == "*" {
                    ""
                } else if let Some(dir) = first_target.strip_suffix("/*") {
                    dir
                } else {
                    continue;
                };
                let trimmed = target_dir_raw.trim_start_matches("./");
                let abs = if trimmed.is_empty() || trimmed == "." {
                    project_root_canonical.to_path_buf()
                } else {
                    project_root_canonical.join(trimmed)
                };
                let planned = planned_target_root(&abs).unwrap_or(abs);
                tsconfig_wildcard_roots.push((planned, prefix.to_string()));
            }
        }
    }
    tsconfig_wildcard_roots.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));

    // O(F) exact file-to-dest maps and source-relative maps, scoped per-item
    // first with collision-aware graph-wide fallbacks (`None` on ambiguity)
    // and separate file vs directory-index tables so `foo.tsx` and `foo/index.tsx`
    // never shadow or collide with each other.
    let mut per_item: Vec<PerItemImportTables> = Vec::with_capacity(planned_items.len());
    let mut all_dest_file_keys: HashSet<String> = HashSet::new();
    let mut exact_file_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut exact_literal_ext_file_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut exact_alias_ext_file_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut exact_dir_index_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut source_file_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut source_literal_ext_file_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut source_alias_ext_file_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut source_dir_index_targets: HashMap<String, Option<PathBuf>> = HashMap::new();
    let register_slot_specifiers = |item_file_map: &mut HashMap<String, Option<PathBuf>>,
                                    graph_file_map: &mut HashMap<String, Option<PathBuf>>,
                                    item_lit_map: &mut HashMap<String, Option<PathBuf>>,
                                    graph_lit_map: &mut HashMap<String, Option<PathBuf>>,
                                    item_alias_map: &mut HashMap<String, Option<PathBuf>>,
                                    graph_alias_map: &mut HashMap<String, Option<PathBuf>>,
                                    item_dir_map: &mut HashMap<String, Option<PathBuf>>,
                                    graph_dir_map: &mut HashMap<String, Option<PathBuf>>,
                                    rel_preserving_index: &str,
                                    ext: Option<&str>,
                                    dest: &Path| {
        let alias_exts = ext.map_or(&[][..], import_extension_runtime_aliases);
        let register_into = |im: &mut HashMap<String, Option<PathBuf>>,
                             gm: &mut HashMap<String, Option<PathBuf>>,
                             ilm: Option<&mut HashMap<String, Option<PathBuf>>>,
                             glm: Option<&mut HashMap<String, Option<PathBuf>>>,
                             iam: Option<&mut HashMap<String, Option<PathBuf>>>,
                             gam: Option<&mut HashMap<String, Option<PathBuf>>>,
                             rel: &str| {
            let mut ilm = ilm;
            let mut glm = glm;
            let mut iam = iam;
            let mut gam = gam;
            let mut insert_both = |key: String| {
                if let Some(lit_ext) = ext
                    && let (Some(il), Some(gl)) = (ilm.as_deref_mut(), glm.as_deref_mut())
                {
                    let lit_key = format!("{key}{lit_ext}");
                    insert_unique_target(il, lit_key.clone(), dest.to_path_buf());
                    insert_unique_target(gl, lit_key, dest.to_path_buf());
                }
                if let (Some(ia), Some(ga)) = (iam.as_deref_mut(), gam.as_deref_mut()) {
                    for alias_ext in alias_exts {
                        let alias_key = format!("{key}{alias_ext}");
                        insert_unique_target(ia, alias_key.clone(), dest.to_path_buf());
                        insert_unique_target(ga, alias_key, dest.to_path_buf());
                    }
                }
                insert_unique_target(im, key.clone(), dest.to_path_buf());
                insert_unique_target(gm, key, dest.to_path_buf());
            };
            insert_both(format!("@/{rel}"));
            insert_both(format!("~/{rel}"));
            match rel {
                "ui" => {
                    insert_both("@/components/ui".to_string());
                    insert_both("~/components/ui".to_string());
                    insert_both("@ui".to_string());
                }
                "components/ui" => {
                    insert_both("@ui".to_string());
                }
                "components" => {
                    insert_both("@components".to_string());
                }
                "hooks" => {
                    insert_both("@hooks".to_string());
                }
                "lib" => {
                    insert_both("@lib".to_string());
                }
                _ => {}
            }
            if let Some(after_ui) = rel.strip_prefix("ui/") {
                insert_both(format!("@/components/ui/{after_ui}"));
                insert_both(format!("~/components/ui/{after_ui}"));
                insert_both(format!("@ui/{after_ui}"));
            } else if let Some(after_ui) = rel.strip_prefix("components/ui/") {
                insert_both(format!("@ui/{after_ui}"));
            } else if let Some(after_components) = rel.strip_prefix("components/") {
                insert_both(format!("@components/{after_components}"));
            } else if let Some(after_hooks) = rel.strip_prefix("hooks/") {
                insert_both(format!("@hooks/{after_hooks}"));
            } else if let Some(after_lib) = rel.strip_prefix("lib/") {
                insert_both(format!("@lib/{after_lib}"));
            }
        };
        register_into(
            item_file_map,
            graph_file_map,
            Some(item_lit_map),
            Some(graph_lit_map),
            Some(item_alias_map),
            Some(graph_alias_map),
            rel_preserving_index,
        );
        if let Some(dir_rel) = rel_preserving_index.strip_suffix("/index")
            && !dir_rel.is_empty()
        {
            register_into(item_dir_map, graph_dir_map, None, None, None, None, dir_rel);
        }
    };
    for planned in planned_items {
        let mut item_exact: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut item_exact_lit: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut item_exact_alias: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut item_exact_dir_index: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut item_source_files: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut item_source_lit_files: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut item_source_alias_files: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut item_source_dir_index: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut dest_file_keys: HashSet<String> = HashSet::new();
        let mut dest_ext_file_keys: HashSet<String> = HashSet::new();
        let mut dest_dir_index_keys: HashSet<String> = HashSet::new();
        for file in &planned.files {
            let dest_norm = file.dest_path.to_string_lossy().replace('\\', "/");
            let (dest_no_ext, dest_ext) = split_js_ts_extension(&dest_norm);
            let source_norm = file.source_path.replace('\\', "/");
            let (source_preserving_index, source_ext) = split_js_ts_extension(&source_norm);
            if let Some(dir_key) = dest_no_ext.strip_suffix("/index") {
                dest_dir_index_keys.insert(dir_key.to_string());
            }
            if let Some(ext) = dest_ext {
                dest_ext_file_keys.insert(format!("{dest_no_ext}{ext}"));
                for alias_ext in import_extension_runtime_aliases(ext) {
                    dest_ext_file_keys.insert(format!("{dest_no_ext}{alias_ext}"));
                }
            }
            all_dest_file_keys.insert(dest_no_ext.to_string());
            dest_file_keys.insert(dest_no_ext.to_string());

            // Register normalized destination-slot specifiers so flat paths
            // (`child.tsx`, `registry/magicui/marquee.tsx`) and `src/`-prefixed
            // paths (`src/components/ui/child.tsx`) always match in O(1).
            let slot_rel_norm = file.rel_inside_slot.to_string_lossy().replace('\\', "/");
            let (slot_rel_preserving_index, slot_ext) = split_js_ts_extension(&slot_rel_norm);
            if !slot_rel_preserving_index.is_empty() {
                match file.slot {
                    DestinationSlot::Ui => {
                        register_slot_specifiers(
                            &mut item_exact,
                            &mut exact_file_targets,
                            &mut item_exact_lit,
                            &mut exact_literal_ext_file_targets,
                            &mut item_exact_alias,
                            &mut exact_alias_ext_file_targets,
                            &mut item_exact_dir_index,
                            &mut exact_dir_index_targets,
                            &format!("ui/{slot_rel_preserving_index}"),
                            slot_ext,
                            &file.dest_path,
                        );
                    }
                    DestinationSlot::Components => {
                        register_slot_specifiers(
                            &mut item_exact,
                            &mut exact_file_targets,
                            &mut item_exact_lit,
                            &mut exact_literal_ext_file_targets,
                            &mut item_exact_alias,
                            &mut exact_alias_ext_file_targets,
                            &mut item_exact_dir_index,
                            &mut exact_dir_index_targets,
                            &format!("components/{slot_rel_preserving_index}"),
                            slot_ext,
                            &file.dest_path,
                        );
                    }
                    DestinationSlot::Hooks => {
                        register_slot_specifiers(
                            &mut item_exact,
                            &mut exact_file_targets,
                            &mut item_exact_lit,
                            &mut exact_literal_ext_file_targets,
                            &mut item_exact_alias,
                            &mut exact_alias_ext_file_targets,
                            &mut item_exact_dir_index,
                            &mut exact_dir_index_targets,
                            &format!("hooks/{slot_rel_preserving_index}"),
                            slot_ext,
                            &file.dest_path,
                        );
                    }
                    DestinationSlot::Lib => {
                        register_slot_specifiers(
                            &mut item_exact,
                            &mut exact_file_targets,
                            &mut item_exact_lit,
                            &mut exact_literal_ext_file_targets,
                            &mut item_exact_alias,
                            &mut exact_alias_ext_file_targets,
                            &mut item_exact_dir_index,
                            &mut exact_dir_index_targets,
                            &format!("lib/{slot_rel_preserving_index}"),
                            slot_ext,
                            &file.dest_path,
                        );
                    }
                    DestinationSlot::Utils => {
                        for key in ["@/lib/utils", "~/lib/utils", "@utils"] {
                            insert_unique_target(
                                &mut item_exact,
                                key.to_string(),
                                file.dest_path.clone(),
                            );
                            insert_unique_target(
                                &mut exact_file_targets,
                                key.to_string(),
                                file.dest_path.clone(),
                            );
                            for ext in [dest_ext, source_ext].into_iter().flatten() {
                                let lit_key = format!("{key}{ext}");
                                insert_unique_target(
                                    &mut item_exact_lit,
                                    lit_key.clone(),
                                    file.dest_path.clone(),
                                );
                                insert_unique_target(
                                    &mut exact_literal_ext_file_targets,
                                    lit_key,
                                    file.dest_path.clone(),
                                );
                                for alias_ext in import_extension_runtime_aliases(ext) {
                                    let alias_key = format!("{key}{alias_ext}");
                                    insert_unique_target(
                                        &mut item_exact_alias,
                                        alias_key.clone(),
                                        file.dest_path.clone(),
                                    );
                                    insert_unique_target(
                                        &mut exact_alias_ext_file_targets,
                                        alias_key,
                                        file.dest_path.clone(),
                                    );
                                }
                            }
                        }
                    }
                    DestinationSlot::Styles | DestinationSlot::Root => {}
                }
            }

            if source_preserving_index.is_empty() {
                continue;
            }
            insert_unique_target(
                &mut item_source_files,
                source_preserving_index.to_string(),
                file.dest_path.clone(),
            );
            insert_unique_target(
                &mut source_file_targets,
                source_preserving_index.to_string(),
                file.dest_path.clone(),
            );
            if let Some(ext) = source_ext {
                let lit_key = format!("{source_preserving_index}{ext}");
                insert_unique_target(
                    &mut item_source_lit_files,
                    lit_key.clone(),
                    file.dest_path.clone(),
                );
                insert_unique_target(
                    &mut source_literal_ext_file_targets,
                    lit_key,
                    file.dest_path.clone(),
                );
                for alias_ext in import_extension_runtime_aliases(ext) {
                    let alias_key = format!("{source_preserving_index}{alias_ext}");
                    insert_unique_target(
                        &mut item_source_alias_files,
                        alias_key.clone(),
                        file.dest_path.clone(),
                    );
                    insert_unique_target(
                        &mut source_alias_ext_file_targets,
                        alias_key,
                        file.dest_path.clone(),
                    );
                }
            }
            if let Some(dir_part) = source_preserving_index.strip_suffix("/index") {
                insert_unique_target(
                    &mut item_source_dir_index,
                    dir_part.to_string(),
                    file.dest_path.clone(),
                );
                insert_unique_target(
                    &mut source_dir_index_targets,
                    dir_part.to_string(),
                    file.dest_path.clone(),
                );
            }

            register_slot_specifiers(
                &mut item_exact,
                &mut exact_file_targets,
                &mut item_exact_lit,
                &mut exact_literal_ext_file_targets,
                &mut item_exact_alias,
                &mut exact_alias_ext_file_targets,
                &mut item_exact_dir_index,
                &mut exact_dir_index_targets,
                source_preserving_index,
                source_ext,
                &file.dest_path,
            );
            if let Some(after_src) = source_preserving_index.strip_prefix("src/") {
                register_slot_specifiers(
                    &mut item_exact,
                    &mut exact_file_targets,
                    &mut item_exact_lit,
                    &mut exact_literal_ext_file_targets,
                    &mut item_exact_alias,
                    &mut exact_alias_ext_file_targets,
                    &mut item_exact_dir_index,
                    &mut exact_dir_index_targets,
                    after_src,
                    source_ext,
                    &file.dest_path,
                );
            }
            let style_suffix =
                if let Some(after_reg) = source_preserving_index.strip_prefix("registry/") {
                    if let Some((_, rest)) = after_reg.split_once('/') {
                        register_slot_specifiers(
                            &mut item_exact,
                            &mut exact_file_targets,
                            &mut item_exact_lit,
                            &mut exact_literal_ext_file_targets,
                            &mut item_exact_alias,
                            &mut exact_alias_ext_file_targets,
                            &mut item_exact_dir_index,
                            &mut exact_dir_index_targets,
                            rest,
                            source_ext,
                            &file.dest_path,
                        );
                        Some(rest)
                    } else {
                        None
                    }
                } else {
                    Some(source_preserving_index)
                };
            if let Some(suffix) = style_suffix {
                for style in &standard_styles {
                    let key = format!("@/registry/{style}/{suffix}");
                    insert_unique_target(&mut item_exact, key.clone(), file.dest_path.clone());
                    insert_unique_target(
                        &mut exact_file_targets,
                        key.clone(),
                        file.dest_path.clone(),
                    );
                    if let Some(ext) = source_ext {
                        let lit_key = format!("{key}{ext}");
                        insert_unique_target(
                            &mut item_exact_lit,
                            lit_key.clone(),
                            file.dest_path.clone(),
                        );
                        insert_unique_target(
                            &mut exact_literal_ext_file_targets,
                            lit_key,
                            file.dest_path.clone(),
                        );
                        for alias_ext in import_extension_runtime_aliases(ext) {
                            let alias_key = format!("{key}{alias_ext}");
                            insert_unique_target(
                                &mut item_exact_alias,
                                alias_key.clone(),
                                file.dest_path.clone(),
                            );
                            insert_unique_target(
                                &mut exact_alias_ext_file_targets,
                                alias_key,
                                file.dest_path.clone(),
                            );
                        }
                    }
                    if let Some(dir_suffix) = suffix.strip_suffix("/index")
                        && !dir_suffix.is_empty()
                    {
                        let dir_key = format!("@/registry/{style}/{dir_suffix}");
                        insert_unique_target(
                            &mut item_exact_dir_index,
                            dir_key.clone(),
                            file.dest_path.clone(),
                        );
                        insert_unique_target(
                            &mut exact_dir_index_targets,
                            dir_key,
                            file.dest_path.clone(),
                        );
                    }
                }
            }
        }
        per_item.push(PerItemImportTables {
            exact_file_targets: item_exact,
            exact_literal_ext_file_targets: item_exact_lit,
            exact_alias_ext_file_targets: item_exact_alias,
            exact_dir_index_targets: item_exact_dir_index,
            source_file_targets: item_source_files,
            source_literal_ext_file_targets: item_source_lit_files,
            source_alias_ext_file_targets: item_source_alias_files,
            source_dir_index_targets: item_source_dir_index,
            dest_file_keys,
            dest_ext_file_keys,
            dest_dir_index_keys,
        });
    }

    GraphImportContext {
        project_root_canonical: project_root_canonical.to_path_buf(),
        compiled_prefixes,
        per_item,
        all_dest_file_keys,
        exact_file_targets,
        exact_literal_ext_file_targets,
        exact_alias_ext_file_targets,
        exact_dir_index_targets,
        source_file_targets,
        source_literal_ext_file_targets,
        source_alias_ext_file_targets,
        source_dir_index_targets,
        slot_alias_dirs,
        utils_file_alias,
        utils_alias_is_exact,
        utils_can_import_bare,
        tsconfig_wildcard_roots,
        buyer_ui,
        buyer_ui_can_bare,
        buyer_components,
        buyer_components_can_bare,
        buyer_hooks,
        buyer_hooks_can_bare,
        buyer_lib,
        buyer_lib_can_bare,
        buyer_utils,
    }
}

/// Indexes previously owned files across all in-graph items (plus out-of-graph
/// max layers) for both dry-run preview and real delivery, deterministically
/// preferring active records, highest layer, on-disk matches, and `Overwrite`.
struct PreviousGraphFileIndexes {
    by_path: HashMap<PathBuf, Vec<(String, AddedSourceFile)>>,
    by_id: HashMap<String, Vec<(PathBuf, String, AddedSourceFile)>>,
    out_of_graph_layers_by_id: HashMap<String, Vec<(PathBuf, u64)>>,
}

pub(crate) fn checked_next_layer(current_max: u64) -> Result<u64, LpmError> {
    current_max
        .checked_add(1)
        .ok_or_else(|| LpmError::SourcePackage("source file layer counter overflow".to_string()))
}

/// Removes obsolete overwrite backups inside `.lpm/added-source-backups`,
/// verifying `.lpm` and `.lpm/added-source-backups` are real non-symlink
/// directories, skipping any backup still referenced by a live record, and
/// confining deletions strictly to regular files inside that directory.
pub(crate) fn delete_obsolete_backups(
    project_root_canonical: &Path,
    state: &crate::added_sources_state::AddedSourcesState,
    obsolete_backups: Vec<PathBuf>,
    tx: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<(), LpmError> {
    if obsolete_backups.is_empty() {
        return Ok(());
    }
    let Some(backup_dir_abs) = ensure_real_backup_directory(project_root_canonical)? else {
        return Ok(());
    };
    let live_backup_paths: HashSet<PathBuf> = state
        .packages
        .values()
        .flat_map(|rec| rec.files.values())
        .filter_map(|f| f.backup_path.as_deref())
        .map(|bp| project_root_canonical.join(bp))
        .collect();
    let mut removed_obsolete_backups: HashSet<PathBuf> = HashSet::new();
    for old_backup in obsolete_backups {
        if old_backup.parent() != Some(backup_dir_abs.as_path())
            || live_backup_paths.contains(&old_backup)
            || !removed_obsolete_backups.insert(old_backup.clone())
        {
            continue;
        }
        if let Ok(meta) = old_backup.symlink_metadata()
            && !lpm_common::is_symlink_or_junction(&meta)
            && meta.is_file()
        {
            tx.snapshot_optional_path(&old_backup)
                .map_err(LpmError::Io)?;
            crate::install_recovery::remove_source(&old_backup).map_err(LpmError::Io)?;
            tx.restore_only_if_current(&old_backup)
                .map_err(LpmError::Io)?;
        }
    }
    Ok(())
}

/// Clears redundant `layer` tags on solo native files once no shadcn packages
/// remain in `state`, allowing native-only projects to return to pre-v4 schema
/// versions without losing total-order metadata on stacked native files.
pub(crate) fn strip_unneeded_native_layers(
    state: &mut crate::added_sources_state::AddedSourcesState,
) {
    let all_native = state
        .packages
        .values()
        .all(|r| r.source.is_none() && r.required_by.is_empty() && !r.transitive);
    if !all_native {
        return;
    }
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    for rec in state.packages.values() {
        for path in rec.files.keys() {
            *id_counts
                .entry(portable_manifest_identity(path))
                .or_insert(0) += 1;
        }
    }
    for rec in state.packages.values_mut() {
        for (path, file) in &mut rec.files {
            if file.layer.is_some()
                && id_counts
                    .get(&portable_manifest_identity(path))
                    .copied()
                    .unwrap_or(0)
                    <= 1
            {
                file.layer = None;
            }
        }
    }
}

/// Unwinds a single layered owner leaving `prev.layer` when a native `lpm add`
/// overwrites a shadowed or co-owned file on top of an existing layer stack.
#[expect(
    clippy::too_many_arguments,
    reason = "layer unwinding coordinates owner metadata, physical peers, state, and transaction handles"
)]
pub(crate) fn unwind_single_owner_layer_in_state(
    project_root_canonical: &Path,
    owner_key: &str,
    manifest_path: &Path,
    prev: &AddedSourceFile,
    physical_others: &[(String, PathBuf)],
    other_packages: &mut std::collections::BTreeMap<String, AddedSourceRecord>,
    tx: &mut crate::manifest_tx::ManifestTransaction,
    obsolete_backups: &mut Vec<PathBuf>,
) -> Result<(), LpmError> {
    let Some(my_l) = prev.layer else {
        return Ok(());
    };
    let Some(prev_action) = prev.action else {
        return Ok(());
    };
    validate_previous_file_provenance(project_root_canonical, owner_key, manifest_path, prev)?;
    let mut others: Vec<(String, PathBuf, u64, AddedSourceFileAction, Option<String>)> = Vec::new();
    for (other_pkg, other_path) in physical_others {
        let Some(f) = other_packages
            .get(other_pkg)
            .and_then(|rec| rec.files.get(other_path))
        else {
            continue;
        };
        let Some(act) = f.action else {
            continue;
        };
        others.push((
            other_pkg.clone(),
            other_path.clone(),
            f.layer.unwrap_or(0),
            act,
            f.backup_digest.clone(),
        ));
    }
    others.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    let same_layer_peers: Vec<usize> = others
        .iter()
        .enumerate()
        .filter(|(_, (_, _, l, _, _))| *l == my_l)
        .map(|(i, _)| i)
        .collect();
    if !same_layer_peers.is_empty() {
        match prev_action {
            AddedSourceFileAction::Create => {}
            AddedSourceFileAction::Overwrite => {
                if let Some(&peer_i) = same_layer_peers
                    .iter()
                    .find(|&&i| others[i].3 == AddedSourceFileAction::Create)
                {
                    let (peer_pkg, peer_path) = (&others[peer_i].0, &others[peer_i].1);
                    let peer_src = if let Some(pf) = other_packages
                        .get(peer_pkg)
                        .and_then(|r| r.files.get(peer_path))
                    {
                        validate_previous_file_provenance(
                            project_root_canonical,
                            peer_pkg,
                            peer_path,
                            pf,
                        )?;
                        pf.source.clone()
                    } else {
                        None
                    };
                    let adopted = transfer_file_provenance(
                        project_root_canonical,
                        owner_key,
                        peer_pkg,
                        manifest_path,
                        peer_path,
                        peer_src.as_deref(),
                        prev,
                        tx,
                        obsolete_backups,
                    )?;
                    if let Some(pf) = other_packages
                        .get_mut(peer_pkg)
                        .and_then(|r| r.files.get_mut(peer_path))
                    {
                        pf.action = adopted.action;
                        pf.backup_path = adopted.backup_path;
                        pf.backup_digest = adopted.backup_digest;
                        pf.backup_mode = adopted.backup_mode;
                    }
                } else if let Some(&peer_i) = same_layer_peers.iter().find(|&&i| {
                    others[i].3 == AddedSourceFileAction::Overwrite
                        && others[i].4 == prev.backup_digest
                }) {
                    let (peer_pkg, peer_path) = (&others[peer_i].0, &others[peer_i].1);
                    if let Some(pf) = other_packages
                        .get_mut(peer_pkg)
                        .and_then(|r| r.files.get_mut(peer_path))
                    {
                        transfer_same_backup_overwrite_provenance(
                            project_root_canonical,
                            owner_key,
                            peer_pkg,
                            manifest_path,
                            peer_path,
                            prev,
                            pf,
                            tx,
                            obsolete_backups,
                        )?;
                    }
                } else {
                    return Err(LpmError::SourcePackage(format!(
                        "source state has conflicting overwrite backups at the same layer for '{}'",
                        manifest_path.display()
                    )));
                }
            }
        }
        return Ok(());
    }

    if let Some(next_l) = others
        .iter()
        .filter(|(_, _, l, _, _)| *l > my_l)
        .map(|(_, _, l, _, _)| *l)
        .min()
    {
        let next_overwrites: Vec<usize> = others
            .iter()
            .enumerate()
            .filter(|(_, (_, _, l, act, _))| {
                *l == next_l && *act == AddedSourceFileAction::Overwrite
            })
            .map(|(i, _)| i)
            .collect();
        if next_overwrites.len() > 1 {
            return Err(LpmError::SourcePackage(format!(
                "source state has an ambiguous overwrite chain for '{}'",
                manifest_path.display()
            )));
        }
        if next_overwrites.len() == 1 {
            let succ_i = next_overwrites[0];
            let (succ_pkg, succ_path) = (&others[succ_i].0, &others[succ_i].1);
            if prev_action == AddedSourceFileAction::Overwrite
                && others[succ_i].4 == prev.backup_digest
            {
                if let Some(sf) = other_packages
                    .get_mut(succ_pkg)
                    .and_then(|r| r.files.get_mut(succ_path))
                {
                    transfer_same_backup_overwrite_provenance(
                        project_root_canonical,
                        owner_key,
                        succ_pkg,
                        manifest_path,
                        succ_path,
                        prev,
                        sf,
                        tx,
                        obsolete_backups,
                    )?;
                }
            } else if others[succ_i].4 == prev.installed_digest {
                match prev_action {
                    AddedSourceFileAction::Overwrite => {
                        let succ_src = if let Some(sf) = other_packages
                            .get(succ_pkg)
                            .and_then(|r| r.files.get(succ_path))
                        {
                            validate_previous_file_provenance(
                                project_root_canonical,
                                succ_pkg,
                                succ_path,
                                sf,
                            )?;
                            sf.source.clone()
                        } else {
                            None
                        };
                        let adopted = transfer_file_provenance(
                            project_root_canonical,
                            owner_key,
                            succ_pkg,
                            manifest_path,
                            succ_path,
                            succ_src.as_deref(),
                            prev,
                            tx,
                            obsolete_backups,
                        )?;
                        if let Some(sf) = other_packages
                            .get_mut(succ_pkg)
                            .and_then(|r| r.files.get_mut(succ_path))
                        {
                            sf.action = adopted.action;
                            sf.backup_path = adopted.backup_path;
                            sf.backup_digest = adopted.backup_digest;
                            sf.backup_mode = adopted.backup_mode;
                        }
                    }
                    AddedSourceFileAction::Create => {
                        if let Some(sf) = other_packages
                            .get_mut(succ_pkg)
                            .and_then(|r| r.files.get_mut(succ_path))
                        {
                            retire_validated_backup(
                                project_root_canonical,
                                succ_pkg,
                                succ_path,
                                sf,
                                obsolete_backups,
                            )?;
                        }
                    }
                }
            } else if prev_action == AddedSourceFileAction::Overwrite {
                let mut retired = prev.clone();
                retire_validated_backup(
                    project_root_canonical,
                    owner_key,
                    manifest_path,
                    &mut retired,
                    obsolete_backups,
                )?;
            }
        } else if prev_action == AddedSourceFileAction::Overwrite {
            if let Some(target_i) = others
                .iter()
                .enumerate()
                .filter(|(_, (_, _, l, act, _))| {
                    *l == next_l && *act == AddedSourceFileAction::Create
                })
                .min_by(|(_, a), (_, b)| (&a.0, &a.1).cmp(&(&b.0, &b.1)))
                .map(|(i, _)| i)
            {
                let (dst_pkg, dst_path) = (&others[target_i].0, &others[target_i].1);
                let dst_src = if let Some(sf) = other_packages
                    .get(dst_pkg)
                    .and_then(|r| r.files.get(dst_path))
                {
                    validate_previous_file_provenance(
                        project_root_canonical,
                        dst_pkg,
                        dst_path,
                        sf,
                    )?;
                    sf.source.clone()
                } else {
                    None
                };
                let adopted = transfer_file_provenance(
                    project_root_canonical,
                    owner_key,
                    dst_pkg,
                    manifest_path,
                    dst_path,
                    dst_src.as_deref(),
                    prev,
                    tx,
                    obsolete_backups,
                )?;
                if let Some(sf) = other_packages
                    .get_mut(dst_pkg)
                    .and_then(|r| r.files.get_mut(dst_path))
                {
                    sf.action = adopted.action;
                    sf.backup_path = adopted.backup_path;
                    sf.backup_digest = adopted.backup_digest;
                    sf.backup_mode = adopted.backup_mode;
                }
            } else {
                let mut retired = prev.clone();
                retire_validated_backup(
                    project_root_canonical,
                    owner_key,
                    manifest_path,
                    &mut retired,
                    obsolete_backups,
                )?;
            }
        }
    }
    Ok(())
}

/// Validates that `.lpm` and `.lpm/added-source-backups` are real non-symlink
/// directories when present, failing closed on symlinks/junctions or
/// non-directories.
fn ensure_real_backup_directory(
    project_root_canonical: &Path,
) -> Result<Option<PathBuf>, LpmError> {
    let lpm_dir = project_root_canonical.join(".lpm");
    match std::fs::symlink_metadata(&lpm_dir) {
        Ok(meta) => {
            if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
                return Err(LpmError::SourcePackage(format!(
                    "refusing to access non-directory .lpm path '{}'",
                    lpm_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(LpmError::Io(err)),
    }
    let backup_dir = lpm_dir.join("added-source-backups");
    match std::fs::symlink_metadata(&backup_dir) {
        Ok(meta) => {
            if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
                return Err(LpmError::SourcePackage(format!(
                    "refusing to access non-directory source backup directory '{}'",
                    backup_dir.display()
                )));
            }
            Ok(Some(backup_dir))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(LpmError::Io(err)),
    }
}

/// Validates `file`'s full overwrite provenance (mode, path, digest, and local
/// backup integrity) before downgrading `file` to `Create` and scheduling its
/// backup for removal.
fn retire_validated_backup(
    project_root_canonical: &Path,
    owner_key: &str,
    manifest_path: &Path,
    file: &mut AddedSourceFile,
    obsolete_backups: &mut Vec<PathBuf>,
) -> Result<(), LpmError> {
    let (_, validated_rel, _, _) =
        validate_previous_file_provenance(project_root_canonical, owner_key, manifest_path, file)?;
    if let Some(rel) = validated_rel {
        obsolete_backups.push(project_root_canonical.join(rel));
    }
    file.action = Some(AddedSourceFileAction::Create);
    file.backup_path = None;
    file.backup_digest = None;
    file.backup_mode = None;
    Ok(())
}

/// Backfills deterministic monotonic `layer` numbers (`1..`) on any active
/// records lacking `layer` for physical files touched by the current shadcn
/// graph (or mixed native/shadcn updates), leaving untouched native packages
/// without `layer` so their schema version stays unchanged.
pub(crate) fn backfill_layers_for_touched_files(
    project_root_canonical: &Path,
    touched_ids: &HashSet<String>,
    other_packages: &mut std::collections::BTreeMap<String, AddedSourceRecord>,
    previous_keys: &[&str],
    previous_records: &mut [Option<AddedSourceRecord>],
) -> Result<(), LpmError> {
    #[derive(Clone, Eq, PartialEq)]
    enum EntryRef {
        Out(String, PathBuf),
        Prev(usize, PathBuf),
    }

    let mut by_id: HashMap<String, Vec<EntryRef>> = HashMap::new();
    for (pkg, rec) in other_packages.iter() {
        for (path, file) in &rec.files {
            if file.action.is_none() {
                continue;
            }
            let id = portable_manifest_identity(path);
            if touched_ids.contains(&id) {
                by_id
                    .entry(id)
                    .or_default()
                    .push(EntryRef::Out(pkg.clone(), path.clone()));
            }
        }
    }
    for (idx, prev) in previous_records.iter().enumerate() {
        let Some(rec) = prev.as_ref() else {
            continue;
        };
        for (path, file) in &rec.files {
            if file.action.is_none() {
                continue;
            }
            let id = portable_manifest_identity(path);
            if touched_ids.contains(&id) {
                by_id
                    .entry(id)
                    .or_default()
                    .push(EntryRef::Prev(idx, path.clone()));
            }
        }
    }

    fn get_path(r: &EntryRef) -> &Path {
        match r {
            EntryRef::Out(_, p) | EntryRef::Prev(_, p) => p.as_path(),
        }
    }
    fn get_file<'a>(
        r: &EntryRef,
        other: &'a std::collections::BTreeMap<String, AddedSourceRecord>,
        prev: &'a [Option<AddedSourceRecord>],
    ) -> &'a AddedSourceFile {
        match r {
            EntryRef::Out(pkg, p) => &other[pkg].files[p],
            EntryRef::Prev(idx, p) => &prev[*idx].as_ref().expect("prev exists").files[p],
        }
    }
    let sort_key = |r: &EntryRef| -> (String, PathBuf) {
        match r {
            EntryRef::Out(pkg, p) => (pkg.clone(), p.clone()),
            EntryRef::Prev(idx, p) => (
                previous_keys
                    .get(*idx)
                    .copied()
                    .unwrap_or_default()
                    .to_string(),
                p.clone(),
            ),
        }
    };

    for (_id, entries) in by_id {
        // Partition entries sharing a folded identity into actual physical-file
        // equivalence classes so distinct files on case-sensitive filesystems
        // are layered independently.
        let mut groups: Vec<Vec<EntryRef>> = Vec::new();
        for entry in entries {
            let entry_path = get_path(&entry);
            let mut placed = false;
            for group in &mut groups {
                let rep_path = get_path(&group[0]);
                if same_physical_manifest_file(project_root_canonical, rep_path, entry_path)? {
                    group.push(entry.clone());
                    placed = true;
                    break;
                }
            }
            if !placed {
                groups.push(vec![entry]);
            }
        }

        for mut group in groups {
            let needs_backfill = group.iter().any(|r| {
                get_file(r, other_packages, previous_records)
                    .layer
                    .is_none()
            });
            if !needs_backfill {
                continue;
            }
            group.sort_by_key(sort_key);

            let disk_digest: Option<String> = {
                let rep_path = get_path(&group[0]);
                match crate::added_sources_state::resolve_tracked_manifest_path_from_root(
                    project_root_canonical,
                    rep_path,
                ) {
                    Ok(abs) => match std::fs::symlink_metadata(&abs) {
                        Ok(meta)
                            if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() =>
                        {
                            crate::added_sources_state::digest_file(&abs).ok()
                        }
                        _ => None,
                    },
                    Err(_) => None,
                }
            };

            fn is_native_entry(
                r: &EntryRef,
                other: &std::collections::BTreeMap<String, AddedSourceRecord>,
                prev: &[Option<AddedSourceRecord>],
            ) -> bool {
                match r {
                    EntryRef::Out(pkg, _) => other[pkg].source.is_none(),
                    EntryRef::Prev(idx, _) => {
                        prev[*idx].as_ref().expect("prev exists").source.is_none()
                    }
                }
            }

            #[derive(Clone)]
            struct LayerUnit {
                existing_layer: Option<u64>,
                entries: Vec<EntryRef>,
                installed_digest: Option<String>,
                backup_digest: Option<String>,
                all_native: bool,
                has_non_default_backup_mode: bool,
                sort_key: (String, PathBuf),
            }

            let is_non_default_backup_mode =
                |mode: Option<u32>| mode.is_some_and(|m| (m & 0o7777) != 0o644);

            let mut layered_by_num: std::collections::BTreeMap<u64, Vec<EntryRef>> =
                std::collections::BTreeMap::new();
            let mut unlayered_overwrites: Vec<EntryRef> = Vec::new();
            let mut unlayered_creates: Vec<EntryRef> = Vec::new();
            for r in group {
                let f = get_file(&r, other_packages, previous_records);
                if let Some(l) = f.layer {
                    layered_by_num.entry(l).or_default().push(r);
                } else if f.action == Some(AddedSourceFileAction::Overwrite) {
                    unlayered_overwrites.push(r);
                } else {
                    unlayered_creates.push(r);
                }
            }

            let mut units: Vec<LayerUnit> = Vec::new();
            for (l, entries) in layered_by_num {
                let ow = entries.iter().find(|r| {
                    get_file(r, other_packages, previous_records).action
                        == Some(AddedSourceFileAction::Overwrite)
                });
                let rep = ow.unwrap_or(&entries[0]);
                let rep_f = get_file(rep, other_packages, previous_records);
                let min_key = entries.iter().map(sort_key).min().expect("non-empty unit");
                let all_native = entries
                    .iter()
                    .all(|r| is_native_entry(r, other_packages, previous_records));
                let has_non_default_backup_mode = entries.iter().any(|r| {
                    is_non_default_backup_mode(
                        get_file(r, other_packages, previous_records).backup_mode,
                    )
                });
                units.push(LayerUnit {
                    existing_layer: Some(l),
                    installed_digest: rep_f.installed_digest.clone(),
                    backup_digest: ow.and_then(|r| {
                        get_file(r, other_packages, previous_records)
                            .backup_digest
                            .clone()
                    }),
                    all_native,
                    has_non_default_backup_mode,
                    sort_key: min_key,
                    entries,
                });
            }
            for r in unlayered_overwrites {
                let f = get_file(&r, other_packages, previous_records);
                let sk = sort_key(&r);
                let native = is_native_entry(&r, other_packages, previous_records);
                units.push(LayerUnit {
                    existing_layer: None,
                    installed_digest: f.installed_digest.clone(),
                    backup_digest: f.backup_digest.clone(),
                    all_native: native,
                    has_non_default_backup_mode: is_non_default_backup_mode(f.backup_mode),
                    sort_key: sk,
                    entries: vec![r],
                });
            }
            // Hold all unlayered `Create` records out during overwrite+pinned
            // ordering and place them in O(N) against the actual ordered
            // sequence via `place_unlayered_creates`.
            struct UnlayeredCreateEntry {
                entry: EntryRef,
                installed_digest: Option<String>,
                is_native: bool,
                sort_key: (String, PathBuf),
            }
            let mut unlayered_create_entries: Vec<UnlayeredCreateEntry> = unlayered_creates
                .into_iter()
                .map(|r| {
                    let f = get_file(&r, other_packages, previous_records);
                    let installed_digest = f.installed_digest.clone();
                    let is_native = is_native_entry(&r, other_packages, previous_records);
                    let sk = sort_key(&r);
                    UnlayeredCreateEntry {
                        entry: r,
                        installed_digest,
                        is_native,
                        sort_key: sk,
                    }
                })
                .collect();
            unlayered_create_entries.sort_by(|a, b| {
                (u8::from(!a.is_native), &a.sort_key).cmp(&(u8::from(!b.is_native), &b.sort_key))
            });
            let unlayered_create_digests: HashSet<String> = unlayered_create_entries
                .iter()
                .filter_map(|ce| ce.installed_digest.clone())
                .collect();
            let native_create_digests: HashSet<String> = unlayered_create_entries
                .iter()
                .filter(|ce| ce.is_native)
                .filter_map(|ce| ce.installed_digest.clone())
                .collect();

            // Separate unlayered self-same `Overwrite(D -> D)` units out in
            // O(N log N) before Eulerian trail decomposition so dense
            // same-digest stacks never bloat the graph, then splice them back
            // at digest `D` in O(N).
            let mut self_loops_by_digest: std::collections::BTreeMap<String, Vec<LayerUnit>> =
                std::collections::BTreeMap::new();
            let mut core_units: Vec<LayerUnit> = Vec::with_capacity(units.len());
            for u in units {
                if u.existing_layer.is_none()
                    && u.backup_digest.is_some()
                    && u.backup_digest == u.installed_digest
                    && let Some(d) = u.installed_digest.clone()
                {
                    self_loops_by_digest.entry(d).or_default().push(u);
                } else {
                    core_units.push(u);
                }
            }
            for loops in self_loops_by_digest.values_mut() {
                loops.sort_by(|a, b| {
                    (u8::from(!a.has_non_default_backup_mode), &a.sort_key)
                        .cmp(&(u8::from(!b.has_non_default_backup_mode), &b.sort_key))
                });
            }
            let non_default_loop_digests: HashSet<String> = self_loops_by_digest
                .iter()
                .filter(|(_, loops)| loops.first().is_some_and(|u| u.has_non_default_backup_mode))
                .map(|(d, _)| d.clone())
                .collect();

            // Decompose a set of unlayered units into minimum-gap directed
            // trails (Hierholzer's algorithm via SUPER-vertex Eulerization) in
            // O(N log N), placing any trail ending at `target_digest` last.
            #[expect(
                clippy::too_many_arguments,
                reason = "graph decomposition passes edge slices, vertex maps, and start/end hints"
            )]
            fn decompose_trails_inner(
                edge_indices: &[usize],
                units: &[LayerUnit],
                from_v: &[usize],
                to_v: &[usize],
                absent_vid: Option<usize>,
                create_start_vids: &HashSet<usize>,
                preferred_start: Option<usize>,
                start_is_create: bool,
                preferred_end: Option<usize>,
                allow_split_at_pref: bool,
                reach_hints: Option<(&[bool], &[bool])>,
            ) -> Vec<usize> {
                if edge_indices.is_empty() {
                    return Vec::new();
                }
                let mut touched_adj: HashMap<usize, Vec<usize>> = HashMap::new();
                for &e in edge_indices {
                    touched_adj.entry(from_v[e]).or_default().push(e);
                    if to_v[e] != from_v[e] {
                        touched_adj.entry(to_v[e]).or_default().push(e);
                    }
                }
                let mut visited_v: HashSet<usize> = HashSet::with_capacity(touched_adj.len());
                let mut dead_comps: Vec<Vec<usize>> = Vec::new();
                let mut live_comp: Option<Vec<usize>> = None;
                for &e in edge_indices {
                    let start_v = from_v[e];
                    if !visited_v.insert(start_v) {
                        continue;
                    }
                    let mut q = std::collections::VecDeque::new();
                    q.push_back(start_v);
                    let mut comp_edges: Vec<usize> = Vec::new();
                    let mut seen_e: HashSet<usize> = HashSet::new();
                    while let Some(v) = q.pop_front() {
                        if let Some(inc) = touched_adj.get(&v) {
                            for &ei in inc {
                                if seen_e.insert(ei) {
                                    comp_edges.push(ei);
                                }
                                let u1 = from_v[ei];
                                let u2 = to_v[ei];
                                if visited_v.insert(u1) {
                                    q.push_back(u1);
                                }
                                if visited_v.insert(u2) {
                                    q.push_back(u2);
                                }
                            }
                        }
                    }
                    let is_live =
                        preferred_end.is_some_and(|pv| comp_edges.iter().any(|&ei| to_v[ei] == pv));
                    if is_live && live_comp.is_none() {
                        live_comp = Some(comp_edges);
                    } else {
                        dead_comps.push(comp_edges);
                    }
                }
                dead_comps.sort_by(|a, b| {
                    let ka = a
                        .iter()
                        .map(|&ei| {
                            (
                                u8::from(units[ei].backup_digest.is_some()),
                                u8::from(!units[ei].has_non_default_backup_mode),
                                &units[ei].sort_key,
                            )
                        })
                        .min();
                    let kb = b
                        .iter()
                        .map(|&ei| {
                            (
                                u8::from(units[ei].backup_digest.is_some()),
                                u8::from(!units[ei].has_non_default_backup_mode),
                                &units[ei].sort_key,
                            )
                        })
                        .min();
                    ka.cmp(&kb)
                });

                let mut result: Vec<usize> = Vec::with_capacity(edge_indices.len());
                let ordered_comps = dead_comps
                    .into_iter()
                    .map(|c| (c, None))
                    .chain(live_comp.into_iter().map(|c| (c, preferred_end)));
                for (comp_edges, comp_pref_end) in ordered_comps {
                    let mut global_to_local: HashMap<usize, usize> = HashMap::new();
                    let mut local_to_global: Vec<usize> = Vec::new();
                    for &ei in &comp_edges {
                        for gv in [from_v[ei], to_v[ei]] {
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                global_to_local.entry(gv)
                            {
                                let lv = local_to_global.len();
                                e.insert(lv);
                                local_to_global.push(gv);
                            }
                        }
                    }
                    let k = local_to_global.len();
                    let mut in_deg = vec![0usize; k];
                    let mut out_deg = vec![0usize; k];
                    for &ei in &comp_edges {
                        out_deg[global_to_local[&from_v[ei]]] += 1;
                        in_deg[global_to_local[&to_v[ei]]] += 1;
                    }
                    let has_imbalance = (0..k).any(|lv| in_deg[lv] != out_deg[lv]);
                    if !has_imbalance {
                        let start_lv = preferred_start
                            .and_then(|sv| global_to_local.get(&sv).copied())
                            .or_else(|| {
                                comp_pref_end.and_then(|pv| global_to_local.get(&pv).copied())
                            })
                            .unwrap_or_else(|| {
                                let best_e = comp_edges
                                    .iter()
                                    .copied()
                                    .min_by(|&a, &b| {
                                        (
                                            u8::from(units[a].backup_digest.is_some()),
                                            u8::from(!create_start_vids.contains(&from_v[a])),
                                            u8::from(!units[a].has_non_default_backup_mode),
                                            &units[a].sort_key,
                                        )
                                            .cmp(&(
                                                u8::from(units[b].backup_digest.is_some()),
                                                u8::from(!create_start_vids.contains(&from_v[b])),
                                                u8::from(!units[b].has_non_default_backup_mode),
                                                &units[b].sort_key,
                                            ))
                                    })
                                    .expect("non-empty component");
                                global_to_local[&from_v[best_e]]
                            });
                        let mut adj: Vec<Vec<(usize, usize)>> = vec![Vec::new(); k];
                        for &ei in &comp_edges {
                            adj[global_to_local[&from_v[ei]]]
                                .push((global_to_local[&to_v[ei]], ei));
                        }
                        for bucket in &mut adj {
                            bucket.sort_by(|&(_, a), &(_, b)| {
                                (
                                    u8::from(units[b].backup_digest.is_some()),
                                    u8::from(!units[b].has_non_default_backup_mode),
                                    &units[b].sort_key,
                                )
                                    .cmp(&(
                                        u8::from(units[a].backup_digest.is_some()),
                                        u8::from(!units[a].has_non_default_backup_mode),
                                        &units[a].sort_key,
                                    ))
                            });
                        }
                        let mut stack: Vec<(usize, Option<usize>)> = vec![(start_lv, None)];
                        let mut circuit: Vec<usize> = Vec::with_capacity(comp_edges.len());
                        while let Some(&(v, _)) = stack.last() {
                            if let Some((next_v, ei)) = adj[v].pop() {
                                stack.push((next_v, Some(ei)));
                            } else {
                                let (_, edge_in) = stack.pop().expect("non-empty stack");
                                if let Some(ei) = edge_in {
                                    circuit.push(ei);
                                }
                            }
                        }
                        circuit.reverse();
                        result.extend(circuit);
                    } else {
                        let super_lv = k;
                        let mut adj: Vec<Vec<(usize, Option<usize>)>> = vec![Vec::new(); k + 1];
                        let mut real_out: Vec<Vec<(usize, usize)>> = vec![Vec::new(); k];
                        for &ei in &comp_edges {
                            real_out[global_to_local[&from_v[ei]]]
                                .push((global_to_local[&to_v[ei]], ei));
                        }
                        let mut super_starts: Vec<(usize, usize)> = Vec::new();
                        for lv in 0..k {
                            if in_deg[lv] > out_deg[lv] {
                                for _ in 0..(in_deg[lv] - out_deg[lv]) {
                                    adj[lv].push((super_lv, None));
                                }
                            } else if out_deg[lv] > in_deg[lv] {
                                super_starts.push((lv, out_deg[lv] - in_deg[lv]));
                            }
                            let edge_tier = |ei: usize| -> u8 {
                                let Some((can_reach_t, can_reach_d)) = reach_hints else {
                                    return 0;
                                };
                                let v = to_v[ei];
                                if !can_reach_t[v] {
                                    0
                                } else if can_reach_d[v] {
                                    1
                                } else {
                                    2
                                }
                            };
                            real_out[lv].sort_by(|&(_, a), &(_, b)| {
                                let direct_pref_create = |ei: usize| {
                                    u8::from(
                                        units[ei].backup_digest.is_none()
                                            && comp_pref_end == Some(to_v[ei]),
                                    )
                                };
                                (
                                    direct_pref_create(b),
                                    edge_tier(b),
                                    u8::from(units[b].backup_digest.is_some()),
                                    u8::from(!units[b].has_non_default_backup_mode),
                                    &units[b].sort_key,
                                )
                                    .cmp(&(
                                        direct_pref_create(a),
                                        edge_tier(a),
                                        u8::from(units[a].backup_digest.is_some()),
                                        u8::from(!units[a].has_non_default_backup_mode),
                                        &units[a].sort_key,
                                    ))
                            });
                            for &(to_lv, ei) in &real_out[lv] {
                                adj[lv].push((to_lv, Some(ei)));
                            }
                        }
                        let absent_lv = absent_vid.and_then(|av| global_to_local.get(&av).copied());
                        let pinned_create_lv = if start_is_create {
                            preferred_start.and_then(|sv| global_to_local.get(&sv).copied())
                        } else {
                            None
                        };
                        let mut dist_from_create = vec![usize::MAX; k];
                        let local_create_seeds: Vec<usize> = local_to_global
                            .iter()
                            .enumerate()
                            .filter_map(|(lv, gv)| create_start_vids.contains(gv).then_some(lv))
                            .collect();
                        if absent_lv.is_some()
                            || pinned_create_lv.is_some()
                            || !local_create_seeds.is_empty()
                        {
                            let mut cq = std::collections::VecDeque::new();
                            for seed in [absent_lv, pinned_create_lv]
                                .into_iter()
                                .flatten()
                                .chain(local_create_seeds)
                            {
                                if dist_from_create[seed] == usize::MAX {
                                    dist_from_create[seed] = 0;
                                    cq.push_back(seed);
                                }
                            }
                            while let Some(v) = cq.pop_front() {
                                let nd = dist_from_create[v] + 1;
                                for &(to_lv, _) in &real_out[v] {
                                    if dist_from_create[to_lv] == usize::MAX {
                                        dist_from_create[to_lv] = nd;
                                        cq.push_back(to_lv);
                                    }
                                }
                            }
                        }
                        super_starts.sort_by(|&(la, _), &(lb, _)| {
                            let ka = (
                                u8::from(
                                    preferred_start.is_some_and(|ps| local_to_global[la] != ps),
                                ),
                                dist_from_create[la],
                                real_out[la].last().map(|&(_, ei)| &units[ei].sort_key),
                            );
                            let kb = (
                                u8::from(
                                    preferred_start.is_some_and(|ps| local_to_global[lb] != ps),
                                ),
                                dist_from_create[lb],
                                real_out[lb].last().map(|&(_, ei)| &units[ei].sort_key),
                            );
                            kb.cmp(&ka)
                        });
                        for (lv, count) in super_starts {
                            for _ in 0..count {
                                adj[super_lv].push((lv, None));
                            }
                        }
                        let mut stack: Vec<(usize, Option<Option<usize>>)> = vec![(super_lv, None)];
                        let mut circuit: Vec<Option<usize>> =
                            Vec::with_capacity(comp_edges.len() + k);
                        while let Some(&(v, _)) = stack.last() {
                            if let Some((next_v, e_opt)) = adj[v].pop() {
                                stack.push((next_v, Some(e_opt)));
                            } else {
                                let (_, edge_in) = stack.pop().expect("non-empty stack");
                                if let Some(e_opt) = edge_in {
                                    circuit.push(e_opt);
                                }
                            }
                        }
                        circuit.reverse();
                        let mut trails: Vec<Vec<usize>> = Vec::new();
                        let mut cur_trail: Vec<usize> = Vec::new();
                        for e_opt in circuit {
                            if let Some(ei) = e_opt {
                                cur_trail.push(ei);
                            } else if !cur_trail.is_empty() {
                                trails.push(std::mem::take(&mut cur_trail));
                            }
                        }
                        if !cur_trail.is_empty() {
                            trails.push(cur_trail);
                        }
                        let trail_key = |t: &[usize]| {
                            let first = t[0];
                            let first_tier: u8 = match reach_hints {
                                Some((can_reach_t, can_reach_d)) => {
                                    let v = to_v[first];
                                    if !can_reach_t[v] {
                                        0
                                    } else if can_reach_d[v] {
                                        1
                                    } else {
                                        2
                                    }
                                }
                                None => 0,
                            };
                            (
                                u8::from(preferred_start.is_some_and(|ps| from_v[first] != ps)),
                                dist_from_create[global_to_local[&from_v[first]]],
                                first_tier,
                                u8::from(units[first].backup_digest.is_some()),
                                u8::from(!units[first].has_non_default_backup_mode),
                                &units[first].sort_key,
                            )
                        };
                        if let Some(pref_v) = comp_pref_end {
                            let mut other_trails: Vec<Vec<usize>> = Vec::new();
                            let mut ending_at_pref: Vec<Vec<usize>> = Vec::new();
                            for t in trails {
                                if to_v[*t.last().expect("non-empty trail")] == pref_v {
                                    ending_at_pref.push(t);
                                } else {
                                    other_trails.push(t);
                                }
                            }
                            if !ending_at_pref.is_empty() {
                                other_trails.sort_by(|a, b| trail_key(a).cmp(&trail_key(b)));
                                ending_at_pref.sort_by(|a, b| trail_key(a).cmp(&trail_key(b)));
                                for t in other_trails {
                                    result.extend(t);
                                }
                                for t in ending_at_pref {
                                    result.extend(t);
                                }
                            } else if allow_split_at_pref {
                                let best_split = other_trails
                                    .iter()
                                    .enumerate()
                                    .filter_map(|(ti, t)| {
                                        t.iter().rposition(|&ei| to_v[ei] == pref_v).map(|pos| {
                                            let first_reach = t
                                                .iter()
                                                .position(|&ei| to_v[ei] == pref_v)
                                                .unwrap_or(pos);
                                            (ti, pos, first_reach < pos)
                                        })
                                    })
                                    .max_by(|&(tia, posa, keep_a), &(tib, posb, keep_b)| {
                                        let not_create_a = u8::from(
                                            units[other_trails[tia][0]].backup_digest.is_some(),
                                        );
                                        let not_create_b = u8::from(
                                            units[other_trails[tib][0]].backup_digest.is_some(),
                                        );
                                        (
                                            u8::from(keep_a),
                                            not_create_a,
                                            posa,
                                            std::cmp::Reverse(trail_key(&other_trails[tia])),
                                        )
                                            .cmp(&(
                                                u8::from(keep_b),
                                                not_create_b,
                                                posb,
                                                std::cmp::Reverse(trail_key(&other_trails[tib])),
                                            ))
                                    });
                                if let Some((ti, split_pos, _)) = best_split {
                                    let chosen = other_trails.remove(ti);
                                    let (prefix, suffix) = chosen.split_at(split_pos + 1);
                                    other_trails.sort_by(|a, b| trail_key(a).cmp(&trail_key(b)));
                                    for t in other_trails {
                                        result.extend(t);
                                    }
                                    if let Some(first_reach) =
                                        prefix.iter().position(|&ei| to_v[ei] == pref_v)
                                        && first_reach + 1 < prefix.len()
                                    {
                                        result.extend_from_slice(&prefix[..=first_reach]);
                                        result.extend_from_slice(suffix);
                                        result.extend_from_slice(&prefix[first_reach + 1..]);
                                    } else {
                                        result.extend_from_slice(suffix);
                                        result.extend_from_slice(prefix);
                                    }
                                } else {
                                    other_trails.sort_by(|a, b| trail_key(a).cmp(&trail_key(b)));
                                    for t in other_trails {
                                        result.extend(t);
                                    }
                                }
                            } else {
                                other_trails.sort_by(|a, b| trail_key(a).cmp(&trail_key(b)));
                                for t in other_trails {
                                    result.extend(t);
                                }
                            }
                        } else {
                            trails.sort_by(|a, b| trail_key(a).cmp(&trail_key(b)));
                            for t in trails {
                                result.extend(t);
                            }
                        }
                    }
                }
                result
            }

            fn order_unlayered_units(
                mut slot_units: Vec<LayerUnit>,
                start_digest: Option<&str>,
                start_is_create: bool,
                target_digest: Option<&str>,
                create_start_digests: &HashSet<String>,
                non_default_loop_digests: &HashSet<String>,
            ) -> Vec<LayerUnit> {
                if slot_units.len() <= 1 {
                    return slot_units;
                }
                let mut vertex_ids: HashMap<Option<&str>, usize> = HashMap::new();
                let mut from_v: Vec<usize> = Vec::with_capacity(slot_units.len());
                let mut to_v: Vec<usize> = Vec::with_capacity(slot_units.len());
                for u in &slot_units {
                    let next_from = vertex_ids.len();
                    let fv = *vertex_ids
                        .entry(u.backup_digest.as_deref())
                        .or_insert(next_from);
                    let next_to = vertex_ids.len();
                    let tv = *vertex_ids
                        .entry(u.installed_digest.as_deref())
                        .or_insert(next_to);
                    from_v.push(fv);
                    to_v.push(tv);
                }
                let num_v = vertex_ids.len();
                let absent_vid = vertex_ids.get(&None).copied();
                let start_vid = start_digest.and_then(|d| vertex_ids.get(&Some(d)).copied());
                let target_vid = target_digest.and_then(|d| vertex_ids.get(&Some(d)).copied());
                let create_start_vids: HashSet<usize> =
                    if vertex_ids.len() <= create_start_digests.len() {
                        vertex_ids
                            .iter()
                            .filter_map(|(k, &vid)| {
                                k.filter(|d| create_start_digests.contains(*d)).map(|_| vid)
                            })
                            .collect()
                    } else {
                        create_start_digests
                            .iter()
                            .filter_map(|d| vertex_ids.get(&Some(d.as_str())).copied())
                            .collect()
                    };

                let mut in_deg = vec![0usize; num_v];
                let mut out_deg = vec![0usize; num_v];
                for i in 0..slot_units.len() {
                    out_deg[from_v[i]] += 1;
                    in_deg[to_v[i]] += 1;
                }

                let order: Vec<usize> = if let Some(tv) = target_vid
                    && in_deg[tv] > 0
                {
                    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); num_v];
                    for i in 0..slot_units.len() {
                        rev_adj[to_v[i]].push(from_v[i]);
                    }
                    let mut can_reach = vec![false; num_v];
                    let mut q = std::collections::VecDeque::new();
                    can_reach[tv] = true;
                    q.push_back(tv);
                    while let Some(v) = q.pop_front() {
                        for &p in &rev_adj[v] {
                            if !can_reach[p] {
                                can_reach[p] = true;
                                q.push_back(p);
                            }
                        }
                    }
                    let live_has_non_default = (0..slot_units.len()).any(|i| {
                        can_reach[to_v[i]]
                            && (slot_units[i].has_non_default_backup_mode
                                || slot_units[i]
                                    .backup_digest
                                    .as_deref()
                                    .is_some_and(|bd| non_default_loop_digests.contains(bd)))
                    });
                    let target_on_cycle =
                        (0..slot_units.len()).any(|i| from_v[i] == tv && can_reach[to_v[i]]);
                    let tv_is_unreached_create = !live_has_non_default
                        && create_start_vids.contains(&tv)
                        && start_vid.is_none_or(|sv| sv == tv || !can_reach[sv])
                        && !create_start_vids
                            .iter()
                            .any(|&cv| cv != tv && can_reach[cv]);
                    // Partition dead branches before the live subgraph whenever
                    // `tv` is a terminal sink (`out_deg == 0`), sits on a
                    // directed cycle, or is also produced by an unlayered
                    // `Create` not already reached from another `Create` (so an
                    // earlier `Create(tv) -> tv -> ...` branch separates
                    // cleanly from a later `... -> tv` live branch).
                    if out_deg[tv] == 0 || target_on_cycle || tv_is_unreached_create {
                        let mut fwd_adj: Vec<Vec<usize>> = vec![Vec::new(); num_v];
                        for i in 0..slot_units.len() {
                            fwd_adj[from_v[i]].push(to_v[i]);
                        }
                        let mut reached_from_live_create = vec![false; num_v];
                        let mut cq = std::collections::VecDeque::new();
                        if start_is_create
                            && let Some(sv) = start_vid
                            && can_reach[sv]
                        {
                            reached_from_live_create[sv] = true;
                            cq.push_back(sv);
                        }
                        for &cv in &create_start_vids {
                            if cv != tv && can_reach[cv] && !reached_from_live_create[cv] {
                                reached_from_live_create[cv] = true;
                                cq.push_back(cv);
                            }
                        }
                        for i in 0..slot_units.len() {
                            if can_reach[to_v[i]] {
                                if slot_units[i].backup_digest.is_none() {
                                    let v = to_v[i];
                                    if !reached_from_live_create[v] {
                                        reached_from_live_create[v] = true;
                                        cq.push_back(v);
                                    }
                                }
                                if slot_units[i].has_non_default_backup_mode
                                    || slot_units[i]
                                        .backup_digest
                                        .as_deref()
                                        .is_some_and(|bd| non_default_loop_digests.contains(bd))
                                {
                                    let v = from_v[i];
                                    if !reached_from_live_create[v] {
                                        reached_from_live_create[v] = true;
                                        cq.push_back(v);
                                    }
                                }
                            }
                        }
                        while let Some(v) = cq.pop_front() {
                            for &next_v in &fwd_adj[v] {
                                if !reached_from_live_create[next_v] {
                                    reached_from_live_create[next_v] = true;
                                    cq.push_back(next_v);
                                }
                            }
                        }
                        let mut dead_edges: Vec<usize> = Vec::new();
                        let mut live_edges: Vec<usize> = Vec::new();
                        for i in 0..slot_units.len() {
                            if can_reach[to_v[i]] || reached_from_live_create[from_v[i]] {
                                live_edges.push(i);
                            } else {
                                dead_edges.push(i);
                            }
                        }
                        let mut live_rev_adj: Vec<Vec<usize>> = vec![Vec::new(); num_v];
                        let mut can_reach_dead = vec![false; num_v];
                        let mut dq = std::collections::VecDeque::new();
                        for &i in &live_edges {
                            live_rev_adj[to_v[i]].push(from_v[i]);
                            if !can_reach[to_v[i]] && !can_reach_dead[to_v[i]] {
                                can_reach_dead[to_v[i]] = true;
                                dq.push_back(to_v[i]);
                            }
                        }
                        while let Some(v) = dq.pop_front() {
                            for &p in &live_rev_adj[v] {
                                if !can_reach_dead[p] {
                                    can_reach_dead[p] = true;
                                    dq.push_back(p);
                                }
                            }
                        }
                        let mut combined = decompose_trails_inner(
                            &dead_edges,
                            &slot_units,
                            &from_v,
                            &to_v,
                            absent_vid,
                            &create_start_vids,
                            None,
                            false,
                            None,
                            false,
                            None,
                        );
                        combined.extend(decompose_trails_inner(
                            &live_edges,
                            &slot_units,
                            &from_v,
                            &to_v,
                            absent_vid,
                            &create_start_vids,
                            start_vid,
                            start_is_create,
                            Some(tv),
                            !live_has_non_default
                                && out_deg[tv] >= in_deg[tv]
                                && (target_on_cycle || tv_is_unreached_create),
                            Some((&can_reach, &can_reach_dead)),
                        ));
                        combined
                    } else {
                        let all_edges: Vec<usize> = (0..slot_units.len()).collect();
                        decompose_trails_inner(
                            &all_edges,
                            &slot_units,
                            &from_v,
                            &to_v,
                            absent_vid,
                            &create_start_vids,
                            start_vid,
                            start_is_create,
                            Some(tv),
                            false,
                            None,
                        )
                    }
                } else {
                    let all_edges: Vec<usize> = (0..slot_units.len()).collect();
                    decompose_trails_inner(
                        &all_edges,
                        &slot_units,
                        &from_v,
                        &to_v,
                        absent_vid,
                        &create_start_vids,
                        start_vid,
                        start_is_create,
                        None,
                        false,
                        None,
                    )
                };

                let mut slots: Vec<Option<LayerUnit>> = slot_units.drain(..).map(Some).collect();
                order
                    .into_iter()
                    .map(|idx| slots[idx].take().expect("each unit emitted once"))
                    .collect()
            }

            let splice_self_loops = |ordered_core: Vec<LayerUnit>,
                                     loops_map: &std::collections::BTreeMap<
                String,
                Vec<LayerUnit>,
            >,
                                     reserve_bottom_for_create: bool|
             -> Vec<LayerUnit> {
                if loops_map.is_empty() {
                    return ordered_core;
                }
                let core_len = ordered_core.len();
                let mut first_producer: HashMap<String, usize> = HashMap::new();
                let mut last_producer: HashMap<String, usize> = HashMap::new();
                let mut first_consumer: HashMap<String, usize> = HashMap::new();
                let mut pinned_positions: Vec<(usize, u64)> = Vec::new();
                for (idx, u) in ordered_core.iter().enumerate() {
                    if let Some(ref id) = u.installed_digest {
                        first_producer.entry(id.clone()).or_insert(idx);
                        last_producer.insert(id.clone(), idx);
                    }
                    if let Some(ref bd) = u.backup_digest {
                        first_consumer.entry(bd.clone()).or_insert(idx);
                    }
                    if let Some(l) = u.existing_layer {
                        pinned_positions.push((idx, l));
                    }
                }
                // Compute exact free slot capacity for each region before a
                // pinned layer so self-loops never wedge between consecutive
                // pinned layers or overflow a gap and displace pinned layers.
                let mut region_free: Vec<usize> = Vec::with_capacity(pinned_positions.len());
                let mut prev_p_idx: Option<usize> = None;
                let mut prev_p_layer: u64 = 0;
                for &(p_idx, p_layer) in &pinned_positions {
                    let units_between = match prev_p_idx {
                        Some(pi) => p_idx.saturating_sub(pi + 1),
                        None => p_idx,
                    };
                    let avail = p_layer
                        .saturating_sub(prev_p_layer.saturating_add(1))
                        .saturating_sub(units_between as u64);
                    region_free.push(usize::try_from(avail).unwrap_or(usize::MAX));
                    prev_p_idx = Some(p_idx);
                    prev_p_layer = p_layer;
                }
                let region_of = |idx: usize| -> Option<usize> {
                    let pos = pinned_positions.partition_point(|&(p_idx, _)| p_idx < idx);
                    (pos < pinned_positions.len()).then_some(pos)
                };
                if reserve_bottom_for_create {
                    if !region_free.is_empty()
                        && region_free[0] > 0
                        && ordered_core.first().is_some_and(|u| {
                            !u.has_non_default_backup_mode
                                && u.backup_digest
                                    .as_deref()
                                    .is_some_and(|bd| unlayered_create_digests.contains(bd))
                        })
                    {
                        region_free[0] -= 1;
                    }
                    // Reserve 1 free slot for each interior broken link whose
                    // backup digest is supplied by an unlayered `Create` so
                    // self-loops do not steal its gap capacity.
                    for idx in 1..core_len {
                        if let Some(bd) = ordered_core[idx].backup_digest.as_deref()
                            && ordered_core[idx - 1].installed_digest.as_deref() != Some(bd)
                            && unlayered_create_digests.contains(bd)
                            && let Some(reg) = region_of(idx)
                            && region_free[reg] > 0
                        {
                            region_free[reg] -= 1;
                        }
                    }
                }
                let mut broken_consumers_by_digest: HashMap<&str, Vec<usize>> = HashMap::new();
                for idx in 1..core_len {
                    if let Some(bd) = ordered_core[idx].backup_digest.as_deref()
                        && ordered_core[idx - 1].installed_digest.as_deref() != Some(bd)
                    {
                        broken_consumers_by_digest.entry(bd).or_default().push(idx);
                    }
                }
                let mut gap_producers: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
                for (reg_idx, &(p_idx, _)) in pinned_positions.iter().enumerate() {
                    if region_free[reg_idx] == 0 {
                        continue;
                    }
                    let start_idx = if reg_idx == 0 {
                        0
                    } else {
                        pinned_positions[reg_idx - 1].0
                    };
                    for idx in start_idx..p_idx {
                        if let Some(ref id) = ordered_core[idx].installed_digest
                            && ordered_core[idx + 1].backup_digest.as_deref() == Some(id.as_str())
                        {
                            gap_producers
                                .entry(id.clone())
                                .or_default()
                                .push((idx, reg_idx));
                        }
                    }
                }
                let mut insert_before: Vec<Vec<LayerUnit>> =
                    (0..core_len).map(|_| Vec::new()).collect();
                let mut insert_after: Vec<Vec<LayerUnit>> =
                    (0..core_len).map(|_| Vec::new()).collect();
                let mut dead_standalone: Vec<LayerUnit> = Vec::new();
                let mut live_standalone: Vec<LayerUnit> = Vec::new();
                let can_splice_before = |d: &str| -> Option<usize> {
                    first_consumer.get(d).copied().filter(|&fc| {
                        ordered_core[fc].existing_layer.is_none_or(|l| {
                            l > 1
                                && (fc == 0
                                    || ordered_core[fc - 1]
                                        .existing_layer
                                        .is_none_or(|prev_l| l > prev_l.saturating_add(1)))
                        }) && first_producer.get(d).is_none_or(|&fp| {
                            fc < fp
                                || (fc == fp
                                    && ordered_core[fc].backup_digest
                                        == ordered_core[fc].installed_digest)
                        })
                    })
                };
                // Process non-default-mode (`0600`/`0755`) self-loop digests
                // first so they claim their bottom `insert_before` gap before
                // default-mode loops consume `region_free[0]`, then interior
                // digests (whose `last_producer` sits below the highest pinned
                // layer) before tail digests, ordered most-constrained first.
                let last_pinned_idx = pinned_positions.last().map(|&(idx, _)| idx);
                let mut ordered_loop_entries: Vec<(&String, &Vec<LayerUnit>)> =
                    loops_map.iter().collect();
                ordered_loop_entries.sort_by_cached_key(|&(d, loops)| {
                    let has_non_default =
                        u8::from(!loops.first().is_some_and(|u| u.has_non_default_backup_mode));
                    let is_tail = u8::from(
                        last_pinned_idx
                            .is_none_or(|lp| last_producer.get(d).is_some_and(|&pos| pos >= lp)),
                    );
                    let fc_reg = can_splice_before(d).and_then(|fc| {
                        (!ordered_core[fc].has_non_default_backup_mode
                            && (fc == 0
                                || ordered_core[fc - 1].installed_digest.as_deref()
                                    != Some(d.as_str())))
                        .then(|| region_of(fc))
                        .flatten()
                        .filter(|&reg| region_free[reg] > 0)
                    });
                    let mut reg_count: usize = usize::from(fc_reg.is_some());
                    let mut total_cap: usize = fc_reg.map_or(0, |r| region_free[r]);
                    if let Some(gaps) = gap_producers.get(d) {
                        let mut last_reg: Option<usize> = None;
                        for &(_, reg) in gaps {
                            if Some(reg) == last_reg {
                                continue;
                            }
                            last_reg = Some(reg);
                            if region_free[reg] > 0 && Some(reg) != fc_reg {
                                reg_count += 1;
                                total_cap += region_free[reg];
                            }
                        }
                    }
                    (has_non_default, is_tail, reg_count, total_cap, d.as_str())
                });
                for (d, loops) in ordered_loop_entries {
                    let can_splice_before_fc = can_splice_before(d);
                    let (non_default_loops, remaining_vec): (Vec<LayerUnit>, Vec<LayerUnit>) =
                        if can_splice_before_fc.is_some() {
                            loops
                                .iter()
                                .cloned()
                                .partition(|u| u.has_non_default_backup_mode)
                        } else {
                            (Vec::new(), loops.clone())
                        };
                    let mut non_default_q: std::collections::VecDeque<LayerUnit> =
                        non_default_loops.into();
                    let mut remaining_loops: std::collections::VecDeque<LayerUnit> =
                        remaining_vec.into();
                    if let Some(fc) = can_splice_before_fc {
                        let fc_region = region_of(fc);
                        if !non_default_q.is_empty() {
                            if fc == 0 {
                                let count = non_default_q.len();
                                insert_before[0].extend(non_default_q);
                                if let Some(reg) = fc_region {
                                    region_free[reg] = region_free[reg].saturating_sub(count);
                                }
                            } else if let Some(reg) = fc_region {
                                let take = non_default_q.len().min(region_free[reg]);
                                for _ in 0..take {
                                    if let Some(u) = non_default_q.pop_front() {
                                        insert_before[fc].push(u);
                                    }
                                }
                                region_free[reg] -= take;
                                while let Some(u) = non_default_q.pop_back() {
                                    remaining_loops.push_front(u);
                                }
                            } else {
                                insert_before[fc].extend(non_default_q);
                            }
                        }
                        let before_fc_unbroken_gap = fc > 0
                            && ordered_core[fc - 1].installed_digest.as_deref() == Some(d.as_str());
                        if let Some(reg) = fc_region
                            && !before_fc_unbroken_gap
                            && !ordered_core[fc].has_non_default_backup_mode
                            && region_free[reg] > 0
                            && !remaining_loops.is_empty()
                        {
                            let take = remaining_loops.len().min(region_free[reg]);
                            for _ in 0..take {
                                if let Some(u) = remaining_loops.pop_front() {
                                    insert_before[fc].push(u);
                                }
                            }
                            region_free[reg] -= take;
                        }
                    }
                    if !remaining_loops.is_empty()
                        && let Some(gaps) = gap_producers.get(d)
                    {
                        for &(pos, reg_idx) in gaps {
                            if remaining_loops.is_empty() {
                                break;
                            }
                            let cap = region_free[reg_idx];
                            if cap == 0 {
                                continue;
                            }
                            let take = remaining_loops.len().min(cap);
                            for _ in 0..take {
                                if let Some(u) = remaining_loops.pop_front() {
                                    insert_after[pos].push(u);
                                }
                            }
                            region_free[reg_idx] -= take;
                        }
                    }
                    if !remaining_loops.is_empty() {
                        let next_broken_consumer = |after_pos: usize| -> Option<usize> {
                            broken_consumers_by_digest
                                .get(d.as_str())
                                .and_then(|indices| {
                                    let p = indices.partition_point(|&i| i <= after_pos);
                                    indices.get(p).copied()
                                })
                        };
                        if let Some(&pos) = last_producer.get(d) {
                            let after_enters_full_region =
                                region_of(pos + 1).is_some_and(|reg| region_free[reg] == 0);
                            if after_enters_full_region && unlayered_create_digests.contains(d) {
                                if let Some(c_idx) = next_broken_consumer(pos) {
                                    insert_before[c_idx].extend(remaining_loops);
                                } else if disk_digest.as_deref() == Some(d.as_str()) {
                                    live_standalone.extend(remaining_loops);
                                } else {
                                    insert_after[pos].extend(remaining_loops);
                                }
                            } else {
                                insert_after[pos].extend(remaining_loops);
                            }
                        } else if let Some(&pos) = first_consumer.get(d) {
                            let blocked_before_pos = ordered_core[pos].has_non_default_backup_mode
                                || ordered_core[pos].existing_layer == Some(1)
                                || region_of(pos).is_some_and(|reg| region_free[reg] == 0);
                            if blocked_before_pos {
                                if let Some(c_idx) = next_broken_consumer(pos) {
                                    insert_before[c_idx].extend(remaining_loops);
                                } else if disk_digest.as_deref() == Some(d.as_str()) {
                                    live_standalone.extend(remaining_loops);
                                } else if !ordered_core[pos].has_non_default_backup_mode
                                    && ordered_core[pos].existing_layer != Some(1)
                                {
                                    insert_before[pos].extend(remaining_loops);
                                } else {
                                    insert_after[pos].extend(remaining_loops);
                                }
                            } else {
                                insert_before[pos].extend(remaining_loops);
                            }
                        } else if disk_digest.as_deref() == Some(d.as_str()) {
                            live_standalone.extend(remaining_loops);
                        } else {
                            dead_standalone.extend(remaining_loops);
                        }
                    }
                }
                let mut final_ordered =
                    Vec::with_capacity(core_len + dead_standalone.len() + live_standalone.len());
                final_ordered.extend(dead_standalone);
                for (idx, u) in ordered_core.into_iter().enumerate() {
                    final_ordered.extend(std::mem::take(&mut insert_before[idx]));
                    final_ordered.push(u);
                    final_ordered.extend(std::mem::take(&mut insert_after[idx]));
                }
                final_ordered.extend(live_standalone);
                final_ordered
            };

            let place_unlayered_creates = |mut seq: Vec<LayerUnit>,
                                           creates: &[UnlayeredCreateEntry]|
             -> Vec<LayerUnit> {
                if creates.is_empty() {
                    return seq;
                }
                #[derive(Clone, Copy)]
                enum CreateTarget {
                    Seq(usize),
                    Before(usize, usize),
                    After(usize, usize),
                    AppendEnd(usize),
                    PrependDead(usize),
                }
                let seq_len = seq.len();
                let mut insert_before: Vec<Vec<LayerUnit>> =
                    (0..seq_len).map(|_| Vec::new()).collect();
                let mut insert_after: Vec<Vec<LayerUnit>> =
                    (0..seq_len).map(|_| Vec::new()).collect();
                let mut append_end: Vec<LayerUnit> = Vec::new();
                let mut prepend_dead: Vec<LayerUnit> = Vec::new();
                let mut broken_gaps_by_digest: HashMap<String, std::collections::VecDeque<usize>> =
                    HashMap::new();
                for idx in 1..seq_len {
                    if let Some(bd) = seq[idx].backup_digest.as_deref()
                        && seq[idx - 1].installed_digest.as_deref() != Some(bd)
                    {
                        broken_gaps_by_digest
                            .entry(bd.to_string())
                            .or_default()
                            .push_back(idx);
                    }
                }
                let first_pinned = seq
                    .iter()
                    .enumerate()
                    .find_map(|(i, u)| u.existing_layer.map(|l| (i, l)));
                let bottom_gap_digest: Option<String> = seq
                    .first()
                    .filter(|first| !first.has_non_default_backup_mode)
                    .and_then(|first| first.backup_digest.clone())
                    .filter(|_| match first_pinned {
                        Some((p0_idx, p0_layer)) => p0_layer > (p0_idx as u64) + 1,
                        None => true,
                    });
                let mut bottom_gap_filled = false;
                let mut current_top_digest: Option<String> =
                    seq.last().and_then(|u| u.installed_digest.clone());
                let mut best_any_producer: HashMap<Option<String>, ((u8, usize), CreateTarget)> =
                    HashMap::new();
                let mut best_pure_create: HashMap<Option<String>, ((u8, usize), CreateTarget)> =
                    HashMap::new();
                let mut pinned_positions: Vec<(usize, u64)> = Vec::new();
                for (idx, u) in seq.iter().enumerate() {
                    if let Some(l) = u.existing_layer {
                        pinned_positions.push((idx, l));
                    }
                }
                let mut region_free: Vec<usize> = Vec::with_capacity(pinned_positions.len());
                {
                    let mut prev_p_idx: Option<usize> = None;
                    let mut prev_p_layer: u64 = 0;
                    for &(p_idx, p_layer) in &pinned_positions {
                        let units_between = match prev_p_idx {
                            Some(pi) => p_idx.saturating_sub(pi + 1),
                            None => p_idx,
                        };
                        let avail = p_layer
                            .saturating_sub(prev_p_layer.saturating_add(1))
                            .saturating_sub(units_between as u64);
                        region_free.push(usize::try_from(avail).unwrap_or(usize::MAX));
                        prev_p_idx = Some(p_idx);
                        prev_p_layer = p_layer;
                    }
                }
                let mut last_seq_producer: HashMap<String, usize> = HashMap::new();
                let mut last_non_consec_seq_producer: HashMap<String, usize> = HashMap::new();
                let mut pinned_gap_seq_producers: HashMap<String, Vec<(usize, usize)>> =
                    HashMap::new();
                for (reg_idx, &(p_idx, _)) in pinned_positions.iter().enumerate() {
                    if region_free[reg_idx] == 0 {
                        continue;
                    }
                    let start_idx = if reg_idx == 0 {
                        0
                    } else {
                        pinned_positions[reg_idx - 1].0
                    };
                    for idx in start_idx..p_idx {
                        if let Some(ref id) = seq[idx].installed_digest
                            && seq[idx + 1].backup_digest.as_deref() == Some(id.as_str())
                        {
                            pinned_gap_seq_producers
                                .entry(id.clone())
                                .or_default()
                                .push((idx, reg_idx));
                        }
                    }
                }
                let region_of = |idx: usize| -> Option<usize> {
                    let pos = pinned_positions.partition_point(|&(p_idx, _)| p_idx < idx);
                    (pos < pinned_positions.len()).then_some(pos)
                };
                let mut free_pinned_create_gaps: std::collections::VecDeque<(usize, usize)> =
                    pinned_positions
                        .iter()
                        .enumerate()
                        .filter_map(|(reg, &(p_idx, _))| {
                            (p_idx > 0
                                && region_free[reg] > 0
                                && seq[p_idx].backup_digest.is_none())
                            .then_some((p_idx, reg))
                        })
                        .collect();
                for (idx, u) in seq.iter().enumerate() {
                    let rank = (1u8, idx * 3 + 1);
                    if u.backup_digest.is_none() {
                        best_pure_create
                            .insert(u.installed_digest.clone(), (rank, CreateTarget::Seq(idx)));
                    }
                    let is_top_live_native_self_same = u.backup_digest == u.installed_digest
                        && u.all_native
                        && !u.has_non_default_backup_mode
                        && u.existing_layer != Some(1)
                        && idx + 1 == seq_len
                        && u.installed_digest == disk_digest;
                    if !is_top_live_native_self_same {
                        best_any_producer
                            .insert(u.installed_digest.clone(), (rank, CreateTarget::Seq(idx)));
                    }
                    if let Some(ref id) = u.installed_digest {
                        last_seq_producer.insert(id.clone(), idx);
                        let next_is_consecutive_pinned = u
                            .existing_layer
                            .zip(seq.get(idx + 1).and_then(|n| n.existing_layer))
                            .is_some_and(|(a, b)| b <= a.saturating_add(1));
                        if !next_is_consecutive_pinned {
                            last_non_consec_seq_producer.insert(id.clone(), idx);
                        }
                    }
                }
                let update_best =
                    |map: &mut HashMap<Option<String>, ((u8, usize), CreateTarget)>,
                     key: &Option<String>,
                     rank: (u8, usize),
                     target: CreateTarget| {
                        if map.get(key).is_none_or(|&(prev_rank, _)| rank >= prev_rank) {
                            map.insert(key.clone(), (rank, target));
                        }
                    };
                let make_unit = |ce: &UnlayeredCreateEntry| LayerUnit {
                    existing_layer: None,
                    installed_digest: ce.installed_digest.clone(),
                    backup_digest: None,
                    all_native: ce.is_native,
                    has_non_default_backup_mode: false,
                    sort_key: ce.sort_key.clone(),
                    entries: vec![ce.entry.clone()],
                };
                for ce in creates {
                    // Step 1a: fill an unfilled bottom gap before `seq[0]`
                    // first so a dead branch departing from a Layer-1 `Create`
                    // is never hoisted below that `Create`. Skip when `seq[0]`
                    // is an unlayered shadcn self-same overwrite with no pinned
                    // gap proving a distinct Layer 1.
                    let is_unlayered_shadcn_self_same_bottom = !ce.is_native
                        && first_pinned.is_none()
                        && seq.first().is_some_and(|u| {
                            u.existing_layer.is_none()
                                && !u.all_native
                                && u.backup_digest == u.installed_digest
                        });
                    if !bottom_gap_filled
                        && !is_unlayered_shadcn_self_same_bottom
                        && bottom_gap_digest.is_some()
                        && bottom_gap_digest == ce.installed_digest
                    {
                        bottom_gap_filled = true;
                        if !region_free.is_empty() {
                            region_free[0] = region_free[0].saturating_sub(1);
                        }
                        let vi = insert_before[0].len();
                        insert_before[0].push(make_unit(ce));
                        let rank = (1u8, 0);
                        let target = CreateTarget::Before(0, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                        continue;
                    }
                    // Step 1b: fill an unfilled interior broken link.
                    if let Some(d_str) = ce.installed_digest.as_deref()
                        && let Some(q) = broken_gaps_by_digest.get_mut(d_str)
                        && let Some(gap_idx) = q.pop_front()
                    {
                        if let Some(reg) = region_of(gap_idx) {
                            region_free[reg] = region_free[reg].saturating_sub(1);
                        }
                        let vi = insert_before[gap_idx].len();
                        insert_before[gap_idx].push(make_unit(ce));
                        let rank = (1u8, gap_idx * 3);
                        let target = CreateTarget::Before(gap_idx, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                        continue;
                    }
                    // Step 2: recreated live file on top when sequence does
                    // not currently end at `disk_digest`.
                    if disk_digest.is_some()
                        && ce.installed_digest == disk_digest
                        && current_top_digest != disk_digest
                    {
                        let ai = append_end.len();
                        append_end.push(make_unit(ce));
                        current_top_digest.clone_from(&ce.installed_digest);
                        let rank = (2u8, ai);
                        let target = CreateTarget::AppendEnd(ai);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                        continue;
                    }
                    // Step 3: attach as co-owner to highest compatible layer.
                    let target = if ce.is_native {
                        best_pure_create.get(&ce.installed_digest).map(|&(_, t)| t)
                    } else {
                        best_any_producer.get(&ce.installed_digest).map(|&(_, t)| t)
                    };
                    if let Some(t) = target {
                        let u = match t {
                            CreateTarget::Seq(i) => &mut seq[i],
                            CreateTarget::Before(si, vi) => &mut insert_before[si][vi],
                            CreateTarget::After(si, vi) => &mut insert_after[si][vi],
                            CreateTarget::AppendEnd(ai) => &mut append_end[ai],
                            CreateTarget::PrependDead(pi) => &mut prepend_dead[pi],
                        };
                        if ce.sort_key < u.sort_key {
                            u.sort_key = ce.sort_key.clone();
                        }
                        u.all_native &= ce.is_native;
                        u.entries.push(ce.entry.clone());
                        continue;
                    }
                    // Step 4: fallback standalone `Create`.
                    let seq0_protected = seq.first().is_some_and(|u| {
                        u.has_non_default_backup_mode || u.existing_layer == Some(1)
                    });
                    let free_pinned_gap_pos = if ce.is_native {
                        ce.installed_digest.as_deref().and_then(|d_str| {
                            pinned_gap_seq_producers.get(d_str).and_then(|gaps| {
                                gaps.iter().copied().find(|&(_, reg)| region_free[reg] > 0)
                            })
                        })
                    } else {
                        None
                    };
                    let top_live_tail_pos = if ce.is_native
                        && free_pinned_gap_pos.is_none()
                        && disk_digest.is_some()
                        && ce.installed_digest == disk_digest
                    {
                        ce.installed_digest
                            .as_deref()
                            .and_then(|d_str| last_seq_producer.get(d_str).copied())
                            .filter(|&pos| pos + 1 == seq_len && region_of(pos + 1).is_none())
                    } else {
                        None
                    };
                    let overflow_bottom_match = !bottom_gap_filled
                        && !seq0_protected
                        && seq
                            .first()
                            .is_some_and(|u| u.backup_digest == ce.installed_digest)
                        && !(disk_digest.is_some()
                            && ce.installed_digest == disk_digest
                            && current_top_digest != disk_digest);
                    let free_tail_producer_pos = if ce.is_native
                        && free_pinned_gap_pos.is_none()
                        && top_live_tail_pos.is_none()
                        && !overflow_bottom_match
                    {
                        ce.installed_digest
                            .as_deref()
                            .and_then(|d_str| last_seq_producer.get(d_str).copied())
                            .and_then(|pos| match region_of(pos + 1) {
                                None => Some((pos, None)),
                                Some(reg) if region_free[reg] > 0 => Some((pos, Some(reg))),
                                Some(_) => None,
                            })
                    } else {
                        None
                    };
                    let pinned_create_gap_pos = if free_pinned_gap_pos.is_none()
                        && top_live_tail_pos.is_none()
                        && !overflow_bottom_match
                        && free_tail_producer_pos.is_none()
                    {
                        let mut chosen = None;
                        while let Some((p_idx, reg)) = free_pinned_create_gaps.front().copied() {
                            if region_free[reg] > 0 {
                                chosen = Some((p_idx, reg));
                                break;
                            }
                            free_pinned_create_gaps.pop_front();
                        }
                        chosen
                    } else {
                        None
                    };
                    if let Some((pos, reg)) = free_pinned_gap_pos {
                        region_free[reg] -= 1;
                        let vi = insert_after[pos].len();
                        insert_after[pos].push(make_unit(ce));
                        let rank = (1u8, pos * 3 + 2);
                        let target = CreateTarget::After(pos, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else if let Some(pos) = top_live_tail_pos {
                        let vi = insert_after[pos].len();
                        insert_after[pos].push(make_unit(ce));
                        let rank = (1u8, pos * 3 + 2);
                        let target = CreateTarget::After(pos, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else if overflow_bottom_match {
                        bottom_gap_filled = true;
                        let vi = insert_before[0].len();
                        insert_before[0].push(make_unit(ce));
                        let rank = (1u8, 0);
                        let target = CreateTarget::Before(0, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else if let Some((pos, reg_opt)) = free_tail_producer_pos {
                        if let Some(reg) = reg_opt {
                            region_free[reg] -= 1;
                        }
                        let vi = insert_after[pos].len();
                        insert_after[pos].push(make_unit(ce));
                        let rank = (1u8, pos * 3 + 2);
                        let target = CreateTarget::After(pos, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else if let Some((p_idx, reg)) = pinned_create_gap_pos {
                        region_free[reg] -= 1;
                        let vi = insert_before[p_idx].len();
                        insert_before[p_idx].push(make_unit(ce));
                        let rank = (1u8, p_idx * 3);
                        let target = CreateTarget::Before(p_idx, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else if disk_digest.is_some()
                        && ce.installed_digest == disk_digest
                        && (current_top_digest.is_none()
                            || (!ce.is_native && current_top_digest == disk_digest))
                    {
                        let ai = append_end.len();
                        append_end.push(make_unit(ce));
                        current_top_digest.clone_from(&ce.installed_digest);
                        let rank = (2u8, ai);
                        let target = CreateTarget::AppendEnd(ai);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else if seq0_protected {
                        let pos = ce
                            .installed_digest
                            .as_deref()
                            .and_then(|d_str| last_seq_producer.get(d_str).copied())
                            .unwrap_or(0);
                        let vi = insert_after[pos].len();
                        insert_after[pos].push(make_unit(ce));
                        let rank = (1u8, pos * 3 + 2);
                        let target = CreateTarget::After(pos, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else if ce.is_native
                        && let Some(d_str) = ce.installed_digest.as_deref()
                        && let Some(&pos) = last_non_consec_seq_producer.get(d_str)
                    {
                        let vi = insert_after[pos].len();
                        insert_after[pos].push(make_unit(ce));
                        let rank = (1u8, pos * 3 + 2);
                        let target = CreateTarget::After(pos, vi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    } else {
                        let pi = prepend_dead.len();
                        prepend_dead.push(make_unit(ce));
                        let rank = (0u8, pi);
                        let target = CreateTarget::PrependDead(pi);
                        update_best(&mut best_pure_create, &ce.installed_digest, rank, target);
                        update_best(&mut best_any_producer, &ce.installed_digest, rank, target);
                    }
                }
                let mut final_seq = Vec::with_capacity(
                    seq_len + prepend_dead.len() + append_end.len() + creates.len(),
                );
                final_seq.extend(prepend_dead);
                for (idx, u) in seq.into_iter().enumerate() {
                    final_seq.extend(std::mem::take(&mut insert_before[idx]));
                    final_seq.push(u);
                    final_seq.extend(std::mem::take(&mut insert_after[idx]));
                }
                final_seq.extend(append_end);
                final_seq
            };

            let mut pinned: Vec<LayerUnit> = Vec::new();
            let mut unlayered: Vec<LayerUnit> = Vec::new();
            for u in core_units {
                if u.existing_layer.is_some() {
                    pinned.push(u);
                } else {
                    unlayered.push(u);
                }
            }
            pinned.sort_by_key(|u| u.existing_layer.expect("pinned has existing_layer"));

            let has_any_non_default_mode = pinned
                .iter()
                .chain(unlayered.iter())
                .chain(self_loops_by_digest.values().flatten())
                .any(|u| u.has_non_default_backup_mode);
            let has_pinned_l1 = pinned.first().is_some_and(|u| u.existing_layer == Some(1));
            let has_pinned_create_l1 = pinned
                .first()
                .is_some_and(|u| u.existing_layer == Some(1) && u.backup_digest.is_none());
            type MixedScore = (u8, u8, u8, u8, u8, u8, usize, u64, usize, usize, usize);
            const PERFECT_SCORE: MixedScore = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            let score_mixed_order = |seq: &[LayerUnit]| -> MixedScore {
                let mut broken_links: usize = 0;
                let mut create_breaks_chain: usize = 0;
                let mut recreated_mid_or_top: usize = 0;
                let mut pinned_displacement: u64 = 0;
                let mut pinned_shifted: usize = 0;
                for (idx, u) in seq.iter().enumerate() {
                    let layer = (idx as u64) + 1;
                    if let Some(orig) = u.existing_layer
                        && orig != layer
                    {
                        pinned_shifted += 1;
                        pinned_displacement =
                            pinned_displacement.saturating_add(orig.abs_diff(layer));
                    }
                    if idx > 0 {
                        let prev_inst = seq[idx - 1].installed_digest.as_deref();
                        match u.backup_digest.as_deref() {
                            Some(bd) => {
                                if prev_inst != Some(bd) {
                                    broken_links += 1;
                                }
                            }
                            None => {
                                recreated_mid_or_top += 1;
                                if idx + 1 < seq.len() {
                                    create_breaks_chain += 1;
                                }
                            }
                        }
                    }
                }
                let create_under_non_default = u8::from(
                    has_any_non_default_mode
                        && seq.first().is_some_and(|u| u.backup_digest.is_none()),
                );
                let pinned_create_l1_displaced = u8::from(
                    has_pinned_create_l1 && seq.first().is_none_or(|u| u.existing_layer != Some(1)),
                );
                let has_any_break = u8::from(broken_links > 0);
                let pinned_l1_displaced_by_ow = u8::from(
                    has_pinned_l1
                        && seq.first().is_some_and(|u| {
                            u.existing_layer != Some(1) && u.backup_digest.is_some()
                        }),
                );
                let top_not_disk = u8::from(
                    disk_digest.is_some()
                        && seq.last().and_then(|u| u.installed_digest.as_deref())
                            != disk_digest.as_deref(),
                );
                let bottom_not_non_default_mode = u8::from(
                    has_any_non_default_mode
                        && seq.first().is_some_and(|u| !u.has_non_default_backup_mode),
                );
                (
                    create_under_non_default,
                    pinned_create_l1_displaced,
                    has_any_break,
                    pinned_l1_displaced_by_ow,
                    top_not_disk,
                    bottom_not_non_default_mode,
                    recreated_mid_or_top,
                    pinned_displacement,
                    pinned_shifted,
                    broken_links,
                    create_breaks_chain,
                )
            };
            let eval_candidate = |core: Vec<LayerUnit>| -> (Vec<LayerUnit>, MixedScore) {
                let with_loops = splice_self_loops(core.clone(), &self_loops_by_digest, true);
                let full = place_unlayered_creates(with_loops, &unlayered_create_entries);
                let score = score_mixed_order(&full);
                if score == PERFECT_SCORE
                    || self_loops_by_digest.is_empty()
                    || unlayered_create_digests.is_empty()
                {
                    return (full, score);
                }
                let alt_loops = splice_self_loops(core, &self_loops_by_digest, false);
                let alt_full = place_unlayered_creates(alt_loops, &unlayered_create_entries);
                let alt_score = score_mixed_order(&alt_full);
                if alt_score < score {
                    (alt_full, alt_score)
                } else {
                    (full, score)
                }
            };

            let solve_mixed_exact = || -> Option<(Vec<LayerUnit>, MixedScore, bool)> {
                let total_self_loops: usize = self_loops_by_digest.values().map(Vec::len).sum();
                let mut native_creates_by_digest: std::collections::BTreeMap<
                    Option<String>,
                    Vec<usize>,
                > = std::collections::BTreeMap::new();
                let mut shadcn_creates_by_digest: std::collections::BTreeMap<
                    Option<String>,
                    Vec<usize>,
                > = std::collections::BTreeMap::new();
                for (idx, ce) in unlayered_create_entries.iter().enumerate() {
                    if ce.is_native {
                        native_creates_by_digest
                            .entry(ce.installed_digest.clone())
                            .or_default()
                            .push(idx);
                    } else {
                        shadcn_creates_by_digest
                            .entry(ce.installed_digest.clone())
                            .or_default()
                            .push(idx);
                    }
                }
                let native_cr_slots: usize = native_creates_by_digest
                    .values()
                    .map(|v| v.len().min(2))
                    .sum();
                let shadcn_cr_slots: usize = shadcn_creates_by_digest
                    .values()
                    .map(|v| v.len().min(2))
                    .sum();
                let exact_budget = pinned.len()
                    + unlayered.len()
                    + total_self_loops
                    + native_cr_slots
                    + shadcn_cr_slots;
                if exact_budget > 16 {
                    return None;
                }

                let mut pool: Vec<LayerUnit> = Vec::with_capacity(exact_budget);
                let k = pinned.len();
                for p in &pinned {
                    pool.push(p.clone());
                }
                #[derive(Clone, Copy, PartialEq, Eq)]
                enum CoownKind {
                    None,
                    PureCreateOnly,
                    AnyProducer,
                }
                struct ExactClass {
                    units: Vec<usize>,
                    coown: CoownKind,
                    create_entries: Vec<usize>,
                }
                type ClassKey = (Option<String>, Option<String>, bool, bool);
                let mut mand_map: std::collections::BTreeMap<ClassKey, Vec<usize>> =
                    std::collections::BTreeMap::new();
                for u in unlayered
                    .iter()
                    .chain(self_loops_by_digest.values().flatten())
                {
                    let pid = pool.len();
                    pool.push(u.clone());
                    let key = (
                        u.backup_digest.clone(),
                        u.installed_digest.clone(),
                        u.all_native,
                        u.has_non_default_backup_mode,
                    );
                    mand_map.entry(key).or_default().push(pid);
                }
                let mut classes: Vec<ExactClass> = Vec::new();
                for mut pids in mand_map.into_values() {
                    pids.sort_by(|&a, &b| pool[a].sort_key.cmp(&pool[b].sort_key));
                    classes.push(ExactClass {
                        units: pids,
                        coown: CoownKind::None,
                        create_entries: Vec::new(),
                    });
                }
                let num_mandatory_classes = classes.len();
                for (_d_opt, entry_indices) in native_creates_by_digest {
                    let take = entry_indices.len().min(2);
                    let mut pids = Vec::with_capacity(take);
                    for &ei in &entry_indices[..take] {
                        let ce = &unlayered_create_entries[ei];
                        let pid = pool.len();
                        pool.push(LayerUnit {
                            existing_layer: None,
                            installed_digest: ce.installed_digest.clone(),
                            backup_digest: None,
                            all_native: true,
                            has_non_default_backup_mode: false,
                            sort_key: ce.sort_key.clone(),
                            entries: vec![ce.entry.clone()],
                        });
                        pids.push(pid);
                    }
                    classes.push(ExactClass {
                        units: pids,
                        coown: CoownKind::PureCreateOnly,
                        create_entries: entry_indices,
                    });
                }
                for (_d_opt, entry_indices) in shadcn_creates_by_digest {
                    let take = entry_indices.len().min(2);
                    let mut pids = Vec::with_capacity(take);
                    for &ei in &entry_indices[..take] {
                        let ce = &unlayered_create_entries[ei];
                        let pid = pool.len();
                        pool.push(LayerUnit {
                            existing_layer: None,
                            installed_digest: ce.installed_digest.clone(),
                            backup_digest: None,
                            all_native: false,
                            has_non_default_backup_mode: false,
                            sort_key: ce.sort_key.clone(),
                            entries: vec![ce.entry.clone()],
                        });
                        pids.push(pid);
                    }
                    classes.push(ExactClass {
                        units: pids,
                        coown: CoownKind::AnyProducer,
                        create_entries: entry_indices,
                    });
                }

                let mut digest_ids: HashMap<Option<&str>, usize> = HashMap::new();
                fn intern<'a>(
                    map: &mut HashMap<Option<&'a str>, usize>,
                    d: Option<&'a str>,
                ) -> usize {
                    let next = map.len();
                    *map.entry(d).or_insert(next)
                }
                let disk_did = disk_digest
                    .as_deref()
                    .map(|d| intern(&mut digest_ids, Some(d)));
                let mut unit_bak: Vec<Option<usize>> = Vec::with_capacity(pool.len());
                let mut unit_inst: Vec<usize> = Vec::with_capacity(pool.len());
                for u in &pool {
                    unit_bak.push(
                        u.backup_digest
                            .as_deref()
                            .map(|d| intern(&mut digest_ids, Some(d))),
                    );
                    unit_inst.push(intern(&mut digest_ids, u.installed_digest.as_deref()));
                }
                let num_digests = digest_ids.len();
                let mut has_incoming_ow = vec![false; num_digests];
                let mut inst_rem_count = vec![0usize; num_digests];
                for (pid, u) in pool.iter().enumerate() {
                    inst_rem_count[unit_inst[pid]] += 1;
                    if u.backup_digest.is_some() {
                        has_incoming_ow[unit_inst[pid]] = true;
                    }
                }
                let inst_placed_count = vec![0usize; num_digests];
                let pure_create_placed_count = vec![0usize; num_digests];
                let used = vec![0usize; classes.len()];
                let rem_mandatory_init: usize = classes[..num_mandatory_classes]
                    .iter()
                    .map(|c| c.units.len())
                    .sum();
                let rem_optional_init: usize = classes[num_mandatory_classes..]
                    .iter()
                    .map(|c| c.units.len())
                    .sum();
                let cur_seq: Vec<usize> = Vec::with_capacity(pool.len());
                let best_score: MixedScore = (
                    u8::MAX,
                    u8::MAX,
                    u8::MAX,
                    u8::MAX,
                    u8::MAX,
                    u8::MAX,
                    usize::MAX,
                    u64::MAX,
                    usize::MAX,
                    usize::MAX,
                    usize::MAX,
                );
                let best_seq: Vec<usize> = Vec::new();
                let best_used: Vec<usize> = Vec::new();
                let steps: usize = 0;
                const MAX_EXACT_STEPS: usize = 32_768;

                struct ExactCtx<'a> {
                    pool: &'a [LayerUnit],
                    classes: &'a [ExactClass],
                    k: usize,
                    num_mandatory_classes: usize,
                    unit_bak: &'a [Option<usize>],
                    unit_inst: &'a [usize],
                    has_incoming_ow: &'a [bool],
                    disk_did: Option<usize>,
                    has_any_non_default_mode: bool,
                    has_pinned_l1: bool,
                    has_pinned_create_l1: bool,
                }
                struct ExactState {
                    used: Vec<usize>,
                    inst_placed_count: Vec<usize>,
                    pure_create_placed_count: Vec<usize>,
                    inst_rem_count: Vec<usize>,
                    cur_seq: Vec<usize>,
                    best_score: MixedScore,
                    best_seq: Vec<usize>,
                    best_used: Vec<usize>,
                    steps: usize,
                }

                #[derive(Clone, Copy)]
                struct DfsAcc {
                    next_pinned: usize,
                    rem_mandatory: usize,
                    rem_optional: usize,
                    create_under_non_default: u8,
                    pinned_create_l1_displaced: u8,
                    pinned_l1_displaced_by_ow: u8,
                    broken_links: usize,
                    bottom_not_non_default: u8,
                    create_breaks_chain: usize,
                    recreated_mid_or_top: usize,
                    pinned_disp: u64,
                    pinned_shifted: usize,
                }

                fn dfs(ctx: &ExactCtx<'_>, st: &mut ExactState, acc: DfsAcc) {
                    if st.best_score == PERFECT_SCORE || st.steps >= MAX_EXACT_STEPS {
                        return;
                    }
                    st.steps += 1;
                    let pos = st.cur_seq.len();
                    let rem_pinned = ctx.k - acc.next_pinned;
                    let rem_total_mand = rem_pinned + acc.rem_mandatory;

                    if pos > 0 {
                        let top_not_disk_lb = u8::from(
                            rem_total_mand > 0
                                && ctx.disk_did.is_some_and(|dd| st.inst_rem_count[dd] == 0),
                        );
                        let mut p_disp_lb = acc.pinned_disp;
                        let mut p_shift_lb = acc.pinned_shifted;
                        for j in acc.next_pinned..ctx.k {
                            if let Some(orig) = ctx.pool[j].existing_layer {
                                let min_l = (pos + 1 + (j - acc.next_pinned)) as u64;
                                let max_l = (pos + rem_total_mand + acc.rem_optional + 1
                                    - (ctx.k - j))
                                    as u64;
                                if min_l > orig {
                                    p_disp_lb = p_disp_lb.saturating_add(min_l - orig);
                                    p_shift_lb += 1;
                                } else if max_l < orig {
                                    p_disp_lb = p_disp_lb.saturating_add(orig - max_l);
                                    p_shift_lb += 1;
                                }
                            }
                        }
                        let lb: MixedScore = (
                            acc.create_under_non_default,
                            acc.pinned_create_l1_displaced,
                            u8::from(acc.broken_links > 0),
                            acc.pinned_l1_displaced_by_ow,
                            top_not_disk_lb,
                            acc.bottom_not_non_default,
                            acc.recreated_mid_or_top,
                            p_disp_lb,
                            p_shift_lb,
                            acc.broken_links,
                            acc.create_breaks_chain,
                        );
                        if lb >= st.best_score {
                            return;
                        }
                    }

                    if rem_total_mand == 0 {
                        let all_opt_covered =
                            (ctx.num_mandatory_classes..ctx.classes.len()).all(|ci| {
                                let cls = &ctx.classes[ci];
                                if st.used[ci] == cls.units.len() {
                                    return true;
                                }
                                let d = ctx.unit_inst[cls.units[0]];
                                match cls.coown {
                                    CoownKind::None => false,
                                    CoownKind::PureCreateOnly => st.pure_create_placed_count[d] > 0,
                                    CoownKind::AnyProducer => st.inst_placed_count[d] > 0,
                                }
                            });
                        if all_opt_covered && pos > 0 {
                            let top_not_disk = u8::from(
                                ctx.disk_did
                                    .is_some_and(|dd| ctx.unit_inst[st.cur_seq[pos - 1]] != dd),
                            );
                            let leaf_score: MixedScore = (
                                acc.create_under_non_default,
                                acc.pinned_create_l1_displaced,
                                u8::from(acc.broken_links > 0),
                                acc.pinned_l1_displaced_by_ow,
                                top_not_disk,
                                acc.bottom_not_non_default,
                                acc.recreated_mid_or_top,
                                acc.pinned_disp,
                                acc.pinned_shifted,
                                acc.broken_links,
                                acc.create_breaks_chain,
                            );
                            if leaf_score < st.best_score {
                                st.best_score = leaf_score;
                                st.best_seq.clone_from(&st.cur_seq);
                                st.best_used.clone_from(&st.used);
                            }
                            if st.best_score == PERFECT_SCORE || top_not_disk == 0 {
                                return;
                            }
                        }
                    }

                    let prev_inst = st.cur_seq.last().map(|&u| ctx.unit_inst[u]);
                    let prev_is_create = st
                        .cur_seq
                        .last()
                        .is_some_and(|&u| ctx.unit_bak[u].is_none());
                    let next_layer = (pos as u64) + 1;
                    let mut cands: Vec<(bool, usize, usize)> =
                        Vec::with_capacity(1 + ctx.classes.len());
                    if acc.next_pinned < ctx.k {
                        cands.push((true, acc.next_pinned, acc.next_pinned));
                    }
                    for (ci, cls) in ctx.classes.iter().enumerate() {
                        if st.used[ci] >= cls.units.len() {
                            continue;
                        }
                        let pid = cls.units[st.used[ci]];
                        if cls.coown == CoownKind::AnyProducer
                            && pos > 0
                            && prev_inst == Some(ctx.unit_inst[pid])
                        {
                            continue;
                        }
                        if cls.coown == CoownKind::PureCreateOnly
                            && pos > 0
                            && prev_is_create
                            && prev_inst == Some(ctx.unit_inst[pid])
                        {
                            continue;
                        }
                        cands.push((false, ci, pid));
                    }
                    if pos == 0 {
                        cands.sort_by(|&(pa, _, pid_a), &(pb, _, pid_b)| {
                            let rank = |is_p: bool, pid: usize| {
                                let u = &ctx.pool[pid];
                                let p1 = u8::from(!(is_p && u.existing_layer == Some(1)));
                                let mode_p = u8::from(!u.has_non_default_backup_mode);
                                let is_shadcn_cr =
                                    u8::from(!is_p && u.backup_digest.is_none() && !u.all_native);
                                let tier = if u.backup_digest.is_none() {
                                    if !ctx.has_incoming_ow[ctx.unit_inst[pid]] {
                                        0u8
                                    } else {
                                        2u8
                                    }
                                } else if !ctx.has_incoming_ow[ctx.unit_bak[pid].unwrap()] {
                                    1u8
                                } else {
                                    3u8
                                };
                                (mode_p, tier, p1, is_shadcn_cr, &u.sort_key)
                            };
                            rank(pa, pid_a).cmp(&rank(pb, pid_b))
                        });
                    } else {
                        let rem_disk = ctx.disk_did.map_or(0, |dd| st.inst_rem_count[dd]);
                        cands.sort_by(|&(pa, _, pid_a), &(pb, _, pid_b)| {
                            let rank = |is_p: bool, pid: usize| {
                                let u = &ctx.pool[pid];
                                let breaks = u8::from(
                                    ctx.unit_bak[pid].is_some() && ctx.unit_bak[pid] != prev_inst,
                                );
                                let is_cr = u8::from(ctx.unit_bak[pid].is_none());
                                let exact_pin =
                                    u8::from(!(is_p && u.existing_layer == Some(next_layer)));
                                let overdue_pin = u8::from(
                                    !(is_p && u.existing_layer.is_some_and(|l| l <= next_layer)),
                                );
                                let save_disk = u8::from(
                                    rem_total_mand > 1
                                        && ctx.disk_did == Some(ctx.unit_inst[pid])
                                        && rem_disk == 1,
                                );
                                (
                                    breaks,
                                    is_cr,
                                    exact_pin,
                                    overdue_pin,
                                    save_disk,
                                    &u.sort_key,
                                )
                            };
                            rank(pa, pid_a).cmp(&rank(pb, pid_b))
                        });
                    }

                    for (is_p, idx, pid) in cands {
                        if st.best_score == PERFECT_SCORE || st.steps >= MAX_EXACT_STEPS {
                            break;
                        }
                        let u = &ctx.pool[pid];
                        let next_cr_under_nd = if pos == 0 {
                            u8::from(ctx.has_any_non_default_mode && ctx.unit_bak[pid].is_none())
                        } else {
                            acc.create_under_non_default
                        };
                        let next_pinned_create_l1_displaced = if pos == 0 {
                            u8::from(
                                ctx.has_pinned_create_l1 && !(is_p && u.existing_layer == Some(1)),
                            )
                        } else {
                            acc.pinned_create_l1_displaced
                        };
                        let next_pinned_l1_displaced_by_ow = if pos == 0 {
                            u8::from(
                                ctx.has_pinned_l1
                                    && !(is_p && u.existing_layer == Some(1))
                                    && ctx.unit_bak[pid].is_some(),
                            )
                        } else {
                            acc.pinned_l1_displaced_by_ow
                        };
                        let next_bottom_nd = if pos == 0 {
                            u8::from(ctx.has_any_non_default_mode && !u.has_non_default_backup_mode)
                        } else {
                            acc.bottom_not_non_default
                        };
                        let add_break = usize::from(
                            pos > 0
                                && ctx.unit_bak[pid].is_some()
                                && ctx.unit_bak[pid] != prev_inst,
                        );
                        let add_cr_break = usize::from(pos > 1 && prev_is_create);
                        let add_recreated = usize::from(pos > 0 && ctx.unit_bak[pid].is_none());
                        let (add_disp, add_shift) = match u.existing_layer {
                            Some(orig) if orig != next_layer => (orig.abs_diff(next_layer), 1),
                            _ => (0, 0),
                        };

                        let did = ctx.unit_inst[pid];
                        let is_pure_cr = ctx.unit_bak[pid].is_none();
                        st.cur_seq.push(pid);
                        st.inst_placed_count[did] += 1;
                        if is_pure_cr {
                            st.pure_create_placed_count[did] += 1;
                        }
                        st.inst_rem_count[did] -= 1;
                        let (np, rm, ro) = if is_p {
                            (acc.next_pinned + 1, acc.rem_mandatory, acc.rem_optional)
                        } else {
                            st.used[idx] += 1;
                            if ctx.classes[idx].coown != CoownKind::None {
                                (acc.next_pinned, acc.rem_mandatory, acc.rem_optional - 1)
                            } else {
                                (acc.next_pinned, acc.rem_mandatory - 1, acc.rem_optional)
                            }
                        };

                        dfs(
                            ctx,
                            st,
                            DfsAcc {
                                next_pinned: np,
                                rem_mandatory: rm,
                                rem_optional: ro,
                                create_under_non_default: next_cr_under_nd,
                                pinned_create_l1_displaced: next_pinned_create_l1_displaced,
                                pinned_l1_displaced_by_ow: next_pinned_l1_displaced_by_ow,
                                broken_links: acc.broken_links + add_break,
                                bottom_not_non_default: next_bottom_nd,
                                create_breaks_chain: acc.create_breaks_chain + add_cr_break,
                                recreated_mid_or_top: acc.recreated_mid_or_top + add_recreated,
                                pinned_disp: acc.pinned_disp.saturating_add(add_disp),
                                pinned_shifted: acc.pinned_shifted + add_shift,
                            },
                        );

                        if !is_p {
                            st.used[idx] -= 1;
                        }
                        st.inst_rem_count[did] += 1;
                        if is_pure_cr {
                            st.pure_create_placed_count[did] -= 1;
                        }
                        st.inst_placed_count[did] -= 1;
                        st.cur_seq.pop();
                    }
                }

                let ctx = ExactCtx {
                    pool: &pool,
                    classes: &classes,
                    k,
                    num_mandatory_classes,
                    unit_bak: &unit_bak,
                    unit_inst: &unit_inst,
                    has_incoming_ow: &has_incoming_ow,
                    disk_did,
                    has_any_non_default_mode,
                    has_pinned_l1,
                    has_pinned_create_l1,
                };
                let mut st = ExactState {
                    used,
                    inst_placed_count,
                    pure_create_placed_count,
                    inst_rem_count,
                    cur_seq,
                    best_score,
                    best_seq,
                    best_used,
                    steps,
                };
                dfs(
                    &ctx,
                    &mut st,
                    DfsAcc {
                        next_pinned: 0,
                        rem_mandatory: rem_mandatory_init,
                        rem_optional: rem_optional_init,
                        create_under_non_default: 0,
                        pinned_create_l1_displaced: 0,
                        pinned_l1_displaced_by_ow: 0,
                        broken_links: 0,
                        bottom_not_non_default: 0,
                        create_breaks_chain: 0,
                        recreated_mid_or_top: 0,
                        pinned_disp: 0,
                        pinned_shifted: 0,
                    },
                );
                if st.best_seq.is_empty() {
                    return None;
                }
                let hit_limit = st.steps >= MAX_EXACT_STEPS && st.best_score != PERFECT_SCORE;
                let mut result: Vec<LayerUnit> =
                    st.best_seq.iter().map(|&pid| pool[pid].clone()).collect();
                let res_len = result.len();
                for (ci, cls) in classes.iter().enumerate().skip(num_mandatory_classes) {
                    for &ei in &cls.create_entries[st.best_used[ci]..] {
                        let ce = &unlayered_create_entries[ei];
                        let target_idx =
                            match cls.coown {
                                CoownKind::PureCreateOnly => result
                                    .iter()
                                    .enumerate()
                                    .rev()
                                    .find(|(_, u)| {
                                        u.backup_digest.is_none()
                                            && u.installed_digest == ce.installed_digest
                                    })
                                    .map(|(i, _)| i),
                                CoownKind::AnyProducer => result
                                    .iter()
                                    .enumerate()
                                    .rev()
                                    .find(|&(idx, u)| {
                                        u.installed_digest == ce.installed_digest
                                            && !(u.backup_digest == u.installed_digest
                                                && u.all_native
                                                && !u.has_non_default_backup_mode
                                                && u.existing_layer != Some(1)
                                                && idx + 1 == res_len
                                                && u.installed_digest == disk_digest)
                                    })
                                    .or_else(|| {
                                        result.iter().enumerate().rev().find(|(_, u)| {
                                            u.installed_digest == ce.installed_digest
                                        })
                                    })
                                    .map(|(i, _)| i),
                                CoownKind::None => None,
                            };
                        if let Some(ti) = target_idx {
                            let u = &mut result[ti];
                            if ce.sort_key < u.sort_key {
                                u.sort_key = ce.sort_key.clone();
                            }
                            u.all_native &= ce.is_native;
                            u.entries.push(ce.entry.clone());
                        }
                    }
                }
                Some((result, st.best_score, hit_limit))
            };

            let exact_res = if !pinned.is_empty() {
                solve_mixed_exact()
            } else {
                None
            };
            let ordered: Vec<LayerUnit> = if pinned.is_empty() {
                let core = order_unlayered_units(
                    unlayered,
                    None,
                    false,
                    disk_digest.as_deref(),
                    &unlayered_create_digests,
                    &non_default_loop_digests,
                );
                let with_loops = splice_self_loops(core, &self_loops_by_digest, true);
                place_unlayered_creates(with_loops, &unlayered_create_entries)
            } else if let Some((exact_ordered, _, false)) = exact_res {
                exact_ordered
            } else if unlayered.is_empty() {
                let (heur, heur_score) = eval_candidate(pinned);
                match exact_res {
                    Some((ex, ex_score, _)) if ex_score <= heur_score => ex,
                    _ => heur,
                }
            } else {
                let k = pinned.len();
                let m = unlayered.len();
                let mut by_bak: HashMap<&str, Vec<usize>> = HashMap::new();
                let mut by_inst: HashMap<&str, Vec<usize>> = HashMap::new();
                for (i, u) in unlayered.iter().enumerate() {
                    if let Some(bd) = u.backup_digest.as_deref() {
                        by_bak.entry(bd).or_default().push(i);
                    }
                    if let Some(id) = u.installed_digest.as_deref() {
                        by_inst.entry(id).or_default().push(i);
                    }
                }
                // Order normal-mode edges before non-default original-mode edges
                // so Pass 1 / Pass 2 / `first_step_edge` preserve non-default
                // original modes for the bottom layer when parallel edges tie.
                for bucket in by_bak.values_mut() {
                    bucket.sort_by(|&a, &b| {
                        (
                            u8::from(unlayered[a].has_non_default_backup_mode),
                            &unlayered[a].sort_key,
                        )
                            .cmp(&(
                                u8::from(unlayered[b].has_non_default_backup_mode),
                                &unlayered[b].sort_key,
                            ))
                    });
                }
                for bucket in by_inst.values_mut() {
                    bucket.sort_by(|&a, &b| {
                        (
                            u8::from(unlayered[a].has_non_default_backup_mode),
                            &unlayered[a].sort_key,
                        )
                            .cmp(&(
                                u8::from(unlayered[b].has_non_default_backup_mode),
                                &unlayered[b].sort_key,
                            ))
                    });
                }
                let forward_reach_edges =
                    |start_digests: &[&str], assigned: &[Option<usize>]| -> Vec<usize> {
                        let mut reached = Vec::new();
                        let mut seen_edges: HashSet<usize> = HashSet::new();
                        let mut visited_digests: HashSet<&str> = HashSet::new();
                        let mut q = std::collections::VecDeque::new();
                        for &sd in start_digests {
                            if by_bak.contains_key(sd) && visited_digests.insert(sd) {
                                q.push_back(sd);
                            }
                        }
                        while let Some(cur_d) = q.pop_front() {
                            if let Some(nexts) = by_bak.get(cur_d) {
                                for &j in nexts {
                                    if assigned[j].is_none() && seen_edges.insert(j) {
                                        reached.push(j);
                                        if let Some(id) = unlayered[j].installed_digest.as_deref()
                                            && visited_digests.insert(id)
                                        {
                                            q.push_back(id);
                                        }
                                    }
                                }
                            }
                        }
                        reached
                    };
                let backward_reach_edges =
                    |end_digests: &[&str], assigned: &[Option<usize>]| -> Vec<usize> {
                        let mut reached = Vec::new();
                        let mut seen_edges: HashSet<usize> = HashSet::new();
                        let mut visited_digests: HashSet<&str> = HashSet::new();
                        let mut q = std::collections::VecDeque::new();
                        for &ed in end_digests {
                            if by_inst.contains_key(ed) && visited_digests.insert(ed) {
                                q.push_back(ed);
                            }
                        }
                        while let Some(cur_d) = q.pop_front() {
                            if let Some(preds) = by_inst.get(cur_d) {
                                for &j in preds {
                                    if assigned[j].is_none() && seen_edges.insert(j) {
                                        reached.push(j);
                                        if let Some(bd) = unlayered[j].backup_digest.as_deref()
                                            && visited_digests.insert(bd)
                                        {
                                            q.push_back(bd);
                                        }
                                    }
                                }
                            }
                        }
                        reached
                    };
                let ranked_interior_edges = |ordered_vertices: &[&str],
                                             assigned: &[Option<usize>]|
                 -> Vec<usize> {
                    if !ordered_vertices.iter().any(|&v| by_bak.contains_key(v))
                        || !ordered_vertices.iter().any(|&v| by_inst.contains_key(v))
                    {
                        return Vec::new();
                    }
                    let mut min_src: HashMap<&str, usize> = HashMap::new();
                    let mut touched_edges: Vec<usize> = Vec::new();
                    let mut seen_edges: HashSet<usize> = HashSet::new();
                    let mut q = std::collections::VecDeque::new();
                    for (rank, &sv) in ordered_vertices.iter().enumerate() {
                        if let std::collections::hash_map::Entry::Vacant(e) = min_src.entry(sv) {
                            e.insert(rank);
                            if by_bak.contains_key(sv) {
                                q.push_back(sv);
                            }
                        }
                        while let Some(cur_d) = q.pop_front() {
                            if let Some(nexts) = by_bak.get(cur_d) {
                                for &j in nexts {
                                    if assigned[j].is_none() && seen_edges.insert(j) {
                                        touched_edges.push(j);
                                        if let Some(id) = unlayered[j].installed_digest.as_deref()
                                            && let std::collections::hash_map::Entry::Vacant(e) =
                                                min_src.entry(id)
                                        {
                                            e.insert(rank);
                                            q.push_back(id);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if touched_edges.is_empty() {
                        return Vec::new();
                    }
                    let mut max_dst: HashMap<&str, usize> = HashMap::new();
                    for (rank, &ev) in ordered_vertices.iter().enumerate().rev() {
                        if let std::collections::hash_map::Entry::Vacant(e) = max_dst.entry(ev) {
                            e.insert(rank);
                            if by_inst.contains_key(ev) {
                                q.push_back(ev);
                            }
                        }
                        while let Some(cur_d) = q.pop_front() {
                            if let Some(preds) = by_inst.get(cur_d) {
                                for &j in preds {
                                    if assigned[j].is_none()
                                        && let Some(bd) = unlayered[j].backup_digest.as_deref()
                                        && let std::collections::hash_map::Entry::Vacant(e) =
                                            max_dst.entry(bd)
                                    {
                                        e.insert(rank);
                                        q.push_back(bd);
                                    }
                                }
                            }
                        }
                    }
                    touched_edges
                        .into_iter()
                        .filter(|&j| {
                            let sr = unlayered[j]
                                .backup_digest
                                .as_deref()
                                .and_then(|bd| min_src.get(bd).copied());
                            let dr = unlayered[j]
                                .installed_digest
                                .as_deref()
                                .and_then(|id| max_dst.get(id).copied());
                            matches!((sr, dr), (Some(a), Some(b)) if a <= b)
                        })
                        .collect()
                };
                // Single-pass O(V + E) iterative Tarjan SCC over currently
                // unassigned overwrite edges so all single-vertex and failed-gap
                // interior seam cycle queries resolve in O(1) per seam.
                let compute_unassigned_sccs = |assigned: &[Option<usize>]| -> (
                    HashMap<&str, usize>,
                    HashMap<usize, Vec<usize>>,
                ) {
                    let mut d_to_id: HashMap<&str, usize> = HashMap::new();
                    let mut adj: Vec<Vec<(usize, usize)>> = Vec::new();
                    let mut active_edges: Vec<(usize, usize, usize)> = Vec::new();
                    for (i, u) in unlayered.iter().enumerate() {
                        if assigned[i].is_some() {
                            continue;
                        }
                        let (Some(bd), Some(id)) =
                            (u.backup_digest.as_deref(), u.installed_digest.as_deref())
                        else {
                            continue;
                        };
                        let u_id = *d_to_id.entry(bd).or_insert_with(|| {
                            let nid = adj.len();
                            adj.push(Vec::new());
                            nid
                        });
                        let v_id = *d_to_id.entry(id).or_insert_with(|| {
                            let nid = adj.len();
                            adj.push(Vec::new());
                            nid
                        });
                        adj[u_id].push((v_id, i));
                        active_edges.push((u_id, v_id, i));
                    }
                    let nv = adj.len();
                    let mut scc_id = vec![usize::MAX; nv];
                    let mut index = vec![usize::MAX; nv];
                    let mut lowlink = vec![0usize; nv];
                    let mut on_stack = vec![false; nv];
                    let mut tarjan_stack: Vec<usize> = Vec::new();
                    let mut next_index = 0usize;
                    let mut next_scc = 0usize;
                    let mut call_stack: Vec<(usize, usize)> = Vec::new();
                    for start in 0..nv {
                        if index[start] != usize::MAX {
                            continue;
                        }
                        index[start] = next_index;
                        lowlink[start] = next_index;
                        next_index += 1;
                        tarjan_stack.push(start);
                        on_stack[start] = true;
                        call_stack.push((start, 0));
                        while let Some((v_ref, next_e)) = call_stack.last_mut() {
                            let v = *v_ref;
                            if *next_e < adj[v].len() {
                                let (w, _) = adj[v][*next_e];
                                *next_e += 1;
                                if index[w] == usize::MAX {
                                    index[w] = next_index;
                                    lowlink[w] = next_index;
                                    next_index += 1;
                                    tarjan_stack.push(w);
                                    on_stack[w] = true;
                                    call_stack.push((w, 0));
                                } else if on_stack[w] {
                                    lowlink[v] = lowlink[v].min(index[w]);
                                }
                            } else {
                                call_stack.pop();
                                if lowlink[v] == index[v] {
                                    while let Some(w) = tarjan_stack.pop() {
                                        on_stack[w] = false;
                                        scc_id[w] = next_scc;
                                        if w == v {
                                            break;
                                        }
                                    }
                                    next_scc += 1;
                                }
                                if let Some(&(parent, _)) = call_stack.last() {
                                    lowlink[parent] = lowlink[parent].min(lowlink[v]);
                                }
                            }
                        }
                    }
                    let mut digest_scc: HashMap<&str, usize> =
                        HashMap::with_capacity(d_to_id.len());
                    for (d, vid) in d_to_id {
                        digest_scc.insert(d, scc_id[vid]);
                    }
                    let mut scc_edges: HashMap<usize, Vec<usize>> = HashMap::new();
                    for (u_id, v_id, ei) in active_edges {
                        if scc_id[u_id] == scc_id[v_id] {
                            scc_edges.entry(scc_id[u_id]).or_default().push(ei);
                        }
                    }
                    (digest_scc, scc_edges)
                };
                // Bidirectional BFS shortest path: always expands the smaller
                // frontier so disconnected hub-to-stub queries terminate in O(1).
                let shortest_path = |start_d: &str,
                                     end_d: &str,
                                     assigned: &[Option<usize>]|
                 -> Option<Vec<usize>> {
                    let mut fwd_parent: HashMap<&str, Option<(&str, usize)>> = HashMap::new();
                    let mut bwd_next: HashMap<&str, Option<(&str, usize)>> = HashMap::new();
                    let mut fwd_q = std::collections::VecDeque::new();
                    let mut bwd_q = std::collections::VecDeque::new();
                    fwd_parent.insert(start_d, None);
                    bwd_next.insert(end_d, None);
                    fwd_q.push_back(start_d);
                    bwd_q.push_back(end_d);
                    let mut meet: Option<&str> = None;
                    while !fwd_q.is_empty() && !bwd_q.is_empty() && meet.is_none() {
                        if fwd_q.len() < bwd_q.len()
                            || (fwd_q.len() == bwd_q.len() && fwd_parent.len() <= bwd_next.len())
                        {
                            let level_len = fwd_q.len();
                            for _ in 0..level_len {
                                let cur_d = fwd_q.pop_front().expect("checked level_len");
                                if let Some(nexts) = by_bak.get(cur_d) {
                                    for &j in nexts {
                                        if assigned[j].is_some() {
                                            continue;
                                        }
                                        let Some(next_d) = unlayered[j].installed_digest.as_deref()
                                        else {
                                            continue;
                                        };
                                        if let std::collections::hash_map::Entry::Vacant(e) =
                                            fwd_parent.entry(next_d)
                                        {
                                            e.insert(Some((cur_d, j)));
                                            if bwd_next.contains_key(next_d) {
                                                meet = Some(next_d);
                                                break;
                                            }
                                            fwd_q.push_back(next_d);
                                        }
                                    }
                                }
                                if meet.is_some() {
                                    break;
                                }
                            }
                        } else {
                            let level_len = bwd_q.len();
                            for _ in 0..level_len {
                                let cur_d = bwd_q.pop_front().expect("checked level_len");
                                if let Some(preds) = by_inst.get(cur_d) {
                                    for &j in preds {
                                        if assigned[j].is_some() {
                                            continue;
                                        }
                                        let Some(prev_d) = unlayered[j].backup_digest.as_deref()
                                        else {
                                            continue;
                                        };
                                        if let std::collections::hash_map::Entry::Vacant(e) =
                                            bwd_next.entry(prev_d)
                                        {
                                            e.insert(Some((cur_d, j)));
                                            if fwd_parent.contains_key(prev_d) {
                                                meet = Some(prev_d);
                                                break;
                                            }
                                            bwd_q.push_back(prev_d);
                                        }
                                    }
                                }
                                if meet.is_some() {
                                    break;
                                }
                            }
                        }
                    }
                    let meet_d = meet?;
                    let mut path = Vec::new();
                    let mut cur = meet_d;
                    while let Some(Some((prev_d, edge_idx))) = fwd_parent.get(cur) {
                        path.push(*edge_idx);
                        cur = prev_d;
                    }
                    path.reverse();
                    let mut cur = meet_d;
                    while let Some(Some((next_d, edge_idx))) = bwd_next.get(cur) {
                        path.push(*edge_idx);
                        cur = next_d;
                    }
                    Some(path)
                };

                let pinned_installed_digests: HashSet<&str> = pinned
                    .iter()
                    .filter_map(|p| p.installed_digest.as_deref())
                    .collect();

                let run_mixed_strategy = |allow_create_prefix_stop: bool,
                                          subtract_self_loops_from_budget: bool,
                                          cap_interior_to_gap: bool,
                                          skip_prefix_or_tail_sweep: bool|
                 -> Vec<LayerUnit> {
                    let mut assigned: Vec<Option<usize>> = vec![None; m];
                    let mut slot_assigned: Vec<Vec<usize>> =
                        (0..=k + 1).map(|_| Vec::new()).collect();
                    let mut unassigned_count = m;
                    let mark_slot =
                        |edges: Vec<usize>,
                         slot: usize,
                         assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            for i in edges {
                                if assigned[i].is_none() {
                                    assigned[i] = Some(slot);
                                    slot_assigned[slot].push(i);
                                    *unassigned_count -= 1;
                                }
                            }
                        };
                    let mut slot_bridge_vertices: Vec<Vec<&str>> =
                        (0..k).map(|_| Vec::new()).collect();
                    let mut failed_shortest: HashSet<(&str, &str)> = HashSet::new();

                    let reserve_minimal_prefix =
                        |prefix_budget: usize,
                         assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            let Some(first_bak) = pinned[0].backup_digest.as_deref() else {
                                return;
                            };
                            if *unassigned_count == 0
                                || prefix_budget == 0
                                || !by_inst.contains_key(first_bak)
                            {
                                return;
                            }
                            let mut digests_with_incoming: HashSet<&str> =
                                pinned_installed_digests.clone();
                            let mut unlayered_installed: HashSet<&str> = HashSet::new();
                            for (i, u) in unlayered.iter().enumerate() {
                                if assigned[i].is_none()
                                    && let Some(id) = u.installed_digest.as_deref()
                                {
                                    digests_with_incoming.insert(id);
                                    unlayered_installed.insert(id);
                                }
                            }
                            struct PrefixNode {
                                parent: Option<(usize, usize)>,
                                first_step_edge: Option<usize>,
                                returned_to_first_bak: bool,
                                distinct_verts: usize,
                                interior_loops: usize,
                            }
                            let mut nodes: Vec<PrefixNode> = vec![PrefixNode {
                                parent: None,
                                first_step_edge: None,
                                returned_to_first_bak: false,
                                distinct_verts: 1,
                                interior_loops: 0,
                            }];
                            let mut visited: HashSet<&str> = HashSet::new();
                            let mut first_bak_returns: usize = 0;
                            let max_first_bak_returns: usize =
                                if by_inst.get(first_bak).is_some_and(|p| p.len() <= 32) {
                                    8
                                } else {
                                    1
                                };
                            let mut q = std::collections::VecDeque::new();
                            visited.insert(first_bak);
                            q.push_back((0usize, first_bak, 0usize));
                            struct PrefixCandidate<'a> {
                                tier: u8,
                                depth_gap: usize,
                                depth: usize,
                                distinct_verts: usize,
                                sort_key: Option<&'a (String, PathBuf)>,
                                edge_idx: Option<usize>,
                                node_idx: usize,
                            }
                            let first_pinned_inst = pinned[0].installed_digest.as_deref();
                            let create_tier = |d: &str| -> u8 {
                                if Some(d) == disk_digest.as_deref()
                                    && !digests_with_incoming.contains(d)
                                {
                                    2
                                } else if !unlayered_installed.contains(d)
                                    && first_pinned_inst != Some(d)
                                {
                                    0
                                } else if native_create_digests.contains(d) {
                                    1
                                } else {
                                    2
                                }
                            };
                            let first_bak_loops = if subtract_self_loops_from_budget {
                                self_loops_by_digest.get(first_bak).map_or(0, Vec::len)
                            } else {
                                0
                            };
                            let first_bak_non_default_loops = if subtract_self_loops_from_budget {
                                self_loops_by_digest.get(first_bak).map_or(0, |ls| {
                                    ls.iter().filter(|u| u.has_non_default_backup_mode).count()
                                })
                            } else {
                                0
                            };
                            let mut best_cand: Option<PrefixCandidate<'_>> =
                                if allow_create_prefix_stop
                                    && unlayered_create_digests.contains(first_bak)
                                {
                                    Some(PrefixCandidate {
                                        tier: create_tier(first_bak),
                                        depth_gap: prefix_budget.saturating_sub(
                                            1usize
                                                .saturating_add(first_bak_loops)
                                                .min(prefix_budget),
                                        ),
                                        depth: 0,
                                        distinct_verts: 1,
                                        sort_key: None,
                                        edge_idx: None,
                                        node_idx: 0,
                                    })
                                } else {
                                    None
                                };
                            if first_bak_loops > 0 {
                                let loop_tier = if first_bak_non_default_loops > 0
                                    && first_bak_non_default_loops <= prefix_budget
                                {
                                    3
                                } else {
                                    4
                                };
                                let loop_cand = PrefixCandidate {
                                    tier: loop_tier,
                                    depth_gap: prefix_budget
                                        .saturating_sub(first_bak_loops.min(prefix_budget)),
                                    depth: 0,
                                    distinct_verts: 1,
                                    sort_key: None,
                                    edge_idx: None,
                                    node_idx: 0,
                                };
                                if best_cand.as_ref().is_none_or(|b| {
                                    (
                                        loop_cand.tier,
                                        loop_cand.depth_gap,
                                        loop_cand.depth,
                                        std::cmp::Reverse(loop_cand.distinct_verts),
                                        loop_cand.sort_key,
                                    ) < (
                                        b.tier,
                                        b.depth_gap,
                                        b.depth,
                                        std::cmp::Reverse(b.distinct_verts),
                                        b.sort_key,
                                    )
                                }) {
                                    best_cand = Some(loop_cand);
                                }
                            }
                            while let Some((node_idx, cur_d, depth)) = q.pop_front() {
                                if depth >= prefix_budget {
                                    continue;
                                }
                                let Some(preds) = by_inst.get(cur_d) else {
                                    continue;
                                };
                                let first_step_edge = nodes[node_idx].first_step_edge;
                                let node_returned = nodes[node_idx].returned_to_first_bak;
                                let node_distinct = nodes[node_idx].distinct_verts;
                                let node_interior_loops = nodes[node_idx].interior_loops;
                                let next_depth = depth + 1;
                                for &j in preds {
                                    if assigned[j].is_some() || Some(j) == first_step_edge {
                                        continue;
                                    }
                                    let extra_loops = |bd: &str| -> usize {
                                        if !subtract_self_loops_from_budget {
                                            return 0;
                                        }
                                        let bd_loops =
                                            self_loops_by_digest.get(bd).map_or(0, Vec::len);
                                        let base = if bd == first_bak {
                                            bd_loops
                                        } else {
                                            bd_loops.saturating_add(first_bak_loops)
                                        };
                                        base.saturating_add(node_interior_loops)
                                    };
                                    let (tier, eff_depth) = match unlayered[j]
                                        .backup_digest
                                        .as_deref()
                                    {
                                        None => (
                                            unlayered[j]
                                                .installed_digest
                                                .as_deref()
                                                .map_or(0, create_tier),
                                            next_depth
                                                .saturating_add(first_bak_loops)
                                                .saturating_add(node_interior_loops)
                                                .min(prefix_budget),
                                        ),
                                        Some(bd)
                                            if allow_create_prefix_stop
                                                && next_depth < prefix_budget
                                                && unlayered_create_digests.contains(bd) =>
                                        {
                                            (
                                                create_tier(bd),
                                                next_depth
                                                    .saturating_add(1)
                                                    .saturating_add(extra_loops(bd))
                                                    .min(prefix_budget),
                                            )
                                        }
                                        Some(bd) if !digests_with_incoming.contains(bd) => (
                                            1,
                                            next_depth
                                                .saturating_add(extra_loops(bd))
                                                .min(prefix_budget),
                                        ),
                                        Some(_) if unlayered[j].has_non_default_backup_mode => (
                                            3,
                                            next_depth
                                                .saturating_add(first_bak_loops)
                                                .saturating_add(node_interior_loops)
                                                .min(prefix_budget),
                                        ),
                                        Some(bd)
                                            if subtract_self_loops_from_budget
                                                && let Some(ls) = self_loops_by_digest.get(bd)
                                                && ls
                                                    .iter()
                                                    .any(|u| u.has_non_default_backup_mode)
                                                && next_depth.saturating_add(
                                                    ls.iter()
                                                        .filter(|u| u.has_non_default_backup_mode)
                                                        .count(),
                                                ) <= prefix_budget =>
                                        {
                                            (
                                                3,
                                                next_depth
                                                    .saturating_add(extra_loops(bd))
                                                    .min(prefix_budget),
                                            )
                                        }
                                        Some(bd) => (
                                            4,
                                            next_depth
                                                .saturating_add(extra_loops(bd))
                                                .min(prefix_budget),
                                        ),
                                    };
                                    let cand_distinct = match unlayered[j].backup_digest.as_deref()
                                    {
                                        Some(bd) if bd != first_bak => node_distinct + 1,
                                        _ => node_distinct,
                                    };
                                    let cand = PrefixCandidate {
                                        tier,
                                        depth_gap: prefix_budget.saturating_sub(eff_depth),
                                        depth: next_depth,
                                        distinct_verts: cand_distinct,
                                        sort_key: Some(&unlayered[j].sort_key),
                                        edge_idx: Some(j),
                                        node_idx,
                                    };
                                    if best_cand.as_ref().is_none_or(|b| {
                                        (
                                            cand.tier,
                                            cand.depth_gap,
                                            cand.depth,
                                            std::cmp::Reverse(cand.distinct_verts),
                                            cand.sort_key,
                                        ) < (
                                            b.tier,
                                            b.depth_gap,
                                            b.depth,
                                            std::cmp::Reverse(b.distinct_verts),
                                            b.sort_key,
                                        )
                                    }) {
                                        best_cand = Some(cand);
                                    }
                                    if let Some(bd) = unlayered[j].backup_digest.as_deref()
                                        && next_depth < prefix_budget
                                    {
                                        let (
                                            allow_push,
                                            child_returned,
                                            child_distinct,
                                            child_loops,
                                        ) = if bd == first_bak {
                                            if !node_returned
                                                && first_bak_returns < max_first_bak_returns
                                            {
                                                first_bak_returns += 1;
                                                (true, true, node_distinct, node_interior_loops)
                                            } else {
                                                (false, true, node_distinct, node_interior_loops)
                                            }
                                        } else if visited.insert(bd) {
                                            let add_loops = if subtract_self_loops_from_budget {
                                                self_loops_by_digest.get(bd).map_or(0, Vec::len)
                                            } else {
                                                0
                                            };
                                            (
                                                true,
                                                node_returned,
                                                node_distinct + 1,
                                                node_interior_loops.saturating_add(add_loops),
                                            )
                                        } else {
                                            (
                                                false,
                                                node_returned,
                                                node_distinct,
                                                node_interior_loops,
                                            )
                                        };
                                        if allow_push {
                                            let child_idx = nodes.len();
                                            nodes.push(PrefixNode {
                                                parent: Some((node_idx, j)),
                                                first_step_edge: first_step_edge.or(Some(j)),
                                                returned_to_first_bak: child_returned,
                                                distinct_verts: child_distinct,
                                                interior_loops: child_loops,
                                            });
                                            q.push_back((child_idx, bd, next_depth));
                                        }
                                    }
                                }
                            }
                            if let Some(best) = best_cand
                                && let Some(best_edge) = best.edge_idx
                            {
                                let mut path = vec![best_edge];
                                let mut cur_node = best.node_idx;
                                while let Some((parent_node, edge_idx)) = nodes[cur_node].parent {
                                    path.push(edge_idx);
                                    cur_node = parent_node;
                                }
                                mark_slot(path, 0, assigned, slot_assigned, unassigned_count);
                            }
                        };

                    let run_pass2 =
                        |assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            if *unassigned_count > 0
                                && let Some(last_d) = pinned[k - 1].installed_digest.as_deref()
                                && let Some(dd) = disk_digest.as_deref()
                                && last_d != dd
                                && by_bak.contains_key(last_d)
                                && by_inst.contains_key(dd)
                                && let Some(tail_bridge) = shortest_path(last_d, dd, assigned)
                            {
                                mark_slot(
                                    tail_bridge,
                                    k,
                                    assigned,
                                    slot_assigned,
                                    unassigned_count,
                                );
                            }
                        };

                    for s in 1..k {
                        if unassigned_count == 0 {
                            break;
                        }
                        if pinned[s - 1].installed_digest != pinned[s].backup_digest
                            && let (Some(left_d), Some(right_d)) = (
                                pinned[s - 1].installed_digest.as_deref(),
                                pinned[s].backup_digest.as_deref(),
                            )
                            && !failed_shortest.contains(&(left_d, right_d))
                            && by_bak.contains_key(left_d)
                            && by_inst.contains_key(right_d)
                        {
                            if let Some(bridge) = shortest_path(left_d, right_d, &assigned) {
                                let mut verts = Vec::with_capacity(bridge.len() + 1);
                                verts.push(left_d);
                                for &i in &bridge {
                                    if let Some(id) = unlayered[i].installed_digest.as_deref() {
                                        verts.push(id);
                                    }
                                }
                                slot_bridge_vertices[s] = verts;
                                mark_slot(
                                    bridge,
                                    s,
                                    &mut assigned,
                                    &mut slot_assigned,
                                    &mut unassigned_count,
                                );
                            } else {
                                failed_shortest.insert((left_d, right_d));
                            }
                        }
                    }
                    if !skip_prefix_or_tail_sweep
                        && let Some(first_layer) = pinned[0].existing_layer
                        && first_layer > 1
                    {
                        let budget = usize::try_from(first_layer - 1).unwrap_or(usize::MAX);
                        reserve_minimal_prefix(
                            budget,
                            &mut assigned,
                            &mut slot_assigned,
                            &mut unassigned_count,
                        );
                    }
                    run_pass2(&mut assigned, &mut slot_assigned, &mut unassigned_count);

                    let mut skipped_bridge_queries: HashMap<(usize, Vec<&str>), usize> =
                        HashMap::new();
                    let mut run_interior_cycles =
                        |allow_overflow: bool,
                         assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            if *unassigned_count == 0 {
                                return;
                            }
                            struct SccCache<'a> {
                                epoch: usize,
                                digest_scc: HashMap<&'a str, usize>,
                                scc_edges: HashMap<usize, Vec<usize>>,
                            }
                            let mut scc_cache: Option<SccCache<'_>> = None;
                            for s in 1..k {
                                if *unassigned_count == 0 {
                                    break;
                                }
                                let is_contiguous =
                                    pinned[s - 1].installed_digest == pinned[s].backup_digest;
                                let gap_cap = pinned[s].existing_layer.unwrap_or(0).saturating_sub(
                                    pinned[s - 1].existing_layer.unwrap_or(0).saturating_add(1),
                                );
                                let has_layer_gap = gap_cap > 0;
                                if !allow_overflow && is_contiguous && !has_layer_gap {
                                    continue;
                                }
                                let rem_cap = if !allow_overflow && cap_interior_to_gap {
                                    let used = slot_assigned[s].len() as u64;
                                    if used >= gap_cap {
                                        continue;
                                    }
                                    Some(usize::try_from(gap_cap - used).unwrap_or(usize::MAX))
                                } else {
                                    None
                                };
                                if !slot_bridge_vertices[s].is_empty() {
                                    // When capping to `rem_cap`, any bridge
                                    // vertex inside an unassigned SCC larger
                                    // than `rem_cap` guarantees overflow, so
                                    // skip the BFS in O(1).
                                    if let Some(cap) = rem_cap {
                                        if scc_cache
                                            .as_ref()
                                            .is_none_or(|cache| cache.epoch != *unassigned_count)
                                        {
                                            let (digest_scc, scc_edges) =
                                                compute_unassigned_sccs(assigned);
                                            scc_cache = Some(SccCache {
                                                epoch: *unassigned_count,
                                                digest_scc,
                                                scc_edges,
                                            });
                                        }
                                        if let Some(cache) = scc_cache.as_ref()
                                            && slot_bridge_vertices[s].iter().any(|&v| {
                                                cache
                                                    .digest_scc
                                                    .get(v)
                                                    .and_then(|sid| cache.scc_edges.get(sid))
                                                    .is_some_and(|e| e.len() > cap)
                                            })
                                        {
                                            continue;
                                        }
                                    }
                                    let qkey = (*unassigned_count, slot_bridge_vertices[s].clone());
                                    let cached_skip =
                                        skipped_bridge_queries.get(&qkey).is_some_and(|&len| {
                                            len == 0 || rem_cap.is_some_and(|cap| len > cap)
                                        });
                                    if !cached_skip {
                                        let edges = ranked_interior_edges(
                                            &slot_bridge_vertices[s],
                                            assigned,
                                        );
                                        if edges.is_empty()
                                            || rem_cap.is_some_and(|cap| edges.len() > cap)
                                        {
                                            skipped_bridge_queries.insert(qkey, edges.len());
                                        } else {
                                            let prev_unassigned = *unassigned_count;
                                            if let Some(cache) = scc_cache.as_mut()
                                                && cache.epoch == prev_unassigned
                                            {
                                                for &ei in &edges {
                                                    if let (Some(bd), Some(id)) = (
                                                        unlayered[ei].backup_digest.as_deref(),
                                                        unlayered[ei].installed_digest.as_deref(),
                                                    ) && let (Some(&s_b), Some(&s_i)) = (
                                                        cache.digest_scc.get(bd),
                                                        cache.digest_scc.get(id),
                                                    ) && s_b == s_i
                                                    {
                                                        cache.scc_edges.remove(&s_b);
                                                    }
                                                }
                                            }
                                            mark_slot(
                                                edges,
                                                s,
                                                assigned,
                                                slot_assigned,
                                                unassigned_count,
                                            );
                                            if let Some(cache) = scc_cache.as_mut()
                                                && cache.epoch == prev_unassigned
                                            {
                                                cache.epoch = *unassigned_count;
                                            }
                                        }
                                    }
                                    continue;
                                }
                                // Contiguous seam (`left_d == right_d`) or broken gap where
                                // Pass 1 proved no path `left_d ->* right_d`: every matching
                                // interior edge belongs to the SCC of `left_d` or `right_d`.
                                if scc_cache
                                    .as_ref()
                                    .is_none_or(|cache| cache.epoch != *unassigned_count)
                                {
                                    let (digest_scc, scc_edges) = compute_unassigned_sccs(assigned);
                                    scc_cache = Some(SccCache {
                                        epoch: *unassigned_count,
                                        digest_scc,
                                        scc_edges,
                                    });
                                }
                                let Some(cache) = scc_cache.as_mut() else {
                                    continue;
                                };
                                let mut taken_sids: Vec<usize> = Vec::new();
                                let mut total_len: usize = 0;
                                if let Some(left_d) = pinned[s - 1].installed_digest.as_deref()
                                    && let Some(&sid) = cache.digest_scc.get(left_d)
                                    && let Some(edges) = cache.scc_edges.get(&sid)
                                {
                                    taken_sids.push(sid);
                                    total_len += edges.len();
                                }
                                if !is_contiguous
                                    && let Some(right_d) = pinned[s].backup_digest.as_deref()
                                    && let Some(&sid) = cache.digest_scc.get(right_d)
                                    && !taken_sids.contains(&sid)
                                    && let Some(edges) = cache.scc_edges.get(&sid)
                                {
                                    taken_sids.push(sid);
                                    total_len += edges.len();
                                }
                                if total_len > 0 && rem_cap.is_none_or(|cap| total_len <= cap) {
                                    let mut seam_edges = Vec::with_capacity(total_len);
                                    for sid in taken_sids {
                                        if let Some(edges) = cache.scc_edges.remove(&sid) {
                                            seam_edges.extend(edges);
                                        }
                                    }
                                    mark_slot(
                                        seam_edges,
                                        s,
                                        assigned,
                                        slot_assigned,
                                        unassigned_count,
                                    );
                                    // Removing all intra-SCC edges of a maximal SCC
                                    // cannot alter any other SCC in the condensation DAG.
                                    cache.epoch = *unassigned_count;
                                }
                            }
                        };
                    let run_forward_tail =
                        |assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            if *unassigned_count == 0 {
                                return;
                            }
                            if skip_prefix_or_tail_sweep
                                && pinned[0].backup_digest.is_none()
                                && pinned[0].existing_layer.is_some_and(|l| l > 1)
                                && (!slot_assigned[k].is_empty()
                                    || pinned[k - 1].installed_digest == disk_digest)
                            {
                                return;
                            }
                            let mut tail_seeds: Vec<&str> = Vec::new();
                            if let Some(last_d) = pinned[k - 1].installed_digest.as_deref() {
                                tail_seeds.push(last_d);
                            }
                            for &i in &slot_assigned[k] {
                                if let Some(id) = unlayered[i].installed_digest.as_deref() {
                                    tail_seeds.push(id);
                                }
                            }
                            if !tail_seeds.is_empty() {
                                let edges = forward_reach_edges(&tail_seeds, assigned);
                                mark_slot(edges, k, assigned, slot_assigned, unassigned_count);
                            }
                        };
                    let run_prefix =
                        |assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            if *unassigned_count == 0 {
                                return;
                            }
                            let slot0_produced: HashSet<&str> = slot_assigned[0]
                                .iter()
                                .filter_map(|&i| unlayered[i].installed_digest.as_deref())
                                .collect();
                            let mut prefix_seeds: Vec<&str> = Vec::new();
                            if let Some(first_bak) = pinned[0].backup_digest.as_deref()
                                && (slot_assigned[0].is_empty()
                                    || pinned[0].backup_digest != disk_digest)
                            {
                                prefix_seeds.push(first_bak);
                            }
                            for &i in &slot_assigned[0] {
                                if let Some(bd) = unlayered[i].backup_digest.as_deref()
                                    && !(slot0_produced.contains(bd)
                                        && Some(bd) == disk_digest.as_deref())
                                {
                                    prefix_seeds.push(bd);
                                }
                            }
                            if !prefix_seeds.is_empty() {
                                let edges = backward_reach_edges(&prefix_seeds, assigned);
                                mark_slot(edges, 0, assigned, slot_assigned, unassigned_count);
                            }
                        };
                    let run_pass5 =
                        |assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            let slot_k_ends_at_disk = disk_digest.as_deref().is_some_and(|dd| {
                                let start_is_dd = usize::from(
                                    pinned[k - 1].installed_digest.as_deref() == Some(dd),
                                );
                                let in_deg = slot_assigned[k]
                                    .iter()
                                    .filter(|&&i| {
                                        unlayered[i].installed_digest.as_deref() == Some(dd)
                                    })
                                    .count();
                                let out_deg = slot_assigned[k]
                                    .iter()
                                    .filter(|&&i| unlayered[i].backup_digest.as_deref() == Some(dd))
                                    .count();
                                start_is_dd + in_deg > out_deg
                            });
                            if *unassigned_count > 0
                                && disk_digest.is_some()
                                && !slot_k_ends_at_disk
                                && let Some(dd) = disk_digest.as_deref()
                            {
                                let edges = backward_reach_edges(&[dd], assigned);
                                mark_slot(edges, k + 1, assigned, slot_assigned, unassigned_count);
                            }
                        };
                    let run_pass4b =
                        |assigned: &mut [Option<usize>],
                         slot_assigned: &mut [Vec<usize>],
                         unassigned_count: &mut usize| {
                            for s in 1..k {
                                if *unassigned_count == 0 {
                                    break;
                                }
                                if pinned[s - 1].installed_digest == pinned[s].backup_digest {
                                    continue;
                                }
                                let mut left_seeds: Vec<&str> = Vec::new();
                                let mut right_seeds: Vec<&str> = Vec::new();
                                if let Some(left_d) = pinned[s - 1].installed_digest.as_deref() {
                                    left_seeds.push(left_d);
                                }
                                if let Some(right_d) = pinned[s].backup_digest.as_deref() {
                                    right_seeds.push(right_d);
                                }
                                for &i in &slot_assigned[s] {
                                    if let Some(id) = unlayered[i].installed_digest.as_deref() {
                                        left_seeds.push(id);
                                    }
                                    if let Some(bd) = unlayered[i].backup_digest.as_deref() {
                                        right_seeds.push(bd);
                                    }
                                }
                                if !left_seeds.is_empty() {
                                    let edges = forward_reach_edges(&left_seeds, assigned);
                                    mark_slot(edges, s, assigned, slot_assigned, unassigned_count);
                                }
                                if !right_seeds.is_empty() {
                                    let edges = backward_reach_edges(&right_seeds, assigned);
                                    mark_slot(edges, s, assigned, slot_assigned, unassigned_count);
                                }
                            }
                        };

                    run_interior_cycles(
                        false,
                        &mut assigned,
                        &mut slot_assigned,
                        &mut unassigned_count,
                    );
                    run_forward_tail(&mut assigned, &mut slot_assigned, &mut unassigned_count);
                    run_pass5(&mut assigned, &mut slot_assigned, &mut unassigned_count);
                    run_prefix(&mut assigned, &mut slot_assigned, &mut unassigned_count);
                    run_pass4b(&mut assigned, &mut slot_assigned, &mut unassigned_count);

                    // Fallback for cycles anchored on consecutive contiguous
                    // interior seams that were not claimed by tails or prefixes,
                    // keeping them at their matching seam instead of below `pinned[0]`.
                    run_interior_cycles(
                        true,
                        &mut assigned,
                        &mut slot_assigned,
                        &mut unassigned_count,
                    );

                    // Pass 6: remaining disconnected dead units go before `pinned[0]`.
                    let mut slot_buckets: Vec<Vec<LayerUnit>> =
                        (0..=k + 1).map(|_| Vec::new()).collect();
                    for (i, u) in unlayered.iter().enumerate() {
                        let s = assigned[i].unwrap_or(0);
                        slot_buckets[s].push(u.clone());
                    }

                    let live_tail_bucket = slot_buckets.pop().expect("k + 1 bucket exists");
                    let has_live_tail = !live_tail_bucket.is_empty();
                    let mut combined: Vec<LayerUnit> = Vec::with_capacity(k + m);
                    let mut prev_slot_digest: Option<String> = None;
                    let mut prev_slot_is_create = false;
                    for (s, bucket) in slot_buckets.into_iter().enumerate() {
                        let target_owned: Option<String> = if s < k {
                            pinned.get(s).and_then(|p| p.backup_digest.clone())
                        } else if has_live_tail {
                            None
                        } else {
                            disk_digest.clone()
                        };
                        combined.extend(order_unlayered_units(
                            bucket,
                            prev_slot_digest.as_deref(),
                            prev_slot_is_create,
                            target_owned.as_deref(),
                            &unlayered_create_digests,
                            &non_default_loop_digests,
                        ));
                        if let Some(p) = pinned.get(s) {
                            prev_slot_digest = p.installed_digest.clone();
                            prev_slot_is_create = p.backup_digest.is_none();
                            combined.push(p.clone());
                        }
                    }
                    if has_live_tail {
                        combined.extend(order_unlayered_units(
                            live_tail_bucket,
                            None,
                            false,
                            disk_digest.as_deref(),
                            &unlayered_create_digests,
                            &non_default_loop_digests,
                        ));
                    }
                    combined
                };

                let first_pinned_above_1 = pinned[0].existing_layer.is_some_and(|l| l > 1);
                let try_create_prefix =
                    first_pinned_above_1 && !unlayered_create_digests.is_empty();
                let has_prefix_self_loop = first_pinned_above_1 && !self_loops_by_digest.is_empty();
                let first_pinned_needs_skip_strategy = first_pinned_above_1
                    && (pinned[0].has_non_default_backup_mode || pinned[0].backup_digest.is_none());
                let (mut best_ordered, mut best_score) =
                    eval_candidate(run_mixed_strategy(try_create_prefix, false, false, false));
                if let Some((exact_ord, exact_sc, _)) = exact_res
                    && exact_sc <= best_score
                {
                    best_ordered = exact_ord;
                    best_score = exact_sc;
                }
                if best_score != PERFECT_SCORE {
                    let mut tried = HashSet::from([(try_create_prefix, false, false, false)]);
                    for strategy in [
                        (try_create_prefix, has_prefix_self_loop, true, false),
                        (false, false, false, first_pinned_needs_skip_strategy),
                    ] {
                        let (
                            allow_create_prefix_stop,
                            subtract_self_loops_from_budget,
                            cap_interior_to_gap,
                            skip_prefix_or_tail_sweep,
                        ) = strategy;
                        if !tried.insert(strategy) {
                            continue;
                        }
                        let (cand, cand_score) = eval_candidate(run_mixed_strategy(
                            allow_create_prefix_stop,
                            subtract_self_loops_from_budget,
                            cap_interior_to_gap,
                            skip_prefix_or_tail_sweep,
                        ));
                        // Gap-capped interior deferral is only for finding
                        // unbroken causal histories; don't let it pull a
                        // parallel interior detour out of a pinned gap on
                        // broken-link histories.
                        if cap_interior_to_gap && cand_score.1 != 0 {
                            continue;
                        }
                        if cand_score < best_score {
                            best_ordered = cand;
                            best_score = cand_score;
                            if best_score == PERFECT_SCORE {
                                break;
                            }
                        }
                    }
                }
                best_ordered
            };

            // Preserve existing layer numbers when every already-layered unit
            // forms a prefix below all newly layered units; renumber cleanly
            // from 1 only when an unlayered unit inserted below an existing
            // layered unit.
            let mut seen_unlayered = false;
            let mut layered_after_unlayered = false;
            for u in &ordered {
                if u.existing_layer.is_none() {
                    seen_unlayered = true;
                } else if seen_unlayered {
                    layered_after_unlayered = true;
                    break;
                }
            }
            let mut next_layer = 0u64;
            for u in ordered {
                let assigned_layer =
                    if !layered_after_unlayered && let Some(existing) = u.existing_layer {
                        next_layer = next_layer.max(existing);
                        existing
                    } else {
                        next_layer = checked_next_layer(next_layer)?;
                        next_layer
                    };
                for r in u.entries {
                    match r {
                        EntryRef::Out(pkg, p) => {
                            if let Some(f) = other_packages
                                .get_mut(&pkg)
                                .and_then(|rec| rec.files.get_mut(&p))
                            {
                                f.layer = Some(assigned_layer);
                            }
                        }
                        EntryRef::Prev(idx, p) => {
                            if let Some(f) = previous_records[idx]
                                .as_mut()
                                .and_then(|rec| rec.files.get_mut(&p))
                            {
                                f.layer = Some(assigned_layer);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Computes the maximum layer among other active owners of the same physical
/// file across out-of-graph `other_packages` (O(1) via `other_owners_by_id`)
/// and in-graph `previous_records` (excluding `exclude_item_idx` and any
/// `(owner, path)` already transferred in Pass 1).
#[expect(
    clippy::too_many_arguments,
    reason = "computes layer stack metadata across out-of-graph and in-graph indexes"
)]
fn max_other_owner_layer(
    project_root_canonical: &Path,
    manifest_path: &Path,
    migrated_old_manifest_path: Option<&Path>,
    manifest_id: &str,
    exclude_item_idx: Option<usize>,
    planned_items: &[PlannedShadcnItem],
    graph_items: &[super::resolver::ResolvedShadcnItem],
    other_owners_by_id: &HashMap<String, Vec<(String, PathBuf)>>,
    other_packages: &std::collections::BTreeMap<String, AddedSourceRecord>,
    previous_records: &[Option<AddedSourceRecord>],
    prev_record_by_id: &[HashMap<String, Vec<PathBuf>>],
    transferred_from_in_pass1: &HashSet<(String, PathBuf)>,
) -> Result<u64, LpmError> {
    let mut max_layer = 0u64;
    if let Some(cands) = other_owners_by_id.get(manifest_id) {
        for (other_key, other_path) in cands {
            let Some(f) = other_packages
                .get(other_key)
                .and_then(|r| r.files.get(other_path))
            else {
                continue;
            };
            if f.action.is_none() {
                continue;
            }
            let same_file = other_path == manifest_path
                || migrated_old_manifest_path == Some(other_path.as_path())
                || same_physical_manifest_file(project_root_canonical, other_path, manifest_path)?;
            if same_file {
                max_layer = max_layer.max(f.layer.unwrap_or(0));
            }
        }
    }
    for (other_idx, prev_rec) in previous_records.iter().enumerate() {
        if exclude_item_idx == Some(other_idx) {
            continue;
        }
        let Some(rec) = prev_rec.as_ref() else {
            continue;
        };
        let Some(paths) = prev_record_by_id[other_idx].get(manifest_id) else {
            continue;
        };
        let other_owner_key = &graph_items[planned_items[other_idx].resolved_idx].key;
        for other_path in paths {
            if transferred_from_in_pass1.contains(&(other_owner_key.clone(), other_path.clone())) {
                continue;
            }
            let Some(f) = rec.files.get(other_path) else {
                continue;
            };
            if f.action.is_none() {
                continue;
            }
            let same_file = other_path == manifest_path
                || migrated_old_manifest_path == Some(other_path.as_path())
                || same_physical_manifest_file(project_root_canonical, other_path, manifest_path)?;
            if same_file {
                max_layer = max_layer.max(f.layer.unwrap_or(0));
            }
        }
    }
    Ok(max_layer)
}

#[derive(Clone)]
struct BatchDropEntry {
    item_idx: usize,
    owner_key: String,
    manifest_path: PathBuf,
    file: AddedSourceFile,
    has_local_backup: Option<bool>,
}

enum BatchReduceAction<'a> {
    Transfer {
        src_key: &'a str,
        src_path: &'a Path,
        src_file: &'a AddedSourceFile,
        src_has_local_backup: Option<bool>,
        dst_key: &'a str,
        dst_path: &'a Path,
        dst_file: &'a mut AddedSourceFile,
        dst_has_local_backup: &'a mut Option<bool>,
    },
    Downgrade {
        dst_key: &'a str,
        dst_path: &'a Path,
        dst_file: &'a mut AddedSourceFile,
        dst_has_local_backup: &'a mut Option<bool>,
    },
}

/// Shared layer-ordered reduction for multiple in-graph items dropping the same
/// physical stale file (used identically by dry-run preview and real delivery).
fn reduce_batch_dropped_layers<F>(
    entries: &mut Vec<BatchDropEntry>,
    mut on_action: F,
) -> Result<Vec<(usize, PathBuf)>, LpmError>
where
    F: FnMut(BatchReduceAction<'_>) -> Result<(), LpmError>,
{
    let mut dropped: Vec<(usize, PathBuf)> = Vec::new();
    while entries.len() > 1 {
        let mut order: Vec<usize> = (0..entries.len()).collect();
        order.sort_by(|&a, &b| {
            let ea = &entries[a];
            let eb = &entries[b];
            let la = ea.file.layer.unwrap_or(0);
            let lb = eb.file.layer.unwrap_or(0);
            let ow_a = u8::from(ea.file.action == Some(AddedSourceFileAction::Overwrite));
            let ow_b = u8::from(eb.file.action == Some(AddedSourceFileAction::Overwrite));
            (la, ow_a, &ea.owner_key, &ea.manifest_path).cmp(&(
                lb,
                ow_b,
                &eb.owner_key,
                &eb.manifest_path,
            ))
        });

        let mut progressed = false;
        for pos in order {
            let Some(action) = entries[pos].file.action else {
                continue;
            };
            let my_layer = entries[pos].file.layer.unwrap_or(0);

            // Case A: another entry remains at the exact same layer.
            let same_layer_peers: Vec<usize> = (0..entries.len())
                .filter(|&i| {
                    i != pos
                        && entries[i].file.action.is_some()
                        && entries[i].file.layer.unwrap_or(0) == my_layer
                })
                .collect();
            if !same_layer_peers.is_empty() {
                match action {
                    AddedSourceFileAction::Create => {
                        let removed = entries.remove(pos);
                        dropped.push((removed.item_idx, removed.manifest_path));
                        progressed = true;
                        break;
                    }
                    AddedSourceFileAction::Overwrite => {
                        let peer = same_layer_peers
                            .iter()
                            .copied()
                            .filter(|&i| {
                                entries[i].file.action == Some(AddedSourceFileAction::Create)
                            })
                            .min_by(|&a, &b| {
                                (&entries[a].owner_key, &entries[a].manifest_path)
                                    .cmp(&(&entries[b].owner_key, &entries[b].manifest_path))
                            })
                            .or_else(|| {
                                same_layer_peers
                                    .iter()
                                    .copied()
                                    .filter(|&i| {
                                        entries[i].file.action
                                            == Some(AddedSourceFileAction::Overwrite)
                                            && entries[i].file.backup_digest
                                                == entries[pos].file.backup_digest
                                    })
                                    .min_by(|&a, &b| {
                                        (&entries[a].owner_key, &entries[a].manifest_path).cmp(&(
                                            &entries[b].owner_key,
                                            &entries[b].manifest_path,
                                        ))
                                    })
                            });
                        if let Some(peer_pos) = peer {
                            let src = entries[pos].clone();
                            let dst_key = entries[peer_pos].owner_key.clone();
                            let dst_path = entries[peer_pos].manifest_path.clone();
                            let dst_entry = &mut entries[peer_pos];
                            on_action(BatchReduceAction::Transfer {
                                src_key: &src.owner_key,
                                src_path: &src.manifest_path,
                                src_file: &src.file,
                                src_has_local_backup: src.has_local_backup,
                                dst_key: &dst_key,
                                dst_path: &dst_path,
                                dst_file: &mut dst_entry.file,
                                dst_has_local_backup: &mut dst_entry.has_local_backup,
                            })?;
                            entries.remove(pos);
                            dropped.push((src.item_idx, src.manifest_path));
                            progressed = true;
                            break;
                        }
                        continue;
                    }
                }
            }

            // Case B: splice into the unique Overwrite at the next strictly
            // higher layer when no manual edit separates the layers.
            let next_layer = (0..entries.len())
                .filter(|&i| {
                    i != pos
                        && entries[i].file.action.is_some()
                        && entries[i].file.layer.unwrap_or(0) > my_layer
                })
                .map(|i| entries[i].file.layer.unwrap_or(0))
                .min();
            let Some(next_l) = next_layer else {
                continue;
            };
            let next_overwrites: Vec<usize> = (0..entries.len())
                .filter(|&i| {
                    i != pos
                        && entries[i].file.action == Some(AddedSourceFileAction::Overwrite)
                        && entries[i].file.layer.unwrap_or(0) == next_l
                })
                .collect();
            if next_overwrites.len() != 1 {
                continue;
            }
            let succ_pos = next_overwrites[0];
            if entries[succ_pos].file.backup_digest == entries[pos].file.installed_digest {
                match action {
                    AddedSourceFileAction::Create => {
                        let dst_key = entries[succ_pos].owner_key.clone();
                        let dst_path = entries[succ_pos].manifest_path.clone();
                        let dst_entry = &mut entries[succ_pos];
                        on_action(BatchReduceAction::Downgrade {
                            dst_key: &dst_key,
                            dst_path: &dst_path,
                            dst_file: &mut dst_entry.file,
                            dst_has_local_backup: &mut dst_entry.has_local_backup,
                        })?;
                        let removed = entries.remove(pos);
                        dropped.push((removed.item_idx, removed.manifest_path));
                        progressed = true;
                        break;
                    }
                    AddedSourceFileAction::Overwrite => {
                        let src = entries[pos].clone();
                        let dst_key = entries[succ_pos].owner_key.clone();
                        let dst_path = entries[succ_pos].manifest_path.clone();
                        let dst_entry = &mut entries[succ_pos];
                        on_action(BatchReduceAction::Transfer {
                            src_key: &src.owner_key,
                            src_path: &src.manifest_path,
                            src_file: &src.file,
                            src_has_local_backup: src.has_local_backup,
                            dst_key: &dst_key,
                            dst_path: &dst_path,
                            dst_file: &mut dst_entry.file,
                            dst_has_local_backup: &mut dst_entry.has_local_backup,
                        })?;
                        entries.remove(pos);
                        dropped.push((src.item_idx, src.manifest_path));
                        progressed = true;
                        break;
                    }
                }
            } else if action == AddedSourceFileAction::Overwrite
                && entries[succ_pos].file.backup_digest == entries[pos].file.backup_digest
            {
                let src = entries[pos].clone();
                let dst_key = entries[succ_pos].owner_key.clone();
                let dst_path = entries[succ_pos].manifest_path.clone();
                let dst_entry = &mut entries[succ_pos];
                on_action(BatchReduceAction::Transfer {
                    src_key: &src.owner_key,
                    src_path: &src.manifest_path,
                    src_file: &src.file,
                    src_has_local_backup: src.has_local_backup,
                    dst_key: &dst_key,
                    dst_path: &dst_path,
                    dst_file: &mut dst_entry.file,
                    dst_has_local_backup: &mut dst_entry.has_local_backup,
                })?;
                entries.remove(pos);
                dropped.push((src.item_idx, src.manifest_path));
                progressed = true;
                break;
            }
        }
        if !progressed {
            break;
        }
    }
    Ok(dropped)
}

fn build_previous_graph_file_indexes(
    planned_items: &[PlannedShadcnItem],
    graph_items: &[super::resolver::ResolvedShadcnItem],
    previous_records: &[Option<AddedSourceRecord>],
    other_packages: &std::collections::BTreeMap<String, AddedSourceRecord>,
) -> PreviousGraphFileIndexes {
    let mut out_of_graph_layers_by_id: HashMap<String, Vec<(PathBuf, u64)>> = HashMap::new();
    for rec in other_packages.values() {
        for (path, file) in &rec.files {
            if file.action.is_some() {
                out_of_graph_layers_by_id
                    .entry(portable_manifest_identity(path))
                    .or_default()
                    .push((path.clone(), file.layer.unwrap_or(0)));
            }
        }
    }

    let mut by_path: HashMap<PathBuf, Vec<(String, AddedSourceFile)>> = HashMap::new();
    let mut by_id: HashMap<String, Vec<(PathBuf, String, AddedSourceFile)>> = HashMap::new();
    for (planned, prev) in planned_items.iter().zip(previous_records.iter()) {
        let Some(rec) = prev.as_ref() else {
            continue;
        };
        let owner_key = &graph_items[planned.resolved_idx].key;
        for (path, file) in &rec.files {
            by_path
                .entry(path.clone())
                .or_default()
                .push((owner_key.clone(), file.clone()));
            by_id
                .entry(portable_manifest_identity(path))
                .or_default()
                .push((path.clone(), owner_key.clone(), file.clone()));
        }
    }
    PreviousGraphFileIndexes {
        by_path,
        by_id,
        out_of_graph_layers_by_id,
    }
}

/// Transfers backup provenance between two `Overwrite` records protecting the
/// exact same original digest (`dst_file.backup_digest == src_file.backup_digest`).
/// Validates BOTH records before modifying backups, preserves an existing valid
/// local backup on `dst_file`, merges `backup_mode`, and retires `src_file`'s
/// redundant local backup.
#[expect(
    clippy::too_many_arguments,
    reason = "same-backup overwrite handoff validates both source and destination provenance and updates backup files"
)]
fn transfer_same_backup_overwrite_provenance(
    project_root_canonical: &Path,
    src_owner: &str,
    dst_owner: &str,
    src_manifest_path: &Path,
    dst_manifest_path: &Path,
    src_file: &AddedSourceFile,
    dst_file: &mut AddedSourceFile,
    tx: &mut crate::manifest_tx::ManifestTransaction,
    obsolete_backups: &mut Vec<PathBuf>,
) -> Result<(), LpmError> {
    let (_, src_bp, src_bd, src_bm) = validate_previous_file_provenance(
        project_root_canonical,
        src_owner,
        src_manifest_path,
        src_file,
    )?;
    let (_, dst_bp, dst_bd, dst_bm) = validate_previous_file_provenance(
        project_root_canonical,
        dst_owner,
        dst_manifest_path,
        dst_file,
    )?;
    let (Some(src_rel), Some(src_digest)) = (src_bp, src_bd) else {
        return Err(LpmError::SourcePackage(format!(
            "source state for '{}' is missing its overwrite backup",
            src_manifest_path.display()
        )));
    };
    let (Some(dst_rel), Some(dst_digest)) = (dst_bp, dst_bd) else {
        return Err(LpmError::SourcePackage(format!(
            "source state for '{}' is missing its overwrite backup",
            dst_manifest_path.display()
        )));
    };
    let prefer_src_mode =
        dst_file.layer > src_file.layer && dst_file.backup_digest == src_file.installed_digest;
    let dst_has_local = crate::added_sources_state::local_backup(
        project_root_canonical,
        &dst_rel,
        Some(dst_digest.as_str()),
    )?
    .is_some();
    if dst_has_local {
        if let Some(src_abs) = crate::added_sources_state::local_backup(
            project_root_canonical,
            &src_rel,
            Some(src_digest.as_str()),
        )? {
            let dst_abs = project_root_canonical.join(&dst_rel);
            if src_abs != dst_abs {
                obsolete_backups.push(src_abs);
            }
        }
        dst_file.backup_mode = if prefer_src_mode {
            src_bm.or(dst_bm)
        } else {
            dst_bm.or(src_bm)
        };
        return Ok(());
    }
    let dst_src = dst_file.source.clone();
    let adopted = transfer_file_provenance(
        project_root_canonical,
        src_owner,
        dst_owner,
        src_manifest_path,
        dst_manifest_path,
        dst_src.as_deref(),
        src_file,
        tx,
        obsolete_backups,
    )?;
    dst_file.action = adopted.action;
    dst_file.backup_path = adopted.backup_path;
    dst_file.backup_digest = adopted.backup_digest;
    dst_file.backup_mode = if prefer_src_mode {
        adopted.backup_mode.or(dst_bm)
    } else {
        dst_bm.or(adopted.backup_mode)
    };
    Ok(())
}

/// Transfers ownership and overwrite backup provenance when an update moves a
/// file from one item in the shadcn graph (`old_owner`) to another (`new_owner`).
#[expect(
    clippy::too_many_arguments,
    reason = "provenance transfer requires project root, old/new owner keys, file metadata, and transaction handles"
)]
pub(crate) fn transfer_file_provenance(
    project_root_canonical: &Path,
    old_owner: &str,
    new_owner: &str,
    old_manifest_path: &Path,
    new_manifest_path: &Path,
    new_source_path: Option<&Path>,
    old_file: &AddedSourceFile,
    tx: &mut crate::manifest_tx::ManifestTransaction,
    obsolete_backups: &mut Vec<PathBuf>,
) -> Result<AddedSourceFile, LpmError> {
    let action = old_file.action.ok_or_else(|| {
        LpmError::SourcePackage(format!(
            "source state for '{}' has no delivery action",
            old_manifest_path.display()
        ))
    })?;
    let (new_backup_path, backup_digest, backup_mode) = match action {
        AddedSourceFileAction::Create => {
            if old_file.backup_path.is_some()
                || old_file.backup_digest.is_some()
                || old_file.backup_mode.is_some()
            {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has backup metadata without overwrite ownership",
                    old_manifest_path.display()
                )));
            }
            (None, None, None)
        }
        AddedSourceFileAction::Overwrite => {
            if old_file.backup_mode.is_some_and(|mode| mode & !0o7777 != 0) {
                return Err(LpmError::SourcePackage(format!(
                    "source state for '{}' has an invalid backup mode",
                    old_manifest_path.display()
                )));
            }
            let recorded_backup = old_file.backup_path.as_deref().ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "source state for '{}' is missing its overwrite backup",
                    old_manifest_path.display()
                ))
            })?;
            let old_rel = crate::added_sources_state::validate_recorded_backup_path(
                old_owner,
                old_manifest_path,
                recorded_backup,
            )?;
            let backup_digest = old_file.backup_digest.clone().ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "source overwrite backup '{}' has no recorded backup integrity",
                    old_rel.display()
                ))
            })?;
            let old_abs = project_root_canonical.join(&old_rel);
            let new_rel =
                crate::added_sources_state::backup_path_for_file(new_owner, new_manifest_path);
            let new_abs = project_root_canonical.join(&new_rel);
            if new_abs != old_abs {
                let old_local = crate::added_sources_state::local_backup(
                    project_root_canonical,
                    &old_rel,
                    Some(backup_digest.as_str()),
                )?;
                if let Some(old_abs_here) = old_local {
                    if let Some(parent) = new_abs.parent() {
                        let backup_dirs = directories_to_create(project_root_canonical, parent);
                        crate::install_recovery::record_source_directories(&backup_dirs)?;
                        tx.remove_dirs_on_rollback(backup_dirs);
                    }
                    tx.snapshot_optional_path(&new_abs).map_err(LpmError::Io)?;
                    crate::added_sources_state::write_backup(
                        project_root_canonical,
                        &new_rel,
                        &old_abs_here,
                    )?;
                    tx.restore_only_if_current(&new_abs).map_err(LpmError::Io)?;
                    obsolete_backups.push(old_abs);
                } else if let Some(backup_dir_abs) =
                    ensure_real_backup_directory(project_root_canonical)?
                    && new_abs.parent() == Some(backup_dir_abs.as_path())
                    && let Ok(meta) = new_abs.symlink_metadata()
                    && !lpm_common::is_symlink_or_junction(&meta)
                    && meta.is_file()
                    && crate::added_sources_state::digest_file(&new_abs)? != backup_digest
                {
                    tx.snapshot_optional_path(&new_abs).map_err(LpmError::Io)?;
                    crate::install_recovery::remove_source(&new_abs).map_err(LpmError::Io)?;
                    tx.restore_only_if_current(&new_abs).map_err(LpmError::Io)?;
                }
            }
            (Some(new_rel), Some(backup_digest), old_file.backup_mode)
        }
    };
    Ok(AddedSourceFile {
        source: new_source_path.map(Path::to_path_buf),
        installed_digest: old_file.installed_digest.clone(),
        action: Some(action),
        backup_path: new_backup_path,
        backup_digest,
        backup_mode,
        layer: old_file.layer,
    })
}

pub(crate) fn portable_manifest_identity(path: &Path) -> String {
    lpm_common::project_git::folded_path_key(path)
}

pub(crate) fn same_physical_manifest_file(
    canonical_project: &Path,
    path_a: &Path,
    path_b: &Path,
) -> Result<bool, LpmError> {
    if path_a == path_b {
        return Ok(true);
    }
    if portable_manifest_identity(path_a) != portable_manifest_identity(path_b) {
        return Ok(false);
    }
    let abs_a = canonical_project.join(path_a);
    let abs_b = canonical_project.join(path_b);
    if classify_existing_alias(&abs_a, &abs_b)?.is_some() {
        return Ok(true);
    }
    Ok(lpm_common::project_git::missing_paths_alias(&abs_a, &abs_b))
}

fn paths_refer_to_same_regular_file(a: &Path, b: &Path) -> bool {
    let Ok(meta_a) = std::fs::symlink_metadata(a) else {
        return false;
    };
    let Ok(meta_b) = std::fs::symlink_metadata(b) else {
        return false;
    };
    if lpm_common::is_symlink_or_junction(&meta_a)
        || !meta_a.is_file()
        || lpm_common::is_symlink_or_junction(&meta_b)
        || !meta_b.is_file()
    {
        return false;
    }
    same_file::is_same_file(a, b).unwrap_or(false)
}

#[derive(Clone, PartialEq, Eq)]
enum ExistingAliasKind {
    /// File needs an in-place case-only rename from `actual_disk_abs` to `dest_path`.
    NeedsRename { actual_disk_abs: PathBuf },
    /// File is already at `dest_path`'s exact spelling on disk.
    AlreadyAtDestSpelling,
}

/// Classifies two paths with the same folded+NFC identity when `dest_path`
/// already exists on disk. Propagates `read_dir` I/O errors (instead of
/// returning `Ok(None)`, which could leave the old spelling eligible for Pass 2
/// stale deletion) and rejects distinct parent directories and distinct
/// same-directory hard links (where BOTH exact names appear in `read_dir`).
fn classify_existing_alias(
    old_abs: &Path,
    dest_path: &Path,
) -> Result<Option<ExistingAliasKind>, LpmError> {
    if !paths_refer_to_same_regular_file(old_abs, dest_path) {
        return Ok(None);
    }
    let (Some(old_parent), Some(dest_parent)) = (old_abs.parent(), dest_path.parent()) else {
        return Ok(None);
    };
    if !same_file::is_same_file(old_parent, dest_parent).unwrap_or(false) {
        return Ok(None);
    }
    let (Some(old_name), Some(dest_name)) = (old_abs.file_name(), dest_path.file_name()) else {
        return Ok(None);
    };
    if old_name == dest_name {
        return Ok(Some(ExistingAliasKind::AlreadyAtDestSpelling));
    }
    let entries = std::fs::read_dir(dest_parent).map_err(LpmError::Io)?;
    let mut has_exact_old = false;
    let mut has_exact_dest = false;
    let mut actual_disk_abs: Option<PathBuf> = None;
    let dest_id = portable_manifest_identity(Path::new(dest_name));
    for entry in entries {
        let entry = entry.map_err(LpmError::Io)?;
        let name = entry.file_name();
        if name == old_name {
            has_exact_old = true;
        }
        if name == dest_name {
            has_exact_dest = true;
        }
        if actual_disk_abs.is_none() && portable_manifest_identity(Path::new(&name)) == dest_id {
            let candidate_abs = dest_parent.join(&name);
            if paths_refer_to_same_regular_file(&candidate_abs, dest_path) {
                actual_disk_abs = Some(candidate_abs);
            }
        }
    }
    if has_exact_old && has_exact_dest {
        // Both spellings exist simultaneously as distinct hard links.
        return Ok(None);
    }
    if !has_exact_old && has_exact_dest {
        return Ok(Some(ExistingAliasKind::AlreadyAtDestSpelling));
    }
    let actual_disk_abs = if has_exact_old {
        old_abs.to_path_buf()
    } else {
        actual_disk_abs.unwrap_or_else(|| old_abs.to_path_buf())
    };
    Ok(Some(ExistingAliasKind::NeedsRename { actual_disk_abs }))
}

/// Strict case-and-NFC-only equality (does NOT strip default-ignorable code
/// points like U+200B, so distinct filenames such as `foo\u{200b}.ts` and
/// `foo.ts` are never equated when checking case-sensitive pre-renames).
fn case_or_nfc_only_equal(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    let (Some(a_str), Some(b_str)) = (a.to_str(), b.to_str()) else {
        return false;
    };
    let normalize = |s: &str| {
        let nfc = lpm_common::names::composed(s);
        lpm_common::names::composed(&nfc.to_lowercase()).into_owned()
    };
    normalize(a_str) == normalize(b_str)
}

/// On case-sensitive filesystems (Linux), detects a file that was locally
/// renamed in-place (`mv foo.tsx Foo.tsx`) before an upstream rename to `Foo.tsx`:
/// `old_abs` is `NotFound`, both paths share the same parent directory, their
/// filenames differ ONLY by Unicode case or NFC/NFD normalization, and
/// `dest_path`'s content still matches the tracked `installed_digest`.
fn is_case_sensitive_prerenamed_managed_file(
    old_abs: &Path,
    dest_path: &Path,
    candidate_file: &AddedSourceFile,
    dest_digest_cache: &mut Option<Option<String>>,
) -> bool {
    let (Some(old_name), Some(dest_name)) = (old_abs.file_name(), dest_path.file_name()) else {
        return false;
    };
    if !case_or_nfc_only_equal(old_name, dest_name) {
        return false;
    }
    if !matches!(
        std::fs::symlink_metadata(old_abs),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    ) {
        return false;
    }
    let (Some(old_parent), Some(dest_parent)) = (old_abs.parent(), dest_path.parent()) else {
        return false;
    };
    if !same_file::is_same_file(old_parent, dest_parent).unwrap_or(false) {
        return false;
    }
    let digest = dest_digest_cache
        .get_or_insert_with(|| crate::added_sources_state::digest_file(dest_path).ok());
    plan::managed_file_matches(Some(candidate_file), digest.as_deref())
}

fn file_matches_expected_sha256(path: &Path, expected_len: u64, expected_sha256: [u8; 32]) -> bool {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;

    let Ok(file) = lpm_common::open_nofollow(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() || meta.len() != expected_len {
        return false;
    }
    let mut reader = file.take(expected_len.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > expected_len {
                    return false;
                }
                hasher.update(&buf[..n]);
            }
            Err(_) => return false,
        }
    }
    total == expected_len && hasher.finalize().as_slice() == expected_sha256
}

fn rename_case_only_with_rollback(
    old_abs: &Path,
    dest_path: &Path,
    expected_bytes: Option<&[u8]>,
    tx: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<(), LpmError> {
    if !paths_refer_to_same_regular_file(old_abs, dest_path) {
        return Err(LpmError::SourcePackage(format!(
            "cannot apply case-only rename from '{}' to '{}': paths do not alias the same regular file",
            old_abs.display(),
            dest_path.display()
        )));
    }
    std::fs::rename(old_abs, dest_path).map_err(LpmError::Io)?;
    let rollback_from = dest_path.to_path_buf();
    let rollback_to = old_abs.to_path_buf();
    let expected_fingerprint = expected_bytes.map(|bytes| {
        use sha2::{Digest as _, Sha256};
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        (bytes.len() as u64, digest)
    });
    tx.on_rollback(move || {
        if !paths_refer_to_same_regular_file(&rollback_from, &rollback_to) {
            return;
        }
        if let Some((expected_len, expected_sha256)) = expected_fingerprint
            && !file_matches_expected_sha256(&rollback_from, expected_len, expected_sha256)
        {
            return;
        }
        let _ = std::fs::rename(&rollback_from, &rollback_to);
    });
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
enum PreviousFileMatchKind {
    Exact,
    /// Needs an in-place rename from the actual on-disk relative path to `manifest_path`.
    SameFileNeedsRename(PathBuf),
    SameFileAlreadyRenamed,
    MissingCaseAlias,
}

fn find_previous_file_for_dest<'a>(
    project_root_canonical: &Path,
    record: &'a AddedSourceRecord,
    record_by_id: &HashMap<String, Vec<PathBuf>>,
    graph_declared_manifest_paths: &HashSet<PathBuf>,
    manifest_path: &Path,
    dest_path: &Path,
) -> Result<Option<(&'a PathBuf, &'a AddedSourceFile, PreviousFileMatchKind)>, LpmError> {
    if let Some((k, v)) = record.files.get_key_value(manifest_path) {
        return Ok(Some((k, v, PreviousFileMatchKind::Exact)));
    }
    let target_id = portable_manifest_identity(manifest_path);
    let Some(bucket) = record_by_id.get(&target_id) else {
        return Ok(None);
    };
    match std::fs::symlink_metadata(dest_path) {
        Ok(meta) if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() => {
            let mut dest_digest_cache: Option<Option<String>> = None;
            for candidate in bucket {
                if graph_declared_manifest_paths.contains(candidate) {
                    continue;
                }
                let old_abs = project_root_canonical.join(candidate);
                if let Some(alias_kind) = classify_existing_alias(&old_abs, dest_path)?
                    && let Some((k, v)) = record.files.get_key_value(candidate)
                {
                    let match_kind = match alias_kind {
                        ExistingAliasKind::NeedsRename { actual_disk_abs } => {
                            PreviousFileMatchKind::SameFileNeedsRename(
                                crate::added_sources_state::manifest_path_for_file(
                                    project_root_canonical,
                                    &actual_disk_abs,
                                ),
                            )
                        }
                        ExistingAliasKind::AlreadyAtDestSpelling => {
                            PreviousFileMatchKind::SameFileAlreadyRenamed
                        }
                    };
                    return Ok(Some((k, v, match_kind)));
                }
                if let Some((k, v)) = record.files.get_key_value(candidate)
                    && is_case_sensitive_prerenamed_managed_file(
                        &old_abs,
                        dest_path,
                        v,
                        &mut dest_digest_cache,
                    )
                {
                    return Ok(Some((k, v, PreviousFileMatchKind::SameFileAlreadyRenamed)));
                }
            }
            Ok(None)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for candidate in bucket {
                if graph_declared_manifest_paths.contains(candidate) {
                    continue;
                }
                if same_physical_manifest_file(project_root_canonical, candidate, manifest_path)?
                    && let Some((k, v)) = record.files.get_key_value(candidate)
                {
                    return Ok(Some((k, v, PreviousFileMatchKind::MissingCaseAlias)));
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn find_transferred_previous_file(
    project_root_canonical: &Path,
    current_owner: &str,
    indexes: &PreviousGraphFileIndexes,
    graph_declared_manifest_paths: &HashSet<PathBuf>,
    manifest_path: &Path,
    dest_path: &Path,
) -> Result<Option<(PathBuf, String, AddedSourceFile, PreviousFileMatchKind)>, LpmError> {
    let target_id = portable_manifest_identity(manifest_path);
    if !indexes.by_path.contains_key(manifest_path) && !indexes.by_id.contains_key(&target_id) {
        return Ok(None);
    }
    let rank_candidate = |owner: &str, file: &AddedSourceFile, disk_digest: Option<&str>| {
        let inactive = u8::from(file.action.is_none());
        let layer_desc = std::cmp::Reverse(file.layer.unwrap_or(0));
        let disk_mismatch =
            u8::from(disk_digest.is_some() && file.installed_digest.as_deref() != disk_digest);
        let non_overwrite = u8::from(file.action != Some(AddedSourceFileAction::Overwrite));
        (
            inactive,
            layer_desc,
            disk_mismatch,
            non_overwrite,
            owner.to_string(),
        )
    };
    let is_shadowed_out_of_graph =
        |path: &Path, file: &AddedSourceFile| -> Result<bool, LpmError> {
            let my_layer = file.layer.unwrap_or(0);
            let Some(entries) = indexes
                .out_of_graph_layers_by_id
                .get(&portable_manifest_identity(path))
            else {
                return Ok(false);
            };
            for (other_path, other_layer) in entries {
                if *other_layer > my_layer
                    && same_physical_manifest_file(project_root_canonical, other_path, path)?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        };

    let dest_meta = std::fs::symlink_metadata(dest_path);
    let disk_digest = match &dest_meta {
        Ok(meta) if !lpm_common::is_symlink_or_junction(meta) && meta.is_file() => {
            crate::added_sources_state::digest_file(dest_path).ok()
        }
        _ => None,
    };
    let mut matches: Vec<(PathBuf, String, AddedSourceFile, PreviousFileMatchKind)> = Vec::new();
    if let Some(entries) = indexes.by_path.get(manifest_path) {
        for (owner, file) in entries {
            if owner != current_owner && !is_shadowed_out_of_graph(manifest_path, file)? {
                matches.push((
                    manifest_path.to_path_buf(),
                    owner.clone(),
                    file.clone(),
                    PreviousFileMatchKind::Exact,
                ));
            }
        }
    }
    if let Some(bucket) = indexes.by_id.get(&target_id) {
        match dest_meta {
            Ok(meta) if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() => {
                let mut dest_digest_cache: Option<Option<String>> = None;
                for (old_path, owner, file) in bucket {
                    if old_path == manifest_path
                        || owner == current_owner
                        || graph_declared_manifest_paths.contains(old_path)
                        || is_shadowed_out_of_graph(old_path, file)?
                    {
                        continue;
                    }
                    let old_abs = project_root_canonical.join(old_path);
                    if let Some(alias_kind) = classify_existing_alias(&old_abs, dest_path)? {
                        let match_kind = match alias_kind {
                            ExistingAliasKind::NeedsRename { actual_disk_abs } => {
                                PreviousFileMatchKind::SameFileNeedsRename(
                                    crate::added_sources_state::manifest_path_for_file(
                                        project_root_canonical,
                                        &actual_disk_abs,
                                    ),
                                )
                            }
                            ExistingAliasKind::AlreadyAtDestSpelling => {
                                PreviousFileMatchKind::SameFileAlreadyRenamed
                            }
                        };
                        matches.push((old_path.clone(), owner.clone(), file.clone(), match_kind));
                        continue;
                    }
                    if is_case_sensitive_prerenamed_managed_file(
                        &old_abs,
                        dest_path,
                        file,
                        &mut dest_digest_cache,
                    ) {
                        matches.push((
                            old_path.clone(),
                            owner.clone(),
                            file.clone(),
                            PreviousFileMatchKind::SameFileAlreadyRenamed,
                        ));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                for (old_path, owner, file) in bucket {
                    if old_path == manifest_path
                        || owner == current_owner
                        || graph_declared_manifest_paths.contains(old_path)
                        || is_shadowed_out_of_graph(old_path, file)?
                    {
                        continue;
                    }
                    if same_physical_manifest_file(project_root_canonical, old_path, manifest_path)?
                    {
                        matches.push((
                            old_path.clone(),
                            owner.clone(),
                            file.clone(),
                            PreviousFileMatchKind::MissingCaseAlias,
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(matches
        .into_iter()
        .min_by_key(|(_, o, f, _)| rank_candidate(o, f, disk_digest.as_deref())))
}

/// Computes the exact half-open interval `[min, max_excl)` for a single
/// non-prerelease caret (`^`) or tilde (`~`) comparator (`M`, `M.m`, or
/// `M.m.p`). Rejects whitespace, `||`, prerelease tags, and compound ranges.
fn parse_simple_half_open_bounds(raw: &str) -> Option<(lpm_semver::Version, lpm_semver::Version)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains("||")
        || trimmed.contains('-')
        || trimmed.contains('+')
    {
        return None;
    }
    let (is_caret, body) = if let Some(rest) = trimmed.strip_prefix('^') {
        (true, rest)
    } else {
        (false, trimmed.strip_prefix('~')?)
    };
    let parts: Vec<&str> = body.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let major: u64 = parts[0].parse().ok()?;
    let minor: Option<u64> = if parts.len() >= 2 {
        Some(parts[1].parse().ok()?)
    } else {
        None
    };
    let patch: Option<u64> = if parts.len() == 3 {
        Some(parts[2].parse().ok()?)
    } else {
        None
    };

    let min = lpm_semver::Version::new(major, minor.unwrap_or(0), patch.unwrap_or(0));
    let max_excl = if is_caret {
        match (major, minor, patch) {
            (0, None, None) => lpm_semver::Version::new(1, 0, 0),
            (0, Some(0), None) => lpm_semver::Version::new(0, 1, 0),
            (0, Some(0), Some(p)) => lpm_semver::Version::new(0, 0, p.checked_add(1)?),
            (0, Some(m), _) => lpm_semver::Version::new(0, m.checked_add(1)?, 0),
            (maj, _, _) => lpm_semver::Version::new(maj.checked_add(1)?, 0, 0),
        }
    } else {
        match (major, minor) {
            (maj, None) => lpm_semver::Version::new(maj.checked_add(1)?, 0, 0),
            (maj, Some(m)) => lpm_semver::Version::new(maj, m.checked_add(1)?, 0),
        }
    };
    Some((min, max_excl))
}

/// Merges two dependency save intents when one is provably a subset of the
/// other (e.g. `Bare` + explicit, `Wildcard` + explicit, compatible `^`/`~`
/// ranges like `^3.23.0` + `^3.24.0` → `^3.24.0`, or an exact version inside
/// a range). Returns `None` when the two specs are genuinely conflicting.
fn merge_dependency_intent(
    existing: &crate::save_spec::UserSaveIntent,
    incoming: &crate::save_spec::UserSaveIntent,
) -> Option<crate::save_spec::UserSaveIntent> {
    use crate::save_spec::UserSaveIntent;
    match (existing, incoming) {
        (UserSaveIntent::Bare, other) | (other, UserSaveIntent::Bare) => Some(other.clone()),
        (a, b) if a == b => Some(a.clone()),
        (
            UserSaveIntent::Wildcard,
            other @ (UserSaveIntent::Exact(_) | UserSaveIntent::Range(_)),
        )
        | (
            other @ (UserSaveIntent::Exact(_) | UserSaveIntent::Range(_)),
            UserSaveIntent::Wildcard,
        ) => Some(other.clone()),
        (UserSaveIntent::Exact(ver_str), UserSaveIntent::Range(range_str))
        | (UserSaveIntent::Range(range_str), UserSaveIntent::Exact(ver_str)) => {
            let ver = lpm_semver::Version::parse(ver_str).ok()?;
            let req = lpm_semver::VersionReq::parse(range_str).ok()?;
            req.matches(&ver)
                .then(|| UserSaveIntent::Exact(ver_str.clone()))
        }
        (UserSaveIntent::Range(a_str), UserSaveIntent::Range(b_str)) => {
            let req_a = lpm_semver::CompactRange::parse(a_str).ok()?;
            let req_b = lpm_semver::CompactRange::parse(b_str).ok()?;
            if req_a.is_any() {
                return Some(UserSaveIntent::Range(b_str.clone()));
            }
            if req_b.is_any() {
                return Some(UserSaveIntent::Range(a_str.clone()));
            }
            let (a_min, a_max) = parse_simple_half_open_bounds(a_str)?;
            let (b_min, b_max) = parse_simple_half_open_bounds(b_str)?;
            if b_min >= a_min && b_max <= a_max {
                return Some(UserSaveIntent::Range(b_str.clone()));
            }
            if a_min >= b_min && a_max <= b_max {
                return Some(UserSaveIntent::Range(a_str.clone()));
            }
            None
        }
        _ => None,
    }
}

/// Coalesces npm dependencies across all items in the graph, upgrading `Bare`
/// intents to explicit version specs, merging compatible semver ranges, and
/// failing explicitly if two items declare incompatible version specs when
/// `strict_conflicts` is true.
fn coalesce_graph_dependencies(
    graph: &ResolvedShadcnGraph,
    planned_items: &[PlannedShadcnItem],
    strict_conflicts: bool,
) -> Result<Vec<PlannedDependency>, LpmError> {
    let mut coalesced: Vec<PlannedDependency> = Vec::new();
    let mut index: HashMap<String, (usize, String)> = HashMap::new();
    for planned in planned_items {
        let item_key = &graph.items[planned.resolved_idx].key;
        for dep in &planned.planned_deps {
            match index.get(&dep.name) {
                Some(&(idx, ref existing_item)) => {
                    if dep.kind == lpm_source_config::DependencyKind::Runtime {
                        coalesced[idx].kind = dep.kind;
                    }
                    match merge_dependency_intent(&coalesced[idx].intent, &dep.intent) {
                        Some(merged) => coalesced[idx].intent = merged,
                        None if !strict_conflicts => {}
                        None => {
                            return Err(LpmError::SourcePackage(format!(
                                "shadcn items '{}' and '{}' declare conflicting version specs for npm dependency '{}'; pass `--no-install-deps` to skip dependency installation",
                                lpm_common::sanitize_terminal_inline(existing_item),
                                lpm_common::sanitize_terminal_inline(item_key),
                                lpm_common::sanitize_terminal_inline(&dep.name)
                            )));
                        }
                    }
                }
                None => {
                    index.insert(dep.name.clone(), (coalesced.len(), item_key.clone()));
                    coalesced.push(dep.clone());
                }
            }
        }
    }
    Ok(coalesced)
}

fn find_unresolved_registry_imports(content: &str) -> Vec<String> {
    let mut found = Vec::new();
    for needle in [
        "\"@/registry/",
        "'@/registry/",
        "\"~/registry/",
        "'~/registry/",
    ] {
        let quote = needle.chars().next().unwrap_or('"');
        let mut rest = content;
        while let Some(idx) = rest.find(needle) {
            let after_quote = &rest[idx + 1..];
            if let Some(end) = after_quote.find(quote) {
                found.push(after_quote[..end].to_string());
                rest = &after_quote[end + 1..];
            } else {
                break;
            }
        }
    }
    found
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

struct ExistingEnvLocal {
    bytes: Vec<u8>,
    keys: HashSet<String>,
}

fn read_existing_env_local(project_dir: &Path) -> Result<Option<ExistingEnvLocal>, LpmError> {
    let env_path = project_dir.join(".env.local");
    match lpm_common::read_text_file_capped_nofollow(
        &env_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => {
            let keys = parse_env_file_keys(&content);
            Ok(Some(ExistingEnvLocal {
                bytes: content.into_bytes(),
                keys,
            }))
        }
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
        Err(error) => Err(LpmError::ProjectFile(format!(
            "refusing to update {}: {error}",
            env_path.display()
        ))),
    }
}

fn apply_env_local_additions(
    project_dir: &Path,
    existing_bytes: Option<&[u8]>,
    missing_entries: &[(String, String)],
    tx: &mut crate::manifest_tx::ManifestTransaction,
) -> Result<Vec<String>, LpmError> {
    if missing_entries.is_empty() {
        return Ok(Vec::new());
    }

    let env_path = project_dir.join(".env.local");
    let new_file_mode = if existing_bytes.is_none() {
        Some(0o600)
    } else {
        None
    };
    match existing_bytes {
        Some(bytes) => {
            tx.snapshot_path_with_bytes_if_unchanged(&env_path, bytes.to_vec())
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

    let mut next_bytes = existing_bytes.map(<[u8]>::to_vec).unwrap_or_default();
    if !next_bytes.is_empty() && !next_bytes.ends_with(b"\n") {
        next_bytes.push(b'\n');
    }
    let mut added_keys = Vec::with_capacity(missing_entries.len());
    for (key, value) in missing_entries {
        let formatted_val = format_env_value(value);
        next_bytes.extend_from_slice(format!("{key}={formatted_val}\n").as_bytes());
        added_keys.push(key.clone());
    }

    crate::install_recovery::write_source_with(&env_path, new_file_mode, |writer| {
        writer.write_all(&next_bytes)
    })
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
    // Conservatively double-quote any value containing characters outside the
    // safe unquoted charset so shell metacharacters (`;`, `|`, `&`, `<`, `>`,
    // `(`, `)`, `*`, `?`, whitespace, `$`, `` ` ``, quotes, etc.) can never
    // trigger command execution if `.env.local` is sourced.
    let safe_unquoted = value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '-'));
    if safe_unquoted {
        return value.to_string();
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_registry_slot_and_components_ui_prefixes_cleanly() {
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
                "components/ui/button.tsx",
                DestinationSlot::Ui,
                &RegistryItemType::Ui,
                dir.path()
            )
            .unwrap(),
            PathBuf::from("button.tsx")
        );
        assert_eq!(
            strip_registry_prefix(
                "src/components/ui/card.tsx",
                DestinationSlot::Ui,
                &RegistryItemType::Ui,
                dir.path()
            )
            .unwrap(),
            PathBuf::from("card.tsx")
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
    fn parse_simple_half_open_bounds_covers_zero_major_tilde_and_rejects_invalid_ranges() {
        use lpm_semver::Version;
        assert_eq!(
            parse_simple_half_open_bounds("^0"),
            Some((Version::new(0, 0, 0), Version::new(1, 0, 0)))
        );
        assert_eq!(
            parse_simple_half_open_bounds("^0.0"),
            Some((Version::new(0, 0, 0), Version::new(0, 1, 0)))
        );
        assert_eq!(
            parse_simple_half_open_bounds("^0.0.3"),
            Some((Version::new(0, 0, 3), Version::new(0, 0, 4)))
        );
        assert_eq!(
            parse_simple_half_open_bounds("^0.2.3"),
            Some((Version::new(0, 2, 3), Version::new(0, 3, 0)))
        );
        assert_eq!(
            parse_simple_half_open_bounds("^1.2.3"),
            Some((Version::new(1, 2, 3), Version::new(2, 0, 0)))
        );
        assert_eq!(
            parse_simple_half_open_bounds("~1"),
            Some((Version::new(1, 0, 0), Version::new(2, 0, 0)))
        );
        assert_eq!(
            parse_simple_half_open_bounds("~1.2"),
            Some((Version::new(1, 2, 0), Version::new(1, 3, 0)))
        );
        assert_eq!(
            parse_simple_half_open_bounds("~1.2.3"),
            Some((Version::new(1, 2, 3), Version::new(1, 3, 0)))
        );
        for rejected in [
            "",
            "^1.0.0 || ^2.0.0",
            ">=1.0.0 <2.0.0",
            "^1.0.0-alpha.1",
            "^1.0.0+build.1",
            "^1.2.3.4",
            "^18446744073709551615.0.0",
            "^0.0.18446744073709551615",
            "~1.18446744073709551615.0",
        ] {
            assert_eq!(parse_simple_half_open_bounds(rejected), None, "{rejected}");
        }
    }

    #[test]
    fn env_local_append_escapes_backticks_sets_owner_only_and_never_overwrites_existing_keys() {
        let dir = tempfile::tempdir().unwrap();
        let mut vars = BTreeMap::new();
        vars.insert("BACKTICK_KEY".to_string(), "val`id`".to_string());
        let existing = read_existing_env_local(dir.path()).unwrap();
        let missing: Vec<(String, String)> = vars
            .iter()
            .filter(|(k, _)| {
                !existing
                    .as_ref()
                    .is_some_and(|env| env.keys.contains(k.as_str()))
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut tx =
            crate::manifest_tx::ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        let added = apply_env_local_additions(
            dir.path(),
            existing.as_ref().map(|env| env.bytes.as_slice()),
            &missing,
            &mut tx,
        )
        .unwrap();
        tx.commit();
        assert_eq!(added, vec!["BACKTICK_KEY".to_string()]);
        let content = std::fs::read_to_string(dir.path().join(".env.local")).unwrap();
        assert!(content.contains(r#"BACKTICK_KEY="val\`id\`""#), "{content}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join(".env.local"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Second append must preserve existing keys.
        let mut vars2 = BTreeMap::new();
        vars2.insert("BACKTICK_KEY".to_string(), "overwrite-attempt".to_string());
        vars2.insert("NEW_KEY".to_string(), "hello world".to_string());
        let existing2 = read_existing_env_local(dir.path()).unwrap();
        let missing2: Vec<(String, String)> = vars2
            .iter()
            .filter(|(k, _)| {
                !existing2
                    .as_ref()
                    .is_some_and(|env| env.keys.contains(k.as_str()))
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut tx2 =
            crate::manifest_tx::ManifestTransaction::snapshot_install_state(&[], &[], &[]).unwrap();
        let added2 = apply_env_local_additions(
            dir.path(),
            existing2.as_ref().map(|env| env.bytes.as_slice()),
            &missing2,
            &mut tx2,
        )
        .unwrap();
        tx2.commit();
        assert_eq!(added2, vec!["NEW_KEY".to_string()]);
        let final_content = std::fs::read_to_string(dir.path().join(".env.local")).unwrap();
        assert!(final_content.contains(r#"BACKTICK_KEY="val\`id\`""#));
        assert!(final_content.contains("NEW_KEY=\"hello world\""));
        assert!(!final_content.contains("overwrite-attempt"));
    }

    #[test]
    fn backfill_preserves_valid_chains_across_randomized_mixed_and_unlayered_histories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let rel = PathBuf::from("src/components/ui/shared.tsx");
        let abs = root.join(&rel);
        std::fs::create_dir_all(abs.parent().unwrap()).unwrap();

        let digest_payloads: Vec<String> =
            (0..6).map(|i| format!("export const V = {i};\n")).collect();
        let digests: Vec<String> = digest_payloads
            .iter()
            .map(|s| crate::added_sources_state::digest_bytes(s.as_bytes()))
            .collect();

        let touched: HashSet<String> = [portable_manifest_identity(&rel)].into_iter().collect();

        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut check_case = |mixed: bool, case_idx: usize| {
            let n = 3 + (next_u64() as usize % 7); // 3..=9 owners
            let num_digests = 2 + (next_u64() as usize % 3); // 2..=4 digests
            let starts_with_create = (next_u64() & 1) == 0;
            let mut prev_d_idx = next_u64() as usize % num_digests;
            let mut true_steps: Vec<(Option<usize>, usize)> = Vec::with_capacity(n);
            for step in 0..n {
                let inst_idx = next_u64() as usize % num_digests;
                if step == 0 && starts_with_create {
                    true_steps.push((None, inst_idx));
                } else {
                    true_steps.push((Some(prev_d_idx), inst_idx));
                }
                prev_d_idx = inst_idx;
            }
            let disk_idx = true_steps.last().unwrap().1;
            std::fs::write(&abs, &digest_payloads[disk_idx]).unwrap();

            // Randomly permute package names so lexical tie-breaks don't align with history.
            let mut name_order: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                let j = next_u64() as usize % (i + 1);
                name_order.swap(i, j);
            }

            // Pick a non-empty strict subset of pinned layers when `mixed` is true.
            let mut pinned_mask = vec![false; n];
            if mixed {
                let mut count = 0usize;
                for slot in &mut pinned_mask {
                    if (next_u64() % 3) == 0 {
                        *slot = true;
                        count += 1;
                    }
                }
                if count == 0 {
                    pinned_mask[next_u64() as usize % n] = true;
                }
                if count == n {
                    pinned_mask[next_u64() as usize % n] = false;
                }
            }

            let mut packages: BTreeMap<String, AddedSourceRecord> = BTreeMap::new();
            let mut pinned_expected: Vec<(String, u64)> = Vec::new();
            let mut coowner_counter = 0usize;
            let step0_has_non_default_mode = !starts_with_create && (next_u64() & 1) == 0;
            let mut step0_is_shadcn = false;
            for (step, &(bak_opt, inst_idx)) in true_steps.iter().enumerate() {
                let is_shadcn_step = (next_u64() % 3) == 0;
                if step == 0 {
                    step0_is_shadcn = is_shadcn_step;
                }
                let pkg = if is_shadcn_step {
                    format!("@t/pkg-{}", name_order[step])
                } else {
                    format!("pkg-{}", name_order[step])
                };
                let layer = pinned_mask[step].then_some((step as u64) + 1);
                if let Some(l) = layer {
                    pinned_expected.push((pkg.clone(), l));
                }
                let file = match bak_opt {
                    None => AddedSourceFile {
                        source: Some(PathBuf::from("shared.tsx")),
                        installed_digest: Some(digests[inst_idx].clone()),
                        action: Some(AddedSourceFileAction::Create),
                        backup_path: None,
                        backup_digest: None,
                        backup_mode: None,
                        layer,
                    },
                    Some(b_idx) => AddedSourceFile {
                        source: Some(PathBuf::from("shared.tsx")),
                        installed_digest: Some(digests[inst_idx].clone()),
                        action: Some(AddedSourceFileAction::Overwrite),
                        backup_path: Some(crate::added_sources_state::backup_path_for_file(
                            &pkg, &rel,
                        )),
                        backup_digest: Some(digests[b_idx].clone()),
                        backup_mode: Some(if step == 0 && step0_has_non_default_mode {
                            0o600
                        } else {
                            0o644
                        }),
                        layer,
                    },
                };
                let mut files = BTreeMap::new();
                files.insert(rel.clone(), file);
                packages.insert(
                    pkg.clone(),
                    if is_shadcn_step {
                        AddedSourceRecord {
                            source: Some(crate::added_sources_state::AddedSourceOrigin {
                                kind: "shadcn".to_string(),
                                url: "https://example.invalid/r/item.json".to_string(),
                                item_digest: "sha256:0".to_string(),
                                item_name: Some(pkg),
                            }),
                            files,
                            ..Default::default()
                        }
                    } else {
                        AddedSourceRecord {
                            version: Some("1.0.0".to_string()),
                            files,
                            ..Default::default()
                        }
                    },
                );
                // Randomly attach an unlayered shadcn `Create` co-owner on
                // non-self-same steps to exercise mixed co-owner backfill.
                let is_self_same_ow = bak_opt == Some(inst_idx);
                if !is_self_same_ow && (next_u64() % 4) == 0 {
                    coowner_counter += 1;
                    let co_pkg = format!("@t/co-{coowner_counter}-{}", name_order[step]);
                    let mut co_files = BTreeMap::new();
                    co_files.insert(
                        rel.clone(),
                        AddedSourceFile {
                            source: Some(PathBuf::from("shared.tsx")),
                            installed_digest: Some(digests[inst_idx].clone()),
                            action: Some(AddedSourceFileAction::Create),
                            backup_path: None,
                            backup_digest: None,
                            backup_mode: None,
                            layer: None,
                        },
                    );
                    packages.insert(
                        co_pkg.clone(),
                        AddedSourceRecord {
                            source: Some(crate::added_sources_state::AddedSourceOrigin {
                                kind: "shadcn".to_string(),
                                url: "https://example.invalid/r/co.json".to_string(),
                                item_digest: "sha256:0".to_string(),
                                item_name: Some(co_pkg),
                            }),
                            files: co_files,
                            ..Default::default()
                        },
                    );
                }
            }

            backfill_layers_for_touched_files(&root, &touched, &mut packages, &[], &mut [])
                .unwrap();

            let mut by_layer: BTreeMap<u64, Vec<&AddedSourceFile>> = BTreeMap::new();
            for rec in packages.values() {
                let f = rec.files.get(&rel).unwrap();
                let l = f.layer.expect("every owner must have a layer");
                by_layer.entry(l).or_default().push(f);
            }
            let layers: Vec<&AddedSourceFile> = by_layer
                .values()
                .map(|group| {
                    assert!(
                        group
                            .iter()
                            .all(|f| f.installed_digest == group[0].installed_digest),
                        "case {case_idx} (mixed={mixed}): co-owners disagree on digest"
                    );
                    group
                        .iter()
                        .copied()
                        .find(|f| f.backup_digest.is_some())
                        .unwrap_or(group[0])
                })
                .collect();
            for w in layers.windows(2) {
                if let Some(bd) = w[1].backup_digest.as_deref() {
                    assert_eq!(
                        w[0].installed_digest.as_deref(),
                        Some(bd),
                        "case {case_idx} (mixed={mixed}) broken link for history {true_steps:?}, pinned={pinned_mask:?}"
                    );
                }
            }
            assert_eq!(
                layers.last().and_then(|f| f.installed_digest.as_deref()),
                Some(digests[disk_idx].as_str()),
                "case {case_idx} (mixed={mixed}) top != disk for history {true_steps:?}, pinned={pinned_mask:?}"
            );
            if step0_has_non_default_mode {
                assert_eq!(
                    layers[0].backup_mode,
                    Some(0o600),
                    "case {case_idx} (mixed={mixed}) lost 0600 original mode for history {true_steps:?}, pinned={pinned_mask:?}"
                );
            }
            if starts_with_create && !step0_is_shadcn {
                assert!(
                    layers[0].backup_digest.is_none(),
                    "case {case_idx} (mixed={mixed}) displaced native Layer-1 Create for history {true_steps:?}, pinned={pinned_mask:?}"
                );
            }
            for (pkg, expected_layer) in &pinned_expected {
                assert_eq!(
                    packages[pkg].files[&rel].layer,
                    Some(*expected_layer),
                    "case {case_idx} displaced pinned layer for history {true_steps:?}, pinned={pinned_mask:?}"
                );
            }
        };

        for i in 0..10_000 {
            check_case(true, i);
        }
        for i in 0..2_500 {
            check_case(false, i);
        }
    }

    #[test]
    fn backfill_exact_mixed_and_linear_scale_preserve_modes_creates_and_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let rel = PathBuf::from("src/components/ui/shared.tsx");
        let abs = root.join(&rel);
        std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
        let touched = HashSet::from([crate::commands::add::paths::portable_destination_identity(
            &rel,
        )]);

        let digest_of = |label: &str| {
            crate::added_sources_state::digest_bytes(format!("// {label}\n").as_bytes())
        };
        let make_rec = |pkg: &str,
                        is_shadcn: bool,
                        bak: Option<&str>,
                        inst: &str,
                        layer: Option<u64>,
                        mode: u32| {
            let mut files = BTreeMap::new();
            files.insert(
                rel.clone(),
                AddedSourceFile {
                    source: Some(PathBuf::from("shared.tsx")),
                    installed_digest: Some(digest_of(inst)),
                    action: Some(if bak.is_some() {
                        AddedSourceFileAction::Overwrite
                    } else {
                        AddedSourceFileAction::Create
                    }),
                    backup_path: bak
                        .map(|_| crate::added_sources_state::backup_path_for_file(pkg, &rel)),
                    backup_digest: bak.map(digest_of),
                    backup_mode: bak.map(|_| mode),
                    layer,
                },
            );
            if is_shadcn {
                AddedSourceRecord {
                    source: Some(crate::added_sources_state::AddedSourceOrigin {
                        kind: "shadcn".to_string(),
                        url: "https://example.invalid/r/item.json".to_string(),
                        item_digest: "sha256:0".to_string(),
                        item_name: Some(pkg.to_string()),
                    }),
                    files,
                    ..Default::default()
                }
            } else {
                AddedSourceRecord {
                    version: Some("1.0.0".to_string()),
                    files,
                    ..Default::default()
                }
            }
        };

        // 1: 9-owner broken-link and top!=disk mixed histories both reconstruct with 0 breaks, 0 displacement, and 0600 at L1.
        {
            std::fs::write(&abs, "// A\n").unwrap();
            let mut pkgs = BTreeMap::new();
            pkgs.insert(
                "@t/pkg-0006".into(),
                make_rec("@t/pkg-0006", true, Some("C"), "C", None, 0o600),
            );
            pkgs.insert(
                "pkg-0003".into(),
                make_rec("pkg-0003", false, Some("C"), "D", None, 0o644),
            );
            pkgs.insert(
                "@t/pkg-0008".into(),
                make_rec("@t/pkg-0008", true, Some("D"), "B", None, 0o644),
            );
            pkgs.insert(
                "@t/pkg-0007".into(),
                make_rec("@t/pkg-0007", true, Some("B"), "D", Some(4), 0o644),
            );
            pkgs.insert(
                "@t/pkg-0005".into(),
                make_rec("@t/pkg-0005", true, Some("D"), "C", None, 0o644),
            );
            pkgs.insert(
                "@t/pkg-0000".into(),
                make_rec("@t/pkg-0000", true, Some("C"), "C", None, 0o644),
            );
            pkgs.insert(
                "pkg-0001".into(),
                make_rec("pkg-0001", false, Some("C"), "A", None, 0o644),
            );
            pkgs.insert(
                "pkg-0002".into(),
                make_rec("pkg-0002", false, Some("A"), "B", Some(8), 0o644),
            );
            pkgs.insert(
                "@t/pkg-0004".into(),
                make_rec("@t/pkg-0004", true, Some("B"), "A", None, 0o644),
            );
            backfill_layers_for_touched_files(&root, &touched, &mut pkgs, &[], &mut []).unwrap();
            assert_eq!(pkgs["@t/pkg-0006"].files[&rel].layer, Some(1));
            assert_eq!(pkgs["@t/pkg-0007"].files[&rel].layer, Some(4));
            assert_eq!(pkgs["pkg-0002"].files[&rel].layer, Some(8));
            assert_eq!(pkgs["@t/pkg-0004"].files[&rel].layer, Some(9));
        }

        // 2: 9-owner history with shadcn co-owners keeps top == disk, 0600 at L1, and 0 pinned displacement.
        {
            std::fs::write(&abs, "// B\n").unwrap();
            let mut pkgs = BTreeMap::new();
            pkgs.insert(
                "@t/pkg-0001".into(),
                make_rec("@t/pkg-0001", true, Some("B"), "B", None, 0o600),
            );
            pkgs.insert(
                "@t/pkg-0008".into(),
                make_rec("@t/pkg-0008", true, Some("B"), "D", None, 0o644),
            );
            pkgs.insert(
                "pkg-0005".into(),
                make_rec("pkg-0005", false, Some("D"), "D", None, 0o644),
            );
            pkgs.insert(
                "pkg-0007".into(),
                make_rec("pkg-0007", false, Some("D"), "A", Some(4), 0o644),
            );
            pkgs.insert(
                "pkg-0004".into(),
                make_rec("pkg-0004", false, Some("A"), "C", None, 0o644),
            );
            pkgs.insert(
                "@t/pkg-0000".into(),
                make_rec("@t/pkg-0000", true, Some("C"), "C", None, 0o644),
            );
            pkgs.insert(
                "@t/pkg-0006".into(),
                make_rec("@t/pkg-0006", true, Some("C"), "D", None, 0o644),
            );
            pkgs.insert(
                "@t/co-d".into(),
                make_rec("@t/co-d", true, None, "D", None, 0o644),
            );
            pkgs.insert(
                "pkg-0002".into(),
                make_rec("pkg-0002", false, Some("D"), "A", Some(8), 0o644),
            );
            pkgs.insert(
                "@t/co-a".into(),
                make_rec("@t/co-a", true, None, "A", None, 0o644),
            );
            pkgs.insert(
                "@t/pkg-0003".into(),
                make_rec("@t/pkg-0003", true, Some("A"), "B", None, 0o644),
            );
            backfill_layers_for_touched_files(&root, &touched, &mut pkgs, &[], &mut []).unwrap();
            assert_eq!(pkgs["@t/pkg-0001"].files[&rel].layer, Some(1));
            assert_eq!(pkgs["pkg-0007"].files[&rel].layer, Some(4));
            assert_eq!(pkgs["pkg-0002"].files[&rel].layer, Some(8));
            assert_eq!(pkgs["@t/pkg-0003"].files[&rel].layer, Some(9));
        }

        // 3: Large (>16 units) duplicate bridge vertices across larger later gap do not poison skipped_bridge_queries.
        {
            std::fs::write(&abs, "// D\n").unwrap();
            let mut pkgs = BTreeMap::new();
            // Padding 8 pinned layers at the start so exact_budget > 16 and the O(N) fallback runs.
            let pad = ["P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "W"];
            for i in 0..8 {
                let name = format!("pad-{i}");
                pkgs.insert(
                    name.clone(),
                    make_rec(
                        &name,
                        false,
                        Some(pad[i]),
                        pad[i + 1],
                        Some((i + 1) as u64),
                        0o644,
                    ),
                );
            }
            pkgs.insert(
                "p1".into(),
                make_rec("p1", false, Some("W"), "A", Some(9), 0o644),
            );
            pkgs.insert(
                "u1".into(),
                make_rec("u1", false, Some("A"), "B", None, 0o644),
            );
            pkgs.insert(
                "u2".into(),
                make_rec("u2", false, Some("B"), "C", None, 0o644),
            );
            pkgs.insert(
                "l1".into(),
                make_rec("l1", false, Some("B"), "B", None, 0o644),
            );
            pkgs.insert(
                "l2".into(),
                make_rec("l2", false, Some("B"), "B", None, 0o644),
            );
            pkgs.insert(
                "p6".into(),
                make_rec("p6", false, Some("C"), "A", Some(14), 0o644),
            );
            pkgs.insert(
                "u3".into(),
                make_rec("u3", false, Some("A"), "B", None, 0o644),
            );
            pkgs.insert(
                "u4".into(),
                make_rec("u4", false, Some("B"), "C", None, 0o644),
            );
            pkgs.insert(
                "ax".into(),
                make_rec("ax", false, Some("A"), "X", None, 0o644),
            );
            pkgs.insert(
                "xa".into(),
                make_rec("xa", false, Some("X"), "A", None, 0o644),
            );
            pkgs.insert(
                "cy".into(),
                make_rec("cy", false, Some("C"), "Y", None, 0o644),
            );
            pkgs.insert(
                "yc".into(),
                make_rec("yc", false, Some("Y"), "C", None, 0o644),
            );
            pkgs.insert(
                "p13".into(),
                make_rec("p13", false, Some("C"), "D", Some(21), 0o644),
            );
            backfill_layers_for_touched_files(&root, &touched, &mut pkgs, &[], &mut []).unwrap();
            assert_eq!(pkgs["p1"].files[&rel].layer, Some(9));
            assert_eq!(pkgs["p6"].files[&rel].layer, Some(14));
            assert_eq!(pkgs["p13"].files[&rel].layer, Some(21));
        }

        // 4: Linear scale on 4,000+ pinned+Creates, alternating pinned gaps+self-loops, and disjoint broken gaps+cycles.
        {
            let n_gaps = 400usize;
            std::fs::write(&abs, format!("// v{}\n", n_gaps * 3)).unwrap();
            let mut pkgs = BTreeMap::new();
            for g in 0..n_gaps {
                let base = g * 3;
                let l_base = (g * 3 + 1) as u64;
                pkgs.insert(
                    format!("p-{g:04}"),
                    make_rec(
                        &format!("p-{g:04}"),
                        false,
                        Some(&format!("v{base}")),
                        &format!("v{}", base + 1),
                        Some(l_base),
                        0o644,
                    ),
                );
                pkgs.insert(
                    format!("u1-{g:04}"),
                    make_rec(
                        &format!("u1-{g:04}"),
                        false,
                        Some(&format!("v{}", base + 1)),
                        &format!("v{}", base + 2),
                        None,
                        0o644,
                    ),
                );
                pkgs.insert(
                    format!("u2-{g:04}"),
                    make_rec(
                        &format!("u2-{g:04}"),
                        false,
                        Some(&format!("v{}", base + 2)),
                        &format!("v{}", base + 3),
                        None,
                        0o644,
                    ),
                );
                pkgs.insert(
                    format!("@t/co-{g:04}"),
                    make_rec(
                        &format!("@t/co-{g:04}"),
                        true,
                        None,
                        &format!("v{}", base + 2),
                        None,
                        0o644,
                    ),
                );
            }
            let start = std::time::Instant::now();
            backfill_layers_for_touched_files(&root, &touched, &mut pkgs, &[], &mut []).unwrap();
            assert!(
                start.elapsed() < std::time::Duration::from_secs(2),
                "linear pinned+Create backfill took {:?}",
                start.elapsed()
            );
            assert_eq!(pkgs["p-0000"].files[&rel].layer, Some(1));
            assert_eq!(pkgs["p-0399"].files[&rel].layer, Some((399 * 3 + 1) as u64));
        }

        {
            let k_gaps = 300usize;
            std::fs::write(&abs, format!("// g{k_gaps}\n")).unwrap();
            let mut pkgs = BTreeMap::new();
            for g in 0..k_gaps {
                let l_start = (g * 4 + 1) as u64;
                let a = format!("g{g}");
                let b = format!("m{g}");
                let c = format!("c{g}");
                let next = format!("g{}", g + 1);
                pkgs.insert(
                    format!("p-{g:04}"),
                    make_rec(
                        &format!("p-{g:04}"),
                        false,
                        Some(&a),
                        &b,
                        Some(l_start),
                        0o644,
                    ),
                );
                pkgs.insert(
                    format!("br-{g:04}"),
                    make_rec(&format!("br-{g:04}"), false, Some(&b), &next, None, 0o644),
                );
                pkgs.insert(
                    format!("cy1-{g:04}"),
                    make_rec(&format!("cy1-{g:04}"), false, Some(&b), &c, None, 0o644),
                );
                pkgs.insert(
                    format!("cy2-{g:04}"),
                    make_rec(&format!("cy2-{g:04}"), false, Some(&c), &b, None, 0o644),
                );
            }
            pkgs.insert(
                "p-end".into(),
                make_rec(
                    "p-end",
                    false,
                    Some(&format!("g{k_gaps}")),
                    &format!("g{k_gaps}"),
                    Some((k_gaps * 4 + 1) as u64),
                    0o644,
                ),
            );
            let start = std::time::Instant::now();
            backfill_layers_for_touched_files(&root, &touched, &mut pkgs, &[], &mut []).unwrap();
            assert!(
                start.elapsed() < std::time::Duration::from_secs(2),
                "disjoint broken-gap cycle backfill took {:?}",
                start.elapsed()
            );
            assert_eq!(
                pkgs["p-end"].files[&rel].layer,
                Some((k_gaps * 4 + 1) as u64)
            );
        }
    }
}
