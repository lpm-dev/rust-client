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

/// Outcome of delivering (or dry-running) an entire resolved shadcn graph.
pub(in crate::commands::add) struct ShadcnGraphOutcome {
    pub completion: crate::commands::install::InstallCompletion,
    pub item_jsons: Vec<serde_json::Value>,
    pub dry_run_previews: Vec<PackagePreview>,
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
    for planned in &mut planned_items {
        let resolved = &graph.items[planned.resolved_idx];
        let previous_record = added_sources_state.package(&resolved.key);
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
            let is_unchanged = if let Some(previous) = previous_file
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
        let preview_prev_graph_indexes = build_previous_graph_file_indexes(
            &planned_items,
            &graph.items,
            &preview_previous_records,
            &preview_state.packages,
        );

        let mut preview_manifest: Option<serde_json::Value> = if !no_install_deps {
            let pkg_path = project_dir.join("package.json");
            match lpm_common::read_text_file_capped_nofollow(
                &pkg_path,
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            ) {
                Ok(raw) => serde_json::from_str(lpm_common::strip_utf8_bom_str(&raw)).ok(),
                Err(_) => None,
            }
        } else {
            None
        };

        let mut preview_files_by_item: Vec<Vec<FileAction>> =
            Vec::with_capacity(planned_items.len());
        let mut preview_matched_old_paths: HashSet<PathBuf> = HashSet::new();
        for (item_idx, planned) in planned_items.iter().enumerate() {
            let resolved = &graph.items[planned.resolved_idx];
            let previous_record = preview_previous_records[item_idx].as_ref();
            let rec_by_id = &preview_prev_record_by_id[item_idx];
            let mut preview_files = Vec::with_capacity(planned.files.len());

            for file in &planned.files {
                let manifest_path = crate::added_sources_state::manifest_path_for_file(
                    &project_root_canonical,
                    &file.dest_path,
                );
                let direct_match = match previous_record {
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
                if let Some((old_path, _, ref kind)) = direct_match
                    && *kind != PreviousFileMatchKind::Exact
                {
                    preview_matched_old_paths.insert(old_path.clone());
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
                let other_owner_matches = |require_same_origin: bool, expected_digest: &str| {
                    let item_name_trimmed = resolved.item.name.trim();
                    let manifest_id = portable_manifest_identity(&manifest_path);
                    preview_state.packages.iter().any(|(other_key, other_rec)| {
                        (!require_same_origin
                            || (!(resolved.key.starts_with('@') && other_key.starts_with('@'))
                                && other_rec.source.as_ref().is_some_and(|src| {
                                    src.kind == "shadcn"
                                        && src.url == resolved.redacted_url
                                        && src.item_name.as_deref() == Some(item_name_trimmed)
                                })))
                            && other_rec.files.iter().any(|(other_path, other_file)| {
                                other_file.action.is_some()
                                    && other_file.installed_digest.as_deref()
                                        == Some(expected_digest)
                                    && (other_path == &manifest_path
                                        || (portable_manifest_identity(other_path) == manifest_id
                                            && classify_existing_alias(
                                                &project_root_canonical.join(other_path),
                                                &file.dest_path,
                                            )
                                            .ok()
                                            .flatten()
                                            .is_some()))
                            })
                    })
                };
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
                let preview_shadowed = is_shadowed_by_other_overwrite(
                    &project_root_canonical,
                    &manifest_path,
                    &file.dest_path,
                    migrated_preview_old,
                    previous_file,
                    current_digest.as_deref(),
                    &preview_state.packages,
                )?;
                let same_origin_managed = previous_file.is_none()
                    && current_digest
                        .as_deref()
                        .is_some_and(|disk_digest| other_owner_matches(true, disk_digest));
                let co_owned_unchanged = previous_file.is_none()
                    && current_digest.as_deref() == Some(incoming_digest.as_str())
                    && other_owner_matches(false, &incoming_digest);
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

        let mut preview_declared_paths = graph_declared_manifest_paths;
        preview_declared_paths.extend(preview_matched_old_paths);
        // Recognize on-disk case/Unicode aliases of declared paths so dry-run
        // agrees with real delivery on case-insensitive volumes.
        {
            let mut decl_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for p in &preview_declared_paths {
                decl_by_id
                    .entry(portable_manifest_identity(p))
                    .or_default()
                    .push(p.clone());
            }
            let mut aliased: Vec<PathBuf> = Vec::new();
            for prev in preview_previous_records.iter().flatten() {
                for old_path in prev.files.keys() {
                    if preview_declared_paths.contains(old_path) {
                        continue;
                    }
                    if let Some(cands) = decl_by_id.get(&portable_manifest_identity(old_path)) {
                        let old_abs = project_root_canonical.join(old_path);
                        for decl_path in cands {
                            if classify_existing_alias(
                                &old_abs,
                                &project_root_canonical.join(decl_path),
                            )?
                            .is_some()
                            {
                                aliased.push(old_path.clone());
                                break;
                            }
                        }
                    }
                }
            }
            preview_declared_paths.extend(aliased);
        }
        let shared_by_others: HashSet<PathBuf> = preview_state
            .packages
            .values()
            .flat_map(|r| r.files.keys().cloned())
            .collect();

        // Mirror Pass 2 multi-item stale drop reduction in dry-run preview so
        // co-owned or multi-layer batch drops report the exact same actions as
        // real delivery (e.g. restoring a user overwrite without also planning
        // a bogus `remove` for a co-owning `Create` peer).
        let mut preview_batch_dropped: HashSet<(usize, PathBuf)> = HashSet::new();
        let mut preview_batch_updated: HashMap<(usize, PathBuf), AddedSourceFile> = HashMap::new();
        let mut preview_batch_shared: HashSet<PathBuf> = HashSet::new();
        {
            let mut by_path: std::collections::BTreeMap<PathBuf, Vec<(usize, AddedSourceFile)>> =
                std::collections::BTreeMap::new();
            for (item_idx, prev) in preview_previous_records.iter().enumerate() {
                let Some(rec) = prev.as_ref() else {
                    continue;
                };
                for (manifest_path, file) in &rec.files {
                    if !preview_declared_paths.contains(manifest_path)
                        && !shared_by_others.contains(manifest_path)
                    {
                        by_path
                            .entry(manifest_path.clone())
                            .or_default()
                            .push((item_idx, file.clone()));
                    }
                }
            }
            for (manifest_path, raw_entries) in by_path {
                if raw_entries.len() < 2 {
                    continue;
                }
                let disk_digest =
                    match std::fs::symlink_metadata(project_root_canonical.join(&manifest_path)) {
                        Ok(meta)
                            if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() =>
                        {
                            crate::added_sources_state::digest_file(
                                &project_root_canonical.join(&manifest_path),
                            )
                            .ok()
                        }
                        _ => None,
                    };
                // (item_idx, file, local_backup_available, was_promoted_from_overwrite)
                let mut entries: Vec<(usize, AddedSourceFile, bool, bool)> = raw_entries
                    .into_iter()
                    .map(|(idx, f)| {
                        let owner_key = &graph.items[planned_items[idx].resolved_idx].key;
                        let avail = f.action == Some(AddedSourceFileAction::Overwrite)
                            && local_backup_available(project_dir, owner_key, &manifest_path, &f);
                        (idx, f, avail, false)
                    })
                    .collect();
                loop {
                    let mut progress = false;
                    // Rule 1: drop a `Create(d)` peer when another active entry
                    // in this batch owns digest `d`, EXCEPT when `Create(d)` sits
                    // below an active `Overwrite(d2, bak=d)` (`d2 != d`) and no
                    // other `Create(d)` or non-promoted `Overwrite(d, bak=d)` exists.
                    let create_drop_pos = entries
                        .iter()
                        .enumerate()
                        .filter(|&(pos, (_, f, _, _))| {
                            if f.action != Some(AddedSourceFileAction::Create) {
                                return false;
                            }
                            let has_non_self_overwrite_above =
                                entries.iter().enumerate().any(|(op, (_, of, _, _))| {
                                    op != pos
                                        && of.action == Some(AddedSourceFileAction::Overwrite)
                                        && of.backup_digest == f.installed_digest
                                        && of.installed_digest != f.installed_digest
                                });
                            entries
                                .iter()
                                .enumerate()
                                .any(|(op, (_, of, _, promoted))| {
                                    op != pos
                                        && of.action.is_some()
                                        && of.installed_digest == f.installed_digest
                                        && (!*promoted
                                            || of.action == Some(AddedSourceFileAction::Create))
                                        && (!has_non_self_overwrite_above
                                            || of.action == Some(AddedSourceFileAction::Create)
                                            || of.backup_digest == f.installed_digest)
                                })
                        })
                        .min_by(|(_, (idx_a, _, _, _)), (_, (idx_b, _, _, _))| {
                            let ka = &graph.items[planned_items[*idx_a].resolved_idx].key;
                            let kb = &graph.items[planned_items[*idx_b].resolved_idx].key;
                            ka.cmp(kb)
                        })
                        .map(|(pos, _)| pos);
                    if let Some(pos) = create_drop_pos {
                        let (dropped_idx, _, _, _) = entries.remove(pos);
                        preview_batch_dropped.insert((dropped_idx, manifest_path.clone()));
                        continue;
                    }
                    // Rule 2: promote a dropped `Overwrite` into its unique
                    // successor in this batch (non-disk-matching and
                    // self-same-digest layers first, never promoting a live
                    // disk-matching top layer downward into a 2-cycle).
                    let mut ow_order: Vec<usize> = entries
                        .iter()
                        .enumerate()
                        .filter(|(_, (_, f, _, _))| {
                            f.action == Some(AddedSourceFileAction::Overwrite)
                        })
                        .map(|(pos, _)| pos)
                        .collect();
                    ow_order.sort_by(|&a, &b| {
                        let (ia, fa, _, _) = &entries[a];
                        let (ib, fb, _, _) = &entries[b];
                        let on_disk_a =
                            u8::from(disk_digest.is_some() && fa.installed_digest == disk_digest);
                        let on_disk_b =
                            u8::from(disk_digest.is_some() && fb.installed_digest == disk_digest);
                        let self_a = u8::from(fa.backup_digest != fa.installed_digest);
                        let self_b = u8::from(fb.backup_digest != fb.installed_digest);
                        let ka = &graph.items[planned_items[*ia].resolved_idx].key;
                        let kb = &graph.items[planned_items[*ib].resolved_idx].key;
                        (on_disk_a, self_a, ka).cmp(&(on_disk_b, self_b, kb))
                    });
                    for pos in ow_order {
                        let (_, ref file, avail, _) = entries[pos];
                        if !avail {
                            continue;
                        }
                        let is_self_same = file.backup_digest == file.installed_digest;
                        let has_non_self_peer =
                            entries.iter().enumerate().any(|(op, (_, of, _, _))| {
                                op != pos
                                    && of.action.is_some()
                                    && of.installed_digest == file.installed_digest
                                    && !(of.action == Some(AddedSourceFileAction::Overwrite)
                                        && of.backup_digest == of.installed_digest)
                            });
                        let mut self_succs = Vec::new();
                        let mut real_succs = Vec::new();
                        for (op, (_, of, _, _)) in entries.iter().enumerate() {
                            if op == pos {
                                continue;
                            }
                            if of.action == Some(AddedSourceFileAction::Overwrite)
                                && of.backup_digest == file.installed_digest
                            {
                                // Never promote downward in a 2-cycle into a
                                // lower layer that does not match disk.
                                let is_downward_cycle = !is_self_same
                                    && of.installed_digest == file.backup_digest
                                    && of.installed_digest != disk_digest;
                                if is_downward_cycle {
                                    continue;
                                }
                                if of.installed_digest == of.backup_digest {
                                    self_succs.push(op);
                                } else {
                                    real_succs.push(op);
                                }
                            }
                        }
                        let target_pos = if real_succs.len() <= 1 {
                            if !has_non_self_peer && !self_succs.is_empty() {
                                Some(self_succs[0])
                            } else if (!has_non_self_peer || is_self_same) && real_succs.len() == 1
                            {
                                Some(real_succs[0])
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(tpos) = target_pos {
                            let promoted_backup_digest = file.backup_digest.clone();
                            let promoted_backup_mode = file.backup_mode;
                            entries[tpos].1.backup_digest = promoted_backup_digest;
                            entries[tpos].1.backup_mode = promoted_backup_mode;
                            entries[tpos].2 = true;
                            entries[tpos].3 = true;
                            let (dropped_idx, _, _, _) = entries.remove(pos);
                            preview_batch_dropped.insert((dropped_idx, manifest_path.clone()));
                            progress = true;
                            break;
                        }
                    }
                    if progress {
                        continue;
                    }
                    // Rule 3: downgrade a unique `Overwrite` successor when a
                    // dropped `Create` has no remaining non-promoted same-digest peer.
                    let mut create_downgrade = None;
                    for (pos, (_, file, _, _)) in entries.iter().enumerate() {
                        if file.action != Some(AddedSourceFileAction::Create) {
                            continue;
                        }
                        let has_peer =
                            entries
                                .iter()
                                .enumerate()
                                .any(|(op, (_, of, _, promoted))| {
                                    op != pos
                                        && of.action.is_some()
                                        && of.installed_digest == file.installed_digest
                                        && (!*promoted
                                            || of.action == Some(AddedSourceFileAction::Create))
                                });
                        if has_peer {
                            continue;
                        }
                        let succs: Vec<usize> = entries
                            .iter()
                            .enumerate()
                            .filter(|&(op, (_, of, _, _))| {
                                op != pos
                                    && of.action == Some(AddedSourceFileAction::Overwrite)
                                    && of.backup_digest == file.installed_digest
                            })
                            .map(|(op, _)| op)
                            .collect();
                        if succs.len() == 1 {
                            create_downgrade = Some((pos, succs[0]));
                            break;
                        }
                    }
                    if let Some((pos, tpos)) = create_downgrade {
                        entries[tpos].1.action = Some(AddedSourceFileAction::Create);
                        entries[tpos].1.backup_path = None;
                        entries[tpos].1.backup_digest = None;
                        entries[tpos].1.backup_mode = None;
                        entries[tpos].2 = false;
                        let (dropped_idx, _, _, _) = entries.remove(pos);
                        preview_batch_dropped.insert((dropped_idx, manifest_path.clone()));
                        progress = true;
                    }
                    if !progress {
                        break;
                    }
                }
                if entries.len() > 1 {
                    preview_batch_shared.insert(manifest_path.clone());
                }
                for (idx, file, _, _) in entries {
                    preview_batch_updated.insert((idx, manifest_path.clone()), file);
                }
            }
        }

        let mut previews = Vec::with_capacity(planned_items.len());
        let mut all_warnings = Vec::new();
        for ((item_idx, planned), preview_files) in
            planned_items.iter().enumerate().zip(preview_files_by_item)
        {
            let resolved = &graph.items[planned.resolved_idx];
            let previous_record = preview_previous_records[item_idx].as_ref();

            // Compute stale files preview if updating an existing shadcn item.
            let mut stale_files = Vec::new();
            if let Some(prev) = previous_record {
                for (manifest_path, orig_file) in &prev.files {
                    if preview_declared_paths.contains(manifest_path)
                        || preview_batch_dropped.contains(&(item_idx, manifest_path.clone()))
                    {
                        continue;
                    }
                    let file = preview_batch_updated
                        .get(&(item_idx, manifest_path.clone()))
                        .unwrap_or(orig_file);
                    let shared = shared_by_others.contains(manifest_path)
                        || preview_batch_shared.contains(manifest_path);
                    let dest = crate::added_sources_state::resolve_tracked_manifest_path_from_root(
                        &project_root_canonical,
                        manifest_path,
                    )?;
                    let current = match std::fs::symlink_metadata(&dest) {
                        Ok(meta)
                            if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() =>
                        {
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
                    let action = plan::stale_file_action(shared, file, current.as_deref());
                    stale_files.push(FileAction {
                        path: manifest_path.to_string_lossy().replace('\\', "/"),
                        action: action.as_str(),
                    });
                }
            }

            let mut dependencies_removed = Vec::new();
            if !no_install_deps
                && let Some(manifest) = preview_manifest.as_mut()
                && previous_record.is_some()
            {
                let stale = plan::stale_dependency_candidates(
                    &mut preview_state,
                    previous_record,
                    &desired_dep_names,
                );
                if !stale.is_empty() {
                    dependencies_removed = plan::remove_unchanged_dependencies(manifest, &stale)?;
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
        return Ok(ShadcnGraphOutcome {
            completion: crate::commands::install::InstallCompletion::confirmed(),
            item_jsons: Vec::new(),
            dry_run_previews: previews,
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
    let mut forced_successor_checks: Vec<(
        usize,
        PathBuf,
        String,
        String,
        AddedSourceFileAction,
        Option<String>,
    )> = Vec::new();
    let mut pre_pass1_disk_digests: HashMap<PathBuf, Option<String>> = HashMap::new();
    let item_prev_digests: Vec<HashMap<PathBuf, String>> = previous_records
        .iter()
        .map(|prev| {
            prev.as_ref()
                .map(|rec| {
                    rec.files
                        .iter()
                        .filter_map(|(p, f)| {
                            f.installed_digest.as_ref().map(|d| (p.clone(), d.clone()))
                        })
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();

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
        let previous_record = previous_records[item_idx].as_ref();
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
            let direct_previous_match = match previous_record {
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
            // On-disk case-only rename source: ONLY set when `old_path != manifest_path`,
            // both paths alias the exact same existing regular file, AND the on-disk
            // entry is not already at `dest_path`'s spelling. Holds the actual on-disk
            // relative path (e.g. `FOO.tsx` if locally renamed from `foo.tsx`) so
            // rollback restores the user's real local filename spelling.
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
            // Provenance-migration source: set for `SameFileNeedsRename`,
            // `SameFileAlreadyRenamed`, and `MissingCaseAlias` so backups migrate
            // cleanly and stale reconciliation skips `old_path`.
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
                && (effective_previous.is_some() || other_owners_by_id.contains_key(&manifest_id)))
            .then(|| crate::added_sources_state::digest_file(dest_path))
            .transpose()?;
            pre_pass1_disk_digests
                .entry(manifest_path.clone())
                .or_insert_with(|| current_digest.clone());
            let shadowed_by_other_overwrite = is_shadowed_by_other_overwrite(
                &project_root_canonical,
                &manifest_path,
                dest_path,
                migrated_old_manifest_path.as_deref(),
                effective_previous,
                current_digest.as_deref(),
                &added_sources_state.packages,
            )?;
            let previous_is_current = !shadowed_by_other_overwrite
                && plan::managed_file_matches(effective_previous, current_digest.as_deref());
            let incoming_digest = crate::added_sources_state::digest_bytes(file.content.as_bytes());
            let mut matching_other_owners: Vec<(String, PathBuf)> = Vec::new();
            if let Some(disk_digest) = current_digest.as_deref()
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
                        || other_file.installed_digest.as_deref() != Some(disk_digest)
                    {
                        continue;
                    }
                    let same_file = other_path == &manifest_path
                        || migrated_old_manifest_path.as_deref() == Some(other_path.as_path())
                        || classify_existing_alias(
                            &project_root_canonical.join(other_path),
                            dest_path,
                        )?
                        .is_some();
                    if same_file {
                        matching_other_owners.push((other_key.clone(), other_path.clone()));
                    }
                }
            }
            let same_origin_co_owner: Option<(String, PathBuf)> = if effective_previous.is_none() {
                let item_name_trimmed = resolved.item.name.trim();
                matching_other_owners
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
                    // Validate/migrate provenance BEFORE renaming on disk so a
                    // missing/corrupt backup never leaves disk mutated.
                    let tracked = if let Some((old_manifest_path, old_owner, old_file, _)) =
                        &transferred_previous
                    {
                        transferred_from_in_pass1
                            .insert((old_owner.clone(), old_manifest_path.clone()));
                        if old_manifest_path != &manifest_path {
                            migrated_from_by_item[item_idx]
                                .insert(manifest_path.clone(), old_manifest_path.clone());
                        }
                        transfer_file_provenance(
                            project_dir,
                            &project_root_canonical,
                            old_owner,
                            &resolved.key,
                            old_manifest_path,
                            &manifest_path,
                            &file.source_path,
                            old_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?
                    } else if let Some(old_rel) = &migrated_old_manifest_path {
                        migrated_from_by_item[item_idx]
                            .insert(manifest_path.clone(), old_rel.clone());
                        transfer_file_provenance(
                            project_dir,
                            &project_root_canonical,
                            &resolved.key,
                            &resolved.key,
                            old_rel,
                            &manifest_path,
                            &file.source_path,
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
                    if let Some(old_rel) = &case_only_rename_from {
                        rename_case_only_with_rollback(
                            &project_root_canonical.join(old_rel),
                            dest_path,
                            Some(file.content.as_bytes()),
                            &mut tx,
                        )?;
                    }
                    if migrated_old_manifest_path.is_some() {
                        for (other_key, other_path) in &matching_other_owners {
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
            // with the exact same bytes, record clean `Create` co-ownership
            // (even under `--force`) rather than layering a redundant
            // same-bytes `Overwrite` backup on top of an existing owner.
            if effective_previous.is_none()
                && dest_existed
                && current_digest.as_deref() == Some(incoming_digest.as_str())
                && let Some((_, existing_manifest_path)) = matching_other_owners.first()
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
                        if let Some(mut prev) = direct_previous_file {
                            // If another tracked co-owner (NOT an overwrite
                            // successor referencing `prev.installed_digest`,
                            // checking both out-of-graph and in-graph records)
                            // already updated this exact file to `incoming_digest`,
                            // heal the stale digest while preserving provenance.
                            // Never self-heal an `Overwrite` onto another
                            // distinct `Overwrite` peer (which would create a
                            // dual-overwrite pair with no `Create` peer).
                            let mut has_overwrite_successor = false;
                            if let Some(old_d) = prev.installed_digest.as_deref() {
                                if let Some(cands) = other_owners_by_id.get(&manifest_id) {
                                    for (k, p) in cands {
                                        let is_succ = added_sources_state
                                            .packages
                                            .get(k)
                                            .and_then(|r| r.files.get(p))
                                            .is_some_and(|f| {
                                                f.action == Some(AddedSourceFileAction::Overwrite)
                                                    && f.backup_digest.as_deref() == Some(old_d)
                                            });
                                        if is_succ
                                            && (p == &manifest_path
                                                || migrated_old_manifest_path.as_deref()
                                                    == Some(p.as_path())
                                                || classify_existing_alias(
                                                    &project_root_canonical.join(p),
                                                    dest_path,
                                                )?
                                                .is_some())
                                        {
                                            has_overwrite_successor = true;
                                            break;
                                        }
                                    }
                                }
                                if !has_overwrite_successor {
                                    for (other_idx, other_prev) in
                                        previous_records.iter().enumerate()
                                    {
                                        if other_idx == item_idx {
                                            continue;
                                        }
                                        let Some(other_rec) = other_prev.as_ref() else {
                                            continue;
                                        };
                                        let Some(paths) =
                                            prev_record_by_id[other_idx].get(&manifest_id)
                                        else {
                                            continue;
                                        };
                                        for p in paths {
                                            let is_succ = other_rec.files.get(p).is_some_and(|f| {
                                                f.action == Some(AddedSourceFileAction::Overwrite)
                                                    && f.backup_digest.as_deref() == Some(old_d)
                                            });
                                            if is_succ
                                                && (p == &manifest_path
                                                    || migrated_old_manifest_path.as_deref()
                                                        == Some(p.as_path())
                                                    || classify_existing_alias(
                                                        &project_root_canonical.join(p),
                                                        dest_path,
                                                    )?
                                                    .is_some())
                                            {
                                                has_overwrite_successor = true;
                                                break;
                                            }
                                        }
                                        if has_overwrite_successor {
                                            break;
                                        }
                                    }
                                }
                            }
                            let would_create_dual_overwrite = prev.action
                                == Some(AddedSourceFileAction::Overwrite)
                                && (matching_other_owners.iter().any(|(k, p)| {
                                    added_sources_state
                                        .packages
                                        .get(k)
                                        .and_then(|r| r.files.get(p))
                                        .is_some_and(|f| {
                                            f.action == Some(AddedSourceFileAction::Overwrite)
                                        })
                                }) || per_item_stats.iter().any(|stats| {
                                    stats.tracked_files.iter().any(|(p, f)| {
                                        p == &manifest_path
                                            && f.action == Some(AddedSourceFileAction::Overwrite)
                                            && f.installed_digest.as_deref()
                                                == Some(incoming_digest.as_str())
                                    })
                                }));
                            if matches!(action, ConflictAction::Unchanged)
                                && prev.action.is_some()
                                && !has_overwrite_successor
                                && !would_create_dual_overwrite
                                && !matching_other_owners.is_empty()
                            {
                                prev.installed_digest = Some(incoming_digest);
                                prev.source = Some(PathBuf::from(&file.source_path));
                            }
                            let kept_path = case_only_rename_from.unwrap_or(manifest_path);
                            if let Some(old_rel) = &migrated_old_manifest_path
                                && old_rel != &kept_path
                                && prev.action.is_some()
                            {
                                migrated_from_by_item[item_idx]
                                    .insert(kept_path.clone(), old_rel.clone());
                                for (other_key, other_path) in &matching_other_owners {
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
                                let adopted = transfer_file_provenance(
                                    project_dir,
                                    &project_root_canonical,
                                    &resolved.key,
                                    &resolved.key,
                                    old_rel,
                                    &kept_path,
                                    &file.source_path,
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
                            }
                            let adopted = transfer_file_provenance(
                                project_dir,
                                &project_root_canonical,
                                old_owner,
                                &resolved.key,
                                old_manifest_path,
                                &kept_path,
                                &file.source_path,
                                old_file,
                                &mut tx,
                                &mut obsolete_transferred_backups,
                            )?;
                            tracked_files.push((kept_path, adopted));
                        } else if matches!(action, ConflictAction::Unchanged)
                            && let Some((_, existing_manifest_path)) = matching_other_owners.first()
                        {
                            // Another tracked record already delivered these exact
                            // bytes; record co-ownership under the existing owner's
                            // exact manifest path so `remove` recognizes shared
                            // ownership even across case aliases on APFS/NTFS.
                            tracked_files.push((
                                existing_manifest_path.clone(),
                                AddedSourceFile {
                                    source: Some(PathBuf::from(&file.source_path)),
                                    installed_digest: Some(incoming_digest),
                                    action: Some(AddedSourceFileAction::Create),
                                    backup_path: None,
                                    backup_digest: None,
                                    backup_mode: None,
                                },
                            ));
                        }
                        continue;
                    }
                }
            }

            // Same-origin shadcn co-owner (e.g. `@t/button` already installed at
            // v1 and now `http://.../r/button.json` arrives at v1 or v2): treat
            // the unmodified managed file as owned, skip identical writes, or
            // update in place and refresh every co-owner's digest.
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
                let top_overwrite_peer = pick_top_overwrite_peer(
                    &matching_other_owners,
                    &added_sources_state.packages,
                    &previous_graph_indexes.all_installed_digests,
                );
                for (other_key, other_path) in &matching_other_owners {
                    let is_create = added_sources_state
                        .packages
                        .get(other_key)
                        .and_then(|r| r.files.get(other_path))
                        .is_some_and(|f| f.action == Some(AddedSourceFileAction::Create));
                    let is_top_overwrite = top_overwrite_peer
                        .as_ref()
                        .is_some_and(|(tk, tp)| tk == other_key && tp == other_path);
                    if is_create || is_top_overwrite {
                        co_owner_digest_updates.push((
                            other_key.clone(),
                            other_path.clone(),
                            other_path.clone(),
                            incoming_digest.clone(),
                        ));
                    }
                }
                tracked_files.push((
                    existing_manifest_path.clone(),
                    AddedSourceFile {
                        source: Some(PathBuf::from(&file.source_path)),
                        installed_digest: Some(incoming_digest),
                        action: Some(AddedSourceFileAction::Create),
                        backup_path: None,
                        backup_digest: None,
                        backup_mode: None,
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

            // If a forced/interactive update of a lower layer (`prev`) is about
            // to overwrite a file currently owned on disk by its unique
            // out-of-graph overwrite successor (`succ.backup_digest == old_d`
            // and `succ.installed_digest == current_digest != incoming_digest`),
            // re-link `prev` to the top of the stack: hand `prev`'s provenance
            // up to `succ`, then take a fresh backup of the current disk bytes
            // so the chain stays linear and completely unwindable.
            let mut relinked_lower_layer = false;
            if !previous_is_current
                && dest_existed
                && current_digest.as_deref() != Some(incoming_digest.as_str())
                && let Some(prev) = direct_previous_file.as_ref().filter(|p| p.action.is_some())
                && let Some(old_d) = prev.installed_digest.as_deref()
            {
                let other_owns_old_d = other_owners_by_id.get(&manifest_id).is_some_and(|cands| {
                    cands.iter().any(|(k, p)| {
                        added_sources_state
                            .packages
                            .get(k)
                            .and_then(|r| r.files.get(p))
                            .is_some_and(|f| {
                                f.action.is_some() && f.installed_digest.as_deref() == Some(old_d)
                            })
                    })
                }) || per_item_stats.iter().any(|stats| {
                    stats.tracked_files.iter().any(|(p, f)| {
                        p == &manifest_path
                            && f.action.is_some()
                            && f.installed_digest.as_deref() == Some(old_d)
                    })
                });
                if !other_owns_old_d {
                    let matching_succs: Vec<(String, PathBuf)> = matching_other_owners
                        .iter()
                        .filter(|(k, p)| {
                            added_sources_state
                                .packages
                                .get(k)
                                .and_then(|r| r.files.get(p))
                                .is_some_and(|f| {
                                    f.action == Some(AddedSourceFileAction::Overwrite)
                                        && f.backup_digest.as_deref() == Some(old_d)
                                })
                        })
                        .cloned()
                        .collect();
                    let prev_old_path = migrated_old_manifest_path
                        .as_deref()
                        .unwrap_or(&manifest_path);
                    let can_relink = matching_succs.len() == 1
                        && (prev.action == Some(AddedSourceFileAction::Create)
                            || local_backup_available(
                                project_dir,
                                &resolved.key,
                                prev_old_path,
                                prev,
                            ));
                    if can_relink {
                        let (succ_key, succ_path) = &matching_succs[0];
                        match prev.action.expect("checked above") {
                            AddedSourceFileAction::Overwrite => {
                                let succ_source = added_sources_state
                                    .packages
                                    .get(succ_key)
                                    .and_then(|r| r.files.get(succ_path))
                                    .and_then(|f| f.source.as_deref())
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .unwrap_or_default();
                                let adopted = transfer_file_provenance(
                                    project_dir,
                                    &project_root_canonical,
                                    &resolved.key,
                                    succ_key,
                                    prev_old_path,
                                    succ_path,
                                    &succ_source,
                                    prev,
                                    &mut tx,
                                    &mut obsolete_transferred_backups,
                                )?;
                                if let Some(sf) = added_sources_state
                                    .packages
                                    .get_mut(succ_key)
                                    .and_then(|r| r.files.get_mut(succ_path))
                                {
                                    sf.action = adopted.action;
                                    sf.backup_path = adopted.backup_path;
                                    sf.backup_digest = adopted.backup_digest;
                                    sf.backup_mode = adopted.backup_mode;
                                }
                                relinked_lower_layer = true;
                            }
                            AddedSourceFileAction::Create => {
                                if let Some(sf) = added_sources_state
                                    .packages
                                    .get_mut(succ_key)
                                    .and_then(|r| r.files.get_mut(succ_path))
                                {
                                    retire_validated_backup(
                                        &project_root_canonical,
                                        succ_key,
                                        succ_path,
                                        sf,
                                        &mut obsolete_transferred_backups,
                                    )?;
                                }
                                relinked_lower_layer = true;
                            }
                        }
                    }
                }
            }

            let (source_action, backup_path, backup_digest, backup_mode, destination_snapshot) =
                if !relinked_lower_layer
                    && let Some(prev) = direct_previous_file.as_ref().filter(|p| p.action.is_some())
                {
                    if let Some(old_rel) = &migrated_old_manifest_path {
                        migrated_from_by_item[item_idx]
                            .insert(manifest_path.clone(), old_rel.clone());
                        let adopted = transfer_file_provenance(
                            project_dir,
                            &project_root_canonical,
                            &resolved.key,
                            &resolved.key,
                            old_rel,
                            &manifest_path,
                            &file.source_path,
                            prev,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                        (
                            adopted.action.unwrap_or(AddedSourceFileAction::Create),
                            adopted.backup_path,
                            adopted.backup_digest,
                            adopted.backup_mode,
                            None,
                        )
                    } else {
                        let (action, bp, bd, bm) = validate_previous_file_provenance(
                            project_dir,
                            &resolved.key,
                            &manifest_path,
                            prev,
                        )?;
                        (action, bp, bd, bm, None)
                    }
                } else if let Some((old_manifest_path, old_owner, old_file, _)) =
                    transferred_previous
                        .as_ref()
                        .filter(|(_, _, f, _)| f.action.is_some())
                {
                    transferred_from_in_pass1
                        .insert((old_owner.clone(), old_manifest_path.clone()));
                    if old_manifest_path != &manifest_path {
                        migrated_from_by_item[item_idx]
                            .insert(manifest_path.clone(), old_manifest_path.clone());
                    }
                    let adopted = transfer_file_provenance(
                        project_dir,
                        &project_root_canonical,
                        old_owner,
                        &resolved.key,
                        old_manifest_path,
                        &manifest_path,
                        &file.source_path,
                        old_file,
                        &mut tx,
                        &mut obsolete_transferred_backups,
                    )?;
                    (
                        adopted.action.unwrap_or(AddedSourceFileAction::Create),
                        adopted.backup_path,
                        adopted.backup_digest,
                        adopted.backup_mode,
                        None,
                    )
                } else if dest_existed {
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
                        project_dir,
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
                        Some(snapshot_file),
                    )
                } else {
                    if direct_previous_file.as_ref().is_some_and(|p| {
                        p.backup_path.is_some()
                            || p.backup_digest.is_some()
                            || p.backup_mode.is_some()
                    }) {
                        return Err(LpmError::SourcePackage(format!(
                            "source state for '{}' has backup metadata without overwrite ownership",
                            manifest_path.display()
                        )));
                    }
                    (AddedSourceFileAction::Create, None, None, None, None)
                };

            // If a managed `Overwrite(Y, bak=X)` (`Y != X`) updates its file
            // back to `X` while another active surviving owner (or a dropping
            // in-graph `Create(X)` with no `Overwrite` holding `X`) owns
            // `(manifest_path, X)` and no overwrite successor sits above `Y`,
            // downgrade to `Create(X)` and retire the validated backup so
            // removing all owners cleans up completely.
            let (source_action, backup_path, backup_digest, backup_mode) = if !relinked_lower_layer
                && (previous_is_current
                    || current_digest.as_deref() == Some(incoming_digest.as_str()))
                && source_action == AddedSourceFileAction::Overwrite
                && effective_previous
                    .is_some_and(|prev| prev.installed_digest != prev.backup_digest)
                && backup_digest.as_deref() == Some(incoming_digest.as_str())
            {
                let old_installed = effective_previous.and_then(|p| p.installed_digest.as_deref());
                let has_overwrite_above_old = old_installed.is_some_and(|old_d| {
                    other_owners_by_id.get(&manifest_id).is_some_and(|cands| {
                        cands.iter().any(|(k, p)| {
                            added_sources_state
                                .packages
                                .get(k)
                                .and_then(|r| r.files.get(p))
                                .is_some_and(|f| {
                                    f.action == Some(AddedSourceFileAction::Overwrite)
                                        && f.backup_digest.as_deref() == Some(old_d)
                                })
                        })
                    })
                });
                let mut another_owner_holds_backup = false;
                if !has_overwrite_above_old {
                    if let Some(cands) = other_owners_by_id.get(&manifest_id) {
                        for (k, p) in cands {
                            let matches_digest = added_sources_state
                                .packages
                                .get(k)
                                .and_then(|r| r.files.get(p))
                                .is_some_and(|f| {
                                    f.action.is_some()
                                        && f.installed_digest.as_deref()
                                            == Some(incoming_digest.as_str())
                                });
                            if matches_digest
                                && (p == &manifest_path
                                    || migrated_old_manifest_path.as_deref() == Some(p.as_path())
                                    || classify_existing_alias(
                                        &project_root_canonical.join(p),
                                        dest_path,
                                    )?
                                    .is_some())
                            {
                                another_owner_holds_backup = true;
                                break;
                            }
                        }
                    }
                    if !another_owner_holds_backup {
                        another_owner_holds_backup = per_item_stats.iter().any(|stats| {
                            stats.tracked_files.iter().any(|(p, f)| {
                                p == &manifest_path
                                    && f.action.is_some()
                                    && f.installed_digest.as_deref()
                                        == Some(incoming_digest.as_str())
                            })
                        }) || ((item_idx + 1)..planned_items.len())
                            .any(|other_idx| {
                                let keeps_same_digest = planned_items[other_idx]
                                    .files
                                    .iter()
                                    .zip(final_dests_by_item[other_idx].iter())
                                    .any(|(of, od)| {
                                        od == dest_path
                                            && crate::added_sources_state::digest_bytes(
                                                of.content.as_bytes(),
                                            ) == incoming_digest
                                    });
                                keeps_same_digest
                                    && previous_records[other_idx].as_ref().is_some_and(|rec| {
                                        rec.files.get(&manifest_path).is_some_and(|f| {
                                            f.action.is_some()
                                                && f.installed_digest.as_deref()
                                                    == Some(incoming_digest.as_str())
                                        })
                                    })
                            });
                    }
                    // Also handle simultaneous in-graph `Create(X)` drop +
                    // `Overwrite(Y, bak=X)` convergence when no `Overwrite`
                    // holds `X` (so `X` was package-created, not a user file).
                    if !another_owner_holds_backup {
                        let any_overwrite_holds_incoming = previous_records
                            .iter()
                            .flatten()
                            .chain(added_sources_state.packages.values())
                            .any(|rec| {
                                rec.files.get(&manifest_path).is_some_and(|f| {
                                    f.action == Some(AddedSourceFileAction::Overwrite)
                                        && f.installed_digest.as_deref()
                                            == Some(incoming_digest.as_str())
                                })
                            });
                        if !any_overwrite_holds_incoming {
                            another_owner_holds_backup = previous_records
                                .iter()
                                .enumerate()
                                .filter(|&(other_idx, _)| other_idx != item_idx)
                                .any(|(_, prev_rec)| {
                                    prev_rec.as_ref().is_some_and(|rec| {
                                        rec.files.get(&manifest_path).is_some_and(|f| {
                                            f.action == Some(AddedSourceFileAction::Create)
                                                && f.installed_digest.as_deref()
                                                    == Some(incoming_digest.as_str())
                                        })
                                    })
                                });
                        }
                    }
                }
                if another_owner_holds_backup {
                    if let Some(bp) = backup_path {
                        let validated_rel =
                            crate::added_sources_state::validate_recorded_backup_path(
                                &resolved.key,
                                &manifest_path,
                                &bp,
                            )?;
                        obsolete_transferred_backups
                            .push(project_root_canonical.join(validated_rel));
                    }
                    (AddedSourceFileAction::Create, None, None, None)
                } else {
                    (source_action, backup_path, backup_digest, backup_mode)
                }
            } else {
                (source_action, backup_path, backup_digest, backup_mode)
            };

            // Record forced/interactive updates that move a stale record (`old_d`)
            // so post-Sub-pass-2A can cleanly downgrade a unique surviving
            // overwrite successor (`backup_digest == old_d`,
            // `installed_digest == incoming_digest`), or retire a dropped
            // successor when `prev` was `Create(old_d)`.
            if !relinked_lower_layer
                && !previous_is_current
                && dest_existed
                && let Some(prev) = direct_previous_file.as_ref().filter(|p| p.action.is_some())
                && let Some(old_d) = prev.installed_digest.as_deref()
                && old_d != incoming_digest.as_str()
                && (current_digest.as_deref() == Some(incoming_digest.as_str())
                    || prev.action == Some(AddedSourceFileAction::Create))
            {
                forced_successor_checks.push((
                    item_idx,
                    manifest_path.clone(),
                    old_d.to_string(),
                    incoming_digest.clone(),
                    prev.action.expect("checked above"),
                    prev.backup_digest.clone(),
                ));
            }

            // For an in-place case-only rename on case-insensitive filesystems,
            // snapshot, write, and guard through `old_abs` FIRST, then rename
            // `old_abs -> dest_path`. Because `ManifestTransaction::drop` runs
            // `on_rollback` hooks BEFORE snapshot restores, rollback renames
            // `dest_path -> old_abs` (only if bytes match) and then restores
            // the original bytes directly onto `old_abs`, preserving both bytes
            // and original filename casing on APFS and Windows NTFS.
            let write_target = case_only_rename_from.as_ref().map_or_else(
                || dest_path.clone(),
                |old_rel| project_root_canonical.join(old_rel),
            );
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

            if case_only_rename_from.is_some() {
                rename_case_only_with_rollback(
                    &write_target,
                    dest_path,
                    Some(file.content.as_bytes()),
                    &mut tx,
                )?;
            }

            // Refresh out-of-graph co-owners whose digest matched the old
            // on-disk bytes when this write is a managed update (NOT a brand-new
            // `--force` overwrite creating a backup of another package's file).
            // Never mutate an out-of-graph `Overwrite` peer into a non-self-same
            // dual-overwrite pair when this write is itself `Overwrite`, and
            // never update more than one `Overwrite` peer for `Create` writes.
            if previous_is_current && !matching_other_owners.is_empty() {
                let top_overwrite_peer = if source_action == AddedSourceFileAction::Create {
                    pick_top_overwrite_peer(
                        &matching_other_owners,
                        &added_sources_state.packages,
                        &previous_graph_indexes.all_installed_digests,
                    )
                } else {
                    None
                };
                for (other_key, other_path) in &matching_other_owners {
                    let other_file = added_sources_state
                        .packages
                        .get(other_key)
                        .and_then(|r| r.files.get(other_path));
                    let is_create =
                        other_file.is_some_and(|f| f.action == Some(AddedSourceFileAction::Create));
                    let is_top_overwrite = top_overwrite_peer
                        .as_ref()
                        .is_some_and(|(tk, tp)| tk == other_key && tp == other_path);
                    let becomes_self_same_overwrite = source_action
                        == AddedSourceFileAction::Overwrite
                        && other_file.is_some_and(|f| {
                            f.action == Some(AddedSourceFileAction::Overwrite)
                                && f.backup_digest.as_deref() == Some(incoming_digest.as_str())
                        });
                    if !is_create && !is_top_overwrite && !becomes_self_same_overwrite {
                        continue;
                    }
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

            tracked_files.push((
                manifest_path,
                AddedSourceFile {
                    source: Some(PathBuf::from(&file.source_path)),
                    installed_digest: Some(incoming_digest),
                    action: Some(source_action),
                    backup_path,
                    backup_digest,
                    backup_mode,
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
    // co-owners whose files were updated by Pass 1.
    let mut renamed_out_of_graph_paths: HashMap<(String, PathBuf), PathBuf> = HashMap::new();
    for (other_key, old_path, new_path, new_digest) in co_owner_digest_updates {
        if let Some(other_rec) = added_sources_state.packages.get_mut(&other_key)
            && let Some(mut other_file) = other_rec.files.remove(&old_path)
        {
            if new_path != old_path && other_file.action == Some(AddedSourceFileAction::Overwrite) {
                let source_str = other_file
                    .source
                    .as_deref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                other_file = transfer_file_provenance(
                    project_dir,
                    &project_root_canonical,
                    &other_key,
                    &other_key,
                    &old_path,
                    &new_path,
                    &source_str,
                    &other_file,
                    &mut tx,
                    &mut obsolete_transferred_backups,
                )?;
            }
            if new_path != old_path {
                renamed_out_of_graph_paths
                    .insert((other_key.clone(), old_path.clone()), new_path.clone());
            }
            other_file.installed_digest = Some(new_digest);
            other_rec.files.insert(new_path, other_file);
        }
    }

    // Pass 2: reconcile stale files against the complete post-Pass-0 declared
    // set plus any pre-write matched alias paths and any on-disk case/Unicode
    // aliases of declared paths (preventing Pass 2 from restoring a dropped
    // case-variant path over a file just written in Pass 1 on APFS/NTFS).
    let mut all_declared_paths = final_declared_manifest_paths;
    all_declared_paths.extend(matched_old_manifest_paths);
    let mut alias_of_declared: HashMap<PathBuf, PathBuf> = HashMap::new();
    {
        let mut decl_by_id: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for p in &all_declared_paths {
            decl_by_id
                .entry(portable_manifest_identity(p))
                .or_default()
                .push(p.clone());
        }
        let mut aliased_paths: Vec<(PathBuf, PathBuf)> = Vec::new();
        for prev in previous_records.iter().flatten() {
            for old_path in prev.files.keys() {
                if all_declared_paths.contains(old_path) {
                    continue;
                }
                if let Some(cands) = decl_by_id.get(&portable_manifest_identity(old_path)) {
                    let old_abs = project_root_canonical.join(old_path);
                    for decl_path in cands {
                        if classify_existing_alias(
                            &old_abs,
                            &project_root_canonical.join(decl_path),
                        )?
                        .is_some()
                        {
                            aliased_paths.push((old_path.clone(), decl_path.clone()));
                            break;
                        }
                    }
                }
            }
        }
        for (old_path, decl_path) in aliased_paths {
            all_declared_paths.insert(old_path.clone());
            alias_of_declared.insert(old_path, decl_path);
        }
    }

    let mut dropped_overwrites: Vec<(usize, PathBuf, AddedSourceFile)> = Vec::new();
    let mut dropped_creates: Vec<(usize, PathBuf, AddedSourceFile)> = Vec::new();
    let mut dropped_or_transferred_self_same_overwrite_digests: HashSet<(PathBuf, String)> =
        HashSet::new();
    for (item_idx, previous_record) in previous_records.iter().enumerate() {
        let Some(prev) = previous_record.as_ref() else {
            continue;
        };
        let old_owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
        for (old_path, old_file) in &prev.files {
            let Some(old_action) = old_file.action else {
                continue;
            };
            if !all_declared_paths.contains(old_path) {
                continue;
            }
            if transferred_from_in_pass1.contains(&(old_owner_key.clone(), old_path.clone())) {
                if old_action == AddedSourceFileAction::Overwrite
                    && old_file.backup_digest == old_file.installed_digest
                    && let Some(d) = &old_file.installed_digest
                {
                    dropped_or_transferred_self_same_overwrite_digests
                        .insert((old_path.clone(), d.clone()));
                }
                continue;
            }
            if per_item_stats[item_idx].tracked_files.iter().any(|(p, _)| {
                p == old_path || migrated_from_by_item[item_idx].get(p) == Some(old_path)
            }) {
                continue;
            }
            match old_action {
                AddedSourceFileAction::Overwrite => {
                    if old_file.backup_digest == old_file.installed_digest
                        && let Some(d) = &old_file.installed_digest
                    {
                        dropped_or_transferred_self_same_overwrite_digests
                            .insert((old_path.clone(), d.clone()));
                    }
                    dropped_overwrites.push((item_idx, old_path.clone(), old_file.clone()));
                }
                AddedSourceFileAction::Create => {
                    dropped_creates.push((item_idx, old_path.clone(), old_file.clone()));
                }
            }
        }
    }

    // Sort self-same-digest dropped overwrites (`backup == installed`) before
    // non-self-same-digest dropped overwrites so multi-layer chains like
    // `A(U, bak=W) -> B(U, bak=U) -> C(Y, bak=U)` promote `B` before `A`
    // regardless of CLI argument order.
    dropped_overwrites.sort_by(|(ia, pa, fa), (ib, pb, fb)| {
        let self_a = u8::from(fa.backup_digest != fa.installed_digest);
        let self_b = u8::from(fb.backup_digest != fb.installed_digest);
        let ka = &graph.items[planned_items[*ia].resolved_idx].key;
        let kb = &graph.items[planned_items[*ib].resolved_idx].key;
        (self_a, pa, ka).cmp(&(self_b, pb, kb))
    });
    // Cache `local_backup_available` once per dropped overwrite outside the
    // fixed-point loop to avoid O(N^2) backup hashing on deep stacks.
    let dropped_overwrite_backup_available: Vec<bool> = dropped_overwrites
        .iter()
        .map(|(item_idx, old_path, old_file)| {
            let old_owner_key = &graph.items[planned_items[*item_idx].resolved_idx].key;
            local_backup_available(project_dir, old_owner_key, old_path, old_file)
        })
        .collect();

    enum PrePass2Successor {
        InGraph { item_idx: usize, file_idx: usize },
        OutOfGraph { pkg_key: String, path: PathBuf },
    }
    let mut resolved_dropped_overwrites: Vec<bool> = vec![false; dropped_overwrites.len()];
    loop {
        let mut progress = false;
        for (drop_idx, (item_idx, old_path, old_file)) in dropped_overwrites.iter().enumerate() {
            if resolved_dropped_overwrites[drop_idx]
                || !dropped_overwrite_backup_available[drop_idx]
            {
                continue;
            }
            let item_idx = *item_idx;
            let old_owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
            let aliased_decl = alias_of_declared.get(old_path);
            let mut handed_off = false;

            // 1. Surviving in-graph `Create` co-owner (exact, migrated, or case-aliased).
            'create_in_graph: for other_idx in 0..per_item_stats.len() {
                if other_idx == item_idx {
                    continue;
                }
                let other_owner_key = &graph.items[planned_items[other_idx].resolved_idx].key;
                let other_prev_digest = item_prev_digests[other_idx].get(old_path);
                for (tracked_path, tracked_file) in &mut per_item_stats[other_idx].tracked_files {
                    let path_matches = tracked_path == old_path
                        || migrated_from_by_item[other_idx].get(tracked_path) == Some(old_path)
                        || aliased_decl == Some(tracked_path);
                    let digest_matches = tracked_file.installed_digest == old_file.installed_digest
                        || (other_prev_digest.is_some()
                            && other_prev_digest == old_file.installed_digest.as_ref());
                    if path_matches
                        && tracked_file.action == Some(AddedSourceFileAction::Create)
                        && digest_matches
                    {
                        let new_source = tracked_file
                            .source
                            .as_deref()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let adopted = transfer_file_provenance(
                            project_dir,
                            &project_root_canonical,
                            old_owner_key,
                            other_owner_key,
                            old_path,
                            tracked_path,
                            &new_source,
                            old_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                        tracked_file.action = adopted.action;
                        tracked_file.backup_path = adopted.backup_path;
                        tracked_file.backup_digest = adopted.backup_digest;
                        tracked_file.backup_mode = adopted.backup_mode;
                        handed_off = true;
                        break 'create_in_graph;
                    }
                }
            }

            // 2. Surviving out-of-graph `Create` co-owner in `added_sources_state`.
            if !handed_off {
                let out_create = added_sources_state.packages.iter().find_map(|(k, rec)| {
                    let out_path = renamed_out_of_graph_paths
                        .get(&(k.clone(), old_path.clone()))
                        .unwrap_or(old_path);
                    rec.files
                        .get(out_path)
                        .is_some_and(|f| {
                            f.action == Some(AddedSourceFileAction::Create)
                                && f.installed_digest == old_file.installed_digest
                        })
                        .then(|| (k.clone(), out_path.clone()))
                });
                if let Some((co_key, out_path)) = out_create {
                    let new_source = added_sources_state
                        .packages
                        .get(&co_key)
                        .and_then(|rec| rec.files.get(&out_path))
                        .and_then(|f| f.source.as_deref())
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let adopted = transfer_file_provenance(
                        project_dir,
                        &project_root_canonical,
                        old_owner_key,
                        &co_key,
                        old_path,
                        &out_path,
                        &new_source,
                        old_file,
                        &mut tx,
                        &mut obsolete_transferred_backups,
                    )?;
                    if let Some(co_file) = added_sources_state
                        .packages
                        .get_mut(&co_key)
                        .and_then(|rec| rec.files.get_mut(&out_path))
                    {
                        co_file.action = adopted.action;
                        co_file.backup_path = adopted.backup_path;
                        co_file.backup_digest = adopted.backup_digest;
                        co_file.backup_mode = adopted.backup_mode;
                    }
                    handed_off = true;
                }
            }

            // 3. Surviving in-graph or out-of-graph `Overwrite` successor
            //    (self-same-digest layer first, requiring <= 1 real successor,
            //    and blocking 2-cycle downward promotions that would overwrite
            //    a lower layer's original backup).
            if !handed_off {
                let is_self_same = old_file.backup_digest == old_file.installed_digest;
                let pre_disk_digest = pre_pass1_disk_digests
                    .get(aliased_decl.unwrap_or(old_path))
                    .and_then(Option::as_deref);
                let has_non_self_peer_in_graph = (0..per_item_stats.len())
                    .filter(|&i| i != item_idx)
                    .any(|i| {
                        per_item_stats[i].tracked_files.iter().any(|(p, f)| {
                            (p == old_path
                                || migrated_from_by_item[i].get(p) == Some(old_path)
                                || aliased_decl == Some(p))
                                && f.action.is_some()
                                && f.installed_digest == old_file.installed_digest
                                && !(f.action == Some(AddedSourceFileAction::Overwrite)
                                    && f.backup_digest == f.installed_digest)
                        })
                    });
                let has_non_self_peer_out_of_graph =
                    added_sources_state.packages.iter().any(|(k, rec)| {
                        let out_path = renamed_out_of_graph_paths
                            .get(&(k.clone(), old_path.clone()))
                            .unwrap_or(old_path);
                        rec.files.get(out_path).is_some_and(|f| {
                            f.action.is_some()
                                && f.installed_digest == old_file.installed_digest
                                && !(f.action == Some(AddedSourceFileAction::Overwrite)
                                    && f.backup_digest == f.installed_digest)
                        })
                    });
                let has_non_self_peer =
                    has_non_self_peer_in_graph || has_non_self_peer_out_of_graph;

                let mut self_succs: Vec<PrePass2Successor> = Vec::new();
                let mut real_succs: Vec<PrePass2Successor> = Vec::new();
                for (other_idx, stats) in per_item_stats.iter().enumerate() {
                    if other_idx == item_idx {
                        continue;
                    }
                    for (file_idx, (tracked_path, tracked_file)) in
                        stats.tracked_files.iter().enumerate()
                    {
                        let path_matches = tracked_path == old_path
                            || migrated_from_by_item[other_idx].get(tracked_path) == Some(old_path)
                            || aliased_decl == Some(tracked_path);
                        if path_matches
                            && tracked_file.action == Some(AddedSourceFileAction::Overwrite)
                            && tracked_file.backup_digest == old_file.installed_digest
                        {
                            let is_downward_cycle = !is_self_same
                                && tracked_file.installed_digest == old_file.backup_digest
                                && tracked_file.installed_digest.as_deref() != pre_disk_digest;
                            if is_downward_cycle {
                                continue;
                            }
                            let entry = PrePass2Successor::InGraph {
                                item_idx: other_idx,
                                file_idx,
                            };
                            if tracked_file.installed_digest == tracked_file.backup_digest {
                                self_succs.push(entry);
                            } else {
                                real_succs.push(entry);
                            }
                        }
                    }
                }
                for (k, rec) in &added_sources_state.packages {
                    let out_path = renamed_out_of_graph_paths
                        .get(&(k.clone(), old_path.clone()))
                        .unwrap_or(old_path);
                    if let Some(f) = rec.files.get(out_path)
                        && f.action == Some(AddedSourceFileAction::Overwrite)
                        && f.backup_digest == old_file.installed_digest
                    {
                        let is_downward_cycle = !is_self_same
                            && f.installed_digest == old_file.backup_digest
                            && f.installed_digest.as_deref() != pre_disk_digest;
                        if is_downward_cycle {
                            continue;
                        }
                        let entry = PrePass2Successor::OutOfGraph {
                            pkg_key: k.clone(),
                            path: out_path.clone(),
                        };
                        if f.installed_digest == f.backup_digest {
                            self_succs.push(entry);
                        } else {
                            real_succs.push(entry);
                        }
                    }
                }
                let chosen = if real_succs.len() <= 1 {
                    if !has_non_self_peer && !self_succs.is_empty() {
                        Some(self_succs.remove(0))
                    } else if (!has_non_self_peer || is_self_same) && real_succs.len() == 1 {
                        Some(real_succs.remove(0))
                    } else {
                        None
                    }
                } else {
                    None
                };
                match chosen {
                    Some(PrePass2Successor::InGraph {
                        item_idx: other_idx,
                        file_idx,
                    }) => {
                        let other_owner_key =
                            &graph.items[planned_items[other_idx].resolved_idx].key;
                        let (tracked_path, tracked_file) =
                            &mut per_item_stats[other_idx].tracked_files[file_idx];
                        let new_source = tracked_file
                            .source
                            .as_deref()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let adopted = transfer_file_provenance(
                            project_dir,
                            &project_root_canonical,
                            old_owner_key,
                            other_owner_key,
                            old_path,
                            tracked_path,
                            &new_source,
                            old_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                        tracked_file.action = adopted.action;
                        tracked_file.backup_path = adopted.backup_path;
                        tracked_file.backup_digest = adopted.backup_digest;
                        tracked_file.backup_mode = adopted.backup_mode;
                        handed_off = true;
                    }
                    Some(PrePass2Successor::OutOfGraph { pkg_key, path }) => {
                        let new_source = added_sources_state
                            .packages
                            .get(&pkg_key)
                            .and_then(|rec| rec.files.get(&path))
                            .and_then(|f| f.source.as_deref())
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let adopted = transfer_file_provenance(
                            project_dir,
                            &project_root_canonical,
                            old_owner_key,
                            &pkg_key,
                            old_path,
                            &path,
                            &new_source,
                            old_file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                        if let Some(co_file) = added_sources_state
                            .packages
                            .get_mut(&pkg_key)
                            .and_then(|rec| rec.files.get_mut(&path))
                        {
                            co_file.action = adopted.action;
                            co_file.backup_path = adopted.backup_path;
                            co_file.backup_digest = adopted.backup_digest;
                            co_file.backup_mode = adopted.backup_mode;
                        }
                        handed_off = true;
                    }
                    None => {}
                }
            }

            if handed_off {
                resolved_dropped_overwrites[drop_idx] = true;
                progress = true;
            }
        }
        if !progress {
            break;
        }
    }
    // Track which retained entries came from unresolved dropped overwrites so
    // `forced_successor_checks` can retire a dropped redundant successor cleanly.
    let mut retained_dropped_entries: HashSet<(usize, PathBuf)> = HashSet::new();
    for (drop_idx, (item_idx, old_path, old_file)) in dropped_overwrites.into_iter().enumerate() {
        if !resolved_dropped_overwrites[drop_idx] {
            retained_dropped_entries.insert((item_idx, old_path.clone()));
            per_item_stats[item_idx]
                .tracked_files
                .push((old_path, old_file));
        }
    }

    // Run `forced_successor_checks` AFTER Sub-pass 2A (so unresolved `Elsewhere`
    // dropped overwrites are already visible in `per_item_stats`). Require a
    // unique non-cyclic successor and validate any retired backup path.
    for (item_idx, manifest_path, old_d, new_d, prev_action, prev_backup_digest) in
        forced_successor_checks
    {
        let other_owns_old_d_in_graph = per_item_stats.iter().enumerate().any(|(other_idx, s)| {
            other_idx != item_idx
                && s.tracked_files.iter().any(|(p, f)| {
                    (p == &manifest_path
                        || migrated_from_by_item[other_idx].get(p) == Some(&manifest_path)
                        || alias_of_declared.get(p) == Some(&manifest_path))
                        && f.action.is_some()
                        && f.installed_digest.as_deref() == Some(old_d.as_str())
                })
        });
        let other_owns_old_d_out_of_graph = added_sources_state.packages.iter().any(|(k, rec)| {
            let out_path = renamed_out_of_graph_paths
                .get(&(k.clone(), manifest_path.clone()))
                .unwrap_or(&manifest_path);
            rec.files.get(out_path).is_some_and(|f| {
                f.action.is_some() && f.installed_digest.as_deref() == Some(old_d.as_str())
            })
        });
        if other_owns_old_d_in_graph || other_owns_old_d_out_of_graph {
            continue;
        }
        // Only downgrade a surviving successor when `prev` was `Create` or does
        // not form a repeated-digest cycle (`prev.backup_digest != Some(new_d)`).
        let can_downgrade_matching_new_d = prev_action == AddedSourceFileAction::Create
            || prev_backup_digest.as_deref() != Some(new_d.as_str());
        let mut succs: Vec<PrePass2Successor> = Vec::new();
        for (other_idx, stats) in per_item_stats.iter().enumerate() {
            if other_idx == item_idx {
                continue;
            }
            for (file_idx, (p, f)) in stats.tracked_files.iter().enumerate() {
                let path_matches = p == &manifest_path
                    || migrated_from_by_item[other_idx].get(p) == Some(&manifest_path)
                    || alias_of_declared.get(p) == Some(&manifest_path);
                let is_retained_drop = retained_dropped_entries.contains(&(other_idx, p.clone()));
                let digest_ok = (can_downgrade_matching_new_d
                    && f.installed_digest.as_deref() == Some(new_d.as_str()))
                    || (is_retained_drop && prev_action == AddedSourceFileAction::Create);
                if path_matches
                    && f.action == Some(AddedSourceFileAction::Overwrite)
                    && f.backup_digest.as_deref() == Some(old_d.as_str())
                    && digest_ok
                {
                    succs.push(PrePass2Successor::InGraph {
                        item_idx: other_idx,
                        file_idx,
                    });
                }
            }
        }
        if can_downgrade_matching_new_d {
            for (k, rec) in &added_sources_state.packages {
                let out_path = renamed_out_of_graph_paths
                    .get(&(k.clone(), manifest_path.clone()))
                    .unwrap_or(&manifest_path);
                if rec.files.get(out_path).is_some_and(|f| {
                    f.action == Some(AddedSourceFileAction::Overwrite)
                        && f.installed_digest.as_deref() == Some(new_d.as_str())
                        && f.backup_digest.as_deref() == Some(old_d.as_str())
                }) {
                    succs.push(PrePass2Successor::OutOfGraph {
                        pkg_key: k.clone(),
                        path: out_path.clone(),
                    });
                }
            }
        }
        if succs.len() == 1 {
            match succs.remove(0) {
                PrePass2Successor::InGraph {
                    item_idx: other_idx,
                    file_idx,
                } => {
                    let other_owner_key = &graph.items[planned_items[other_idx].resolved_idx].key;
                    let is_retained_drop = {
                        let (p, _) = &per_item_stats[other_idx].tracked_files[file_idx];
                        retained_dropped_entries.contains(&(other_idx, p.clone()))
                    };
                    let (p, f) = &mut per_item_stats[other_idx].tracked_files[file_idx];
                    retire_validated_backup(
                        &project_root_canonical,
                        other_owner_key,
                        p,
                        f,
                        &mut obsolete_transferred_backups,
                    )?;
                    if is_retained_drop {
                        per_item_stats[other_idx].tracked_files.remove(file_idx);
                    }
                }
                PrePass2Successor::OutOfGraph { pkg_key, path } => {
                    if let Some(f) = added_sources_state
                        .packages
                        .get_mut(&pkg_key)
                        .and_then(|rec| rec.files.get_mut(&path))
                    {
                        retire_validated_backup(
                            &project_root_canonical,
                            &pkg_key,
                            &path,
                            f,
                            &mut obsolete_transferred_backups,
                        )?;
                    }
                }
            }
        }
    }

    // Sub-pass 2B: dropped `Create` records downgrade a unique surviving
    // in-graph or out-of-graph `Overwrite` successor only when no dropped or
    // Pass-1-transferred self-same-digest `Overwrite` peer and no surviving
    // peer owns `old_file.installed_digest`.
    for (item_idx, old_path, old_file) in dropped_creates {
        if old_file.installed_digest.as_ref().is_some_and(|d| {
            dropped_or_transferred_self_same_overwrite_digests
                .contains(&(old_path.clone(), d.clone()))
        }) {
            continue;
        }
        let aliased_decl = alias_of_declared.get(&old_path);
        let has_peer_in_graph = (0..per_item_stats.len())
            .filter(|&i| i != item_idx)
            .any(|i| {
                per_item_stats[i].tracked_files.iter().any(|(p, f)| {
                    (p == &old_path
                        || migrated_from_by_item[i].get(p) == Some(&old_path)
                        || aliased_decl == Some(p))
                        && f.action.is_some()
                        && f.installed_digest == old_file.installed_digest
                })
            });
        let has_peer_out_of_graph = added_sources_state.packages.iter().any(|(k, rec)| {
            let out_path = renamed_out_of_graph_paths
                .get(&(k.clone(), old_path.clone()))
                .unwrap_or(&old_path);
            rec.files.get(out_path).is_some_and(|f| {
                f.action.is_some() && f.installed_digest == old_file.installed_digest
            })
        });
        if has_peer_in_graph || has_peer_out_of_graph {
            continue;
        }
        let mut succs: Vec<PrePass2Successor> = Vec::new();
        for (other_idx, stats) in per_item_stats.iter().enumerate() {
            if other_idx == item_idx {
                continue;
            }
            for (file_idx, (tracked_path, tracked_file)) in stats.tracked_files.iter().enumerate() {
                let path_matches = tracked_path == &old_path
                    || migrated_from_by_item[other_idx].get(tracked_path) == Some(&old_path)
                    || aliased_decl == Some(tracked_path);
                if path_matches
                    && tracked_file.action == Some(AddedSourceFileAction::Overwrite)
                    && tracked_file.backup_digest == old_file.installed_digest
                {
                    succs.push(PrePass2Successor::InGraph {
                        item_idx: other_idx,
                        file_idx,
                    });
                }
            }
        }
        for (k, rec) in &added_sources_state.packages {
            let out_path = renamed_out_of_graph_paths
                .get(&(k.clone(), old_path.clone()))
                .unwrap_or(&old_path);
            if rec.files.get(out_path).is_some_and(|f| {
                f.action == Some(AddedSourceFileAction::Overwrite)
                    && f.backup_digest == old_file.installed_digest
            }) {
                succs.push(PrePass2Successor::OutOfGraph {
                    pkg_key: k.clone(),
                    path: out_path.clone(),
                });
            }
        }
        if succs.len() == 1 {
            match succs.remove(0) {
                PrePass2Successor::InGraph {
                    item_idx: other_idx,
                    file_idx,
                } => {
                    let other_owner_key = &graph.items[planned_items[other_idx].resolved_idx].key;
                    let (tracked_path, tracked_file) =
                        &mut per_item_stats[other_idx].tracked_files[file_idx];
                    retire_validated_backup(
                        &project_root_canonical,
                        other_owner_key,
                        tracked_path,
                        tracked_file,
                        &mut obsolete_transferred_backups,
                    )?;
                }
                PrePass2Successor::OutOfGraph { pkg_key, path } => {
                    if let Some(co_file) = added_sources_state
                        .packages
                        .get_mut(&pkg_key)
                        .and_then(|rec| rec.files.get_mut(&path))
                    {
                        retire_validated_backup(
                            &project_root_canonical,
                            &pkg_key,
                            &path,
                            co_file,
                            &mut obsolete_transferred_backups,
                        )?;
                    }
                }
            }
        }
    }

    // Reconcile multi-item stale drops for paths NOT in `all_declared_paths`
    // (when multiple in-graph items all drop the same previously shared file
    // and no out-of-graph package owns it). Collapsing co-owned `Create` peers
    // onto dropping `Overwrite` peers and unwinding stacked layers before
    // Pass 2 prevents a `Create` peer from deleting a user file just restored
    // by an `Overwrite` peer and eliminates CLI argument-order dependence.
    let mut batch_dropped_stale: HashSet<(usize, PathBuf)> = HashSet::new();
    let mut batch_updated_stale: HashMap<(usize, PathBuf), AddedSourceFile> = HashMap::new();
    let mut batch_shared_stale: HashSet<PathBuf> = HashSet::new();
    let mut inherited_created_dirs_by_item: Vec<BTreeSet<PathBuf>> =
        vec![BTreeSet::new(); planned_items.len()];
    {
        let out_of_graph_paths: HashSet<PathBuf> = added_sources_state
            .packages
            .values()
            .flat_map(|r| r.files.keys().cloned())
            .collect();
        let mut stale_by_path: std::collections::BTreeMap<PathBuf, Vec<(usize, AddedSourceFile)>> =
            std::collections::BTreeMap::new();
        for (item_idx, previous_record) in previous_records.iter().enumerate() {
            let Some(prev) = previous_record.as_ref() else {
                continue;
            };
            let owner_key = &graph.items[planned_items[item_idx].resolved_idx].key;
            for (old_path, old_file) in &prev.files {
                if all_declared_paths.contains(old_path)
                    || out_of_graph_paths.contains(old_path)
                    || transferred_from_in_pass1.contains(&(owner_key.clone(), old_path.clone()))
                    || per_item_stats[item_idx].tracked_files.iter().any(|(p, _)| {
                        p == old_path || migrated_from_by_item[item_idx].get(p) == Some(old_path)
                    })
                {
                    continue;
                }
                stale_by_path
                    .entry(old_path.clone())
                    .or_default()
                    .push((item_idx, old_file.clone()));
            }
        }
        for (old_path, raw_entries) in stale_by_path {
            if raw_entries.len() < 2 {
                continue;
            }
            let disk_digest =
                match std::fs::symlink_metadata(project_root_canonical.join(&old_path)) {
                    Ok(meta) if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() => {
                        crate::added_sources_state::digest_file(
                            &project_root_canonical.join(&old_path),
                        )
                        .ok()
                    }
                    _ => None,
                };
            let mut dropped_for_path: Vec<usize> = Vec::new();
            // (item_idx, file, local_backup_available, was_promoted_from_overwrite)
            let mut entries: Vec<(usize, AddedSourceFile, bool, bool)> = raw_entries
                .into_iter()
                .map(|(idx, f)| {
                    let owner_key = &graph.items[planned_items[idx].resolved_idx].key;
                    let avail = f.action == Some(AddedSourceFileAction::Overwrite)
                        && local_backup_available(project_dir, owner_key, &old_path, &f);
                    (idx, f, avail, false)
                })
                .collect();
            loop {
                let mut progress = false;
                // Rule 1: drop a `Create(d)` peer while another active entry
                // in this batch owns digest `d`, EXCEPT when `Create(d)` sits
                // below an active `Overwrite(d2, bak=d)` (`d2 != d`) and no
                // other `Create(d)` or non-promoted `Overwrite(d, bak=d)` exists.
                let create_drop_pos = entries
                    .iter()
                    .enumerate()
                    .filter(|&(pos, (_, f, _, _))| {
                        if f.action != Some(AddedSourceFileAction::Create) {
                            return false;
                        }
                        let has_non_self_overwrite_above =
                            entries.iter().enumerate().any(|(op, (_, of, _, _))| {
                                op != pos
                                    && of.action == Some(AddedSourceFileAction::Overwrite)
                                    && of.backup_digest == f.installed_digest
                                    && of.installed_digest != f.installed_digest
                            });
                        entries
                            .iter()
                            .enumerate()
                            .any(|(op, (_, of, _, promoted))| {
                                op != pos
                                    && of.action.is_some()
                                    && of.installed_digest == f.installed_digest
                                    && (!*promoted
                                        || of.action == Some(AddedSourceFileAction::Create))
                                    && (!has_non_self_overwrite_above
                                        || of.action == Some(AddedSourceFileAction::Create)
                                        || of.backup_digest == f.installed_digest)
                            })
                    })
                    .min_by(|(_, (ia, _, _, _)), (_, (ib, _, _, _))| {
                        let ka = &graph.items[planned_items[*ia].resolved_idx].key;
                        let kb = &graph.items[planned_items[*ib].resolved_idx].key;
                        ka.cmp(kb)
                    })
                    .map(|(pos, _)| pos);
                if let Some(pos) = create_drop_pos {
                    let (dropped_idx, _, _, _) = entries.remove(pos);
                    dropped_for_path.push(dropped_idx);
                    batch_dropped_stale.insert((dropped_idx, old_path.clone()));
                    continue;
                }
                // Rule 2: promote a dropped `Overwrite` into its unique
                // successor in this batch (non-disk-matching and
                // self-same-digest layers first, never promoting a live
                // disk-matching top layer downward into a 2-cycle).
                let mut ow_order: Vec<usize> = entries
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, f, _, _))| f.action == Some(AddedSourceFileAction::Overwrite))
                    .map(|(pos, _)| pos)
                    .collect();
                ow_order.sort_by(|&a, &b| {
                    let (ia, fa, _, _) = &entries[a];
                    let (ib, fb, _, _) = &entries[b];
                    let on_disk_a =
                        u8::from(disk_digest.is_some() && fa.installed_digest == disk_digest);
                    let on_disk_b =
                        u8::from(disk_digest.is_some() && fb.installed_digest == disk_digest);
                    let self_a = u8::from(fa.backup_digest != fa.installed_digest);
                    let self_b = u8::from(fb.backup_digest != fb.installed_digest);
                    let ka = &graph.items[planned_items[*ia].resolved_idx].key;
                    let kb = &graph.items[planned_items[*ib].resolved_idx].key;
                    (on_disk_a, self_a, ka).cmp(&(on_disk_b, self_b, kb))
                });
                for pos in ow_order {
                    let (idx, ref file, avail, _) = entries[pos];
                    if !avail {
                        continue;
                    }
                    let owner_key = &graph.items[planned_items[idx].resolved_idx].key;
                    let is_self_same = file.backup_digest == file.installed_digest;
                    let has_non_self_peer =
                        entries.iter().enumerate().any(|(op, (_, of, _, _))| {
                            op != pos
                                && of.action.is_some()
                                && of.installed_digest == file.installed_digest
                                && !(of.action == Some(AddedSourceFileAction::Overwrite)
                                    && of.backup_digest == of.installed_digest)
                        });
                    let mut self_succs = Vec::new();
                    let mut real_succs = Vec::new();
                    for (op, (_, of, _, _)) in entries.iter().enumerate() {
                        if op == pos {
                            continue;
                        }
                        if of.action == Some(AddedSourceFileAction::Overwrite)
                            && of.backup_digest == file.installed_digest
                        {
                            let is_downward_cycle = !is_self_same
                                && of.installed_digest == file.backup_digest
                                && of.installed_digest != disk_digest;
                            if is_downward_cycle {
                                continue;
                            }
                            if of.installed_digest == of.backup_digest {
                                self_succs.push(op);
                            } else {
                                real_succs.push(op);
                            }
                        }
                    }
                    let target_pos = if real_succs.len() <= 1 {
                        if !has_non_self_peer && !self_succs.is_empty() {
                            Some(self_succs[0])
                        } else if (!has_non_self_peer || is_self_same) && real_succs.len() == 1 {
                            Some(real_succs[0])
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(tpos) = target_pos {
                        let target_idx = entries[tpos].0;
                        let target_owner_key =
                            &graph.items[planned_items[target_idx].resolved_idx].key;
                        let target_source = entries[tpos]
                            .1
                            .source
                            .as_deref()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let adopted = transfer_file_provenance(
                            project_dir,
                            &project_root_canonical,
                            owner_key,
                            target_owner_key,
                            &old_path,
                            &old_path,
                            &target_source,
                            file,
                            &mut tx,
                            &mut obsolete_transferred_backups,
                        )?;
                        entries[tpos].1.action = adopted.action;
                        entries[tpos].1.backup_path = adopted.backup_path;
                        entries[tpos].1.backup_digest = adopted.backup_digest;
                        entries[tpos].1.backup_mode = adopted.backup_mode;
                        entries[tpos].2 = true;
                        entries[tpos].3 = true;
                        let (dropped_idx, _, _, _) = entries.remove(pos);
                        dropped_for_path.push(dropped_idx);
                        batch_dropped_stale.insert((dropped_idx, old_path.clone()));
                        progress = true;
                        break;
                    }
                }
                if progress {
                    continue;
                }
                // Rule 3: downgrade a unique `Overwrite` successor when a
                // dropped `Create` has no remaining non-promoted same-digest peer.
                let mut create_downgrade = None;
                for (pos, (_, file, _, _)) in entries.iter().enumerate() {
                    if file.action != Some(AddedSourceFileAction::Create) {
                        continue;
                    }
                    let has_peer = entries
                        .iter()
                        .enumerate()
                        .any(|(op, (_, of, _, promoted))| {
                            op != pos
                                && of.action.is_some()
                                && of.installed_digest == file.installed_digest
                                && (!*promoted || of.action == Some(AddedSourceFileAction::Create))
                        });
                    if has_peer {
                        continue;
                    }
                    let succs: Vec<usize> = entries
                        .iter()
                        .enumerate()
                        .filter(|&(op, (_, of, _, _))| {
                            op != pos
                                && of.action == Some(AddedSourceFileAction::Overwrite)
                                && of.backup_digest == file.installed_digest
                        })
                        .map(|(op, _)| op)
                        .collect();
                    if succs.len() == 1 {
                        create_downgrade = Some((pos, succs[0]));
                        break;
                    }
                }
                if let Some((pos, tpos)) = create_downgrade {
                    let target_idx = entries[tpos].0;
                    let target_owner_key = &graph.items[planned_items[target_idx].resolved_idx].key;
                    retire_validated_backup(
                        &project_root_canonical,
                        target_owner_key,
                        &old_path,
                        &mut entries[tpos].1,
                        &mut obsolete_transferred_backups,
                    )?;
                    entries[tpos].2 = false;
                    let (dropped_idx, _, _, _) = entries.remove(pos);
                    dropped_for_path.push(dropped_idx);
                    batch_dropped_stale.insert((dropped_idx, old_path.clone()));
                    progress = true;
                }
                if !progress {
                    break;
                }
            }
            if entries.len() > 1 {
                batch_shared_stale.insert(old_path.clone());
            } else if entries.len() == 1 {
                // Transfer any owned ancestor directories for `old_path` from
                // dropped peers onto the winning item so empty directories get
                // pruned when the winner removes `old_path`.
                let winner_idx = entries[0].0;
                let path_ancestors = crate::added_sources_state::tracked_file_ancestor_directories(
                    std::iter::once(old_path.as_path()),
                );
                for dropped_idx in dropped_for_path {
                    if let Some(prev) = previous_records[dropped_idx].as_ref() {
                        for dir in &prev.created_directories {
                            if path_ancestors.contains(dir) {
                                inherited_created_dirs_by_item[winner_idx].insert(dir.clone());
                            }
                        }
                    }
                }
            }
            for (idx, file, _, _) in entries {
                batch_updated_stale.insert((idx, old_path.clone()), file);
            }
        }
    }

    for (item_idx, planned) in planned_items.iter().enumerate() {
        let resolved = &graph.items[planned.resolved_idx];
        let previous_record = previous_records[item_idx].as_ref();
        let stats = &mut per_item_stats[item_idx];

        let mut adjusted_previous = previous_record.cloned();
        let mut item_declared = all_declared_paths.clone();
        let mut preserved_batch_shared: Vec<crate::commands::add::StaleChange> = Vec::new();
        if let Some(adj) = adjusted_previous.as_mut() {
            let paths: Vec<PathBuf> = adj.files.keys().cloned().collect();
            for p in paths {
                if batch_dropped_stale.contains(&(item_idx, p.clone())) {
                    adj.files.remove(&p);
                } else if let Some(updated_file) =
                    batch_updated_stale.remove(&(item_idx, p.clone()))
                {
                    if batch_shared_stale.contains(&p) {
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
            project_dir,
            &project_root_canonical,
            project_ctx.workspace_matcher.as_ref(),
            &resolved.key,
            &added_sources_state,
            adjusted_previous.as_ref(),
            &item_declared,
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
    let mut orphan_disk_digests: HashMap<PathBuf, Option<String>> = HashMap::new();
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

        // Plan every file and `inserted: true` dependency handoff BEFORE
        // removing `orphan_key`. If any file or dependency cannot be handed off
        // cleanly without losing backups or dependency ownership, keep the
        // record in state intact.
        enum OrphanFileHandoff {
            KeepPeer,
            DowngradeSuccessor { target_key: String },
            TransferOverwrite { target_key: String },
        }
        let mut file_plans: Vec<(PathBuf, OrphanFileHandoff)> =
            Vec::with_capacity(orphan_record.files.len());
        let mut can_drop = true;
        for (path, old_file) in &orphan_record.files {
            let old_action = old_file.action.expect("checked above");
            let same_digest_peer = added_sources_state.packages.iter().find(|(k, rec)| {
                k.as_str() != orphan_key.as_str()
                    && rec.files.get(path).is_some_and(|f| {
                        f.action.is_some() && f.installed_digest == old_file.installed_digest
                    })
            });
            let same_digest_create_peer = added_sources_state
                .packages
                .iter()
                .find(|(k, rec)| {
                    k.as_str() != orphan_key.as_str()
                        && rec.files.get(path).is_some_and(|f| {
                            f.action == Some(AddedSourceFileAction::Create)
                                && f.installed_digest == old_file.installed_digest
                        })
                })
                .map(|(k, _)| k.clone());
            let overwrite_successors: Vec<String> = added_sources_state
                .packages
                .iter()
                .filter(|(k, rec)| {
                    k.as_str() != orphan_key.as_str()
                        && rec.files.get(path).is_some_and(|f| {
                            f.action == Some(AddedSourceFileAction::Overwrite)
                                && f.backup_digest == old_file.installed_digest
                        })
                })
                .map(|(k, _)| k.clone())
                .collect();

            match old_action {
                AddedSourceFileAction::Create => {
                    if same_digest_peer.is_some() {
                        file_plans.push((path.clone(), OrphanFileHandoff::KeepPeer));
                    } else if overwrite_successors.len() == 1 {
                        file_plans.push((
                            path.clone(),
                            OrphanFileHandoff::DowngradeSuccessor {
                                target_key: overwrite_successors[0].clone(),
                            },
                        ));
                    } else {
                        can_drop = false;
                        break;
                    }
                }
                AddedSourceFileAction::Overwrite => {
                    let is_self_same = old_file.backup_digest == old_file.installed_digest;
                    let disk_digest = orphan_disk_digests
                        .entry(path.clone())
                        .or_insert_with(|| {
                            let abs = project_root_canonical.join(path);
                            match std::fs::symlink_metadata(&abs) {
                                Ok(meta)
                                    if !lpm_common::is_symlink_or_junction(&meta)
                                        && meta.is_file() =>
                                {
                                    crate::added_sources_state::digest_file(&abs).ok()
                                }
                                _ => None,
                            }
                        })
                        .as_deref();
                    let has_non_self_peer = added_sources_state.packages.iter().any(|(k, rec)| {
                        k.as_str() != orphan_key.as_str()
                            && rec.files.get(path).is_some_and(|f| {
                                f.action.is_some()
                                    && f.installed_digest == old_file.installed_digest
                                    && !(f.action == Some(AddedSourceFileAction::Overwrite)
                                        && f.backup_digest == f.installed_digest)
                            })
                    });
                    let mut self_succs = Vec::new();
                    let mut real_succs = Vec::new();
                    for k in &overwrite_successors {
                        let Some(f) = added_sources_state
                            .packages
                            .get(k)
                            .and_then(|rec| rec.files.get(path))
                        else {
                            continue;
                        };
                        // Block 2-cycle downward promotion that would overwrite a
                        // lower layer's original backup when `k` is not on disk.
                        let is_downward_cycle = !is_self_same
                            && f.installed_digest == old_file.backup_digest
                            && f.installed_digest.as_deref() != disk_digest;
                        if is_downward_cycle {
                            continue;
                        }
                        if f.installed_digest != f.backup_digest {
                            real_succs.push(k.clone());
                        } else {
                            self_succs.push(k.clone());
                        }
                    }
                    let chosen_succ = if real_succs.len() <= 1 {
                        if !has_non_self_peer && !self_succs.is_empty() {
                            Some(self_succs.remove(0))
                        } else if (!has_non_self_peer || is_self_same) && real_succs.len() == 1 {
                            Some(real_succs.remove(0))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if !local_backup_available(project_dir, &orphan_key, path, old_file) {
                        can_drop = false;
                        break;
                    }
                    if let Some(peer_key) = same_digest_create_peer {
                        file_plans.push((
                            path.clone(),
                            OrphanFileHandoff::TransferOverwrite {
                                target_key: peer_key,
                            },
                        ));
                    } else if let Some(target_key) = chosen_succ {
                        file_plans.push((
                            path.clone(),
                            OrphanFileHandoff::TransferOverwrite { target_key },
                        ));
                    } else {
                        can_drop = false;
                        break;
                    }
                }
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
                OrphanFileHandoff::DowngradeSuccessor { target_key } => {
                    if let Some(co_file) = added_sources_state
                        .packages
                        .get_mut(&target_key)
                        .and_then(|rec| rec.files.get_mut(&path))
                    {
                        retire_validated_backup(
                            &project_root_canonical,
                            &target_key,
                            &path,
                            co_file,
                            &mut obsolete_transferred_backups,
                        )?;
                    }
                }
                OrphanFileHandoff::TransferOverwrite { target_key } => {
                    let new_source = added_sources_state
                        .packages
                        .get(&target_key)
                        .and_then(|rec| rec.files.get(&path))
                        .and_then(|f| f.source.as_deref())
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let adopted = transfer_file_provenance(
                        project_dir,
                        &project_root_canonical,
                        &orphan_key,
                        &target_key,
                        &path,
                        &path,
                        &new_source,
                        old_file,
                        &mut tx,
                        &mut obsolete_transferred_backups,
                    )?;
                    if let Some(co_file) = added_sources_state
                        .packages
                        .get_mut(&target_key)
                        .and_then(|rec| rec.files.get_mut(&path))
                    {
                        co_file.action = adopted.action;
                        co_file.backup_path = adopted.backup_path;
                        co_file.backup_digest = adopted.backup_digest;
                        co_file.backup_mode = adopted.backup_mode;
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
            let orphan_paths: HashSet<&Path> =
                orphan_record.files.keys().map(PathBuf::as_path).collect();
            for co_rec in added_sources_state.packages.values_mut() {
                if !co_rec
                    .files
                    .keys()
                    .any(|p| orphan_paths.contains(p.as_path()))
                {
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

    // Remove obsolete overwrite backups belonging to old owners whose files
    // were transferred in Pass 1, pre-Pass-2, or orphan-transitive cleanup,
    // skipping any backup path still referenced by a live record in state and
    // confining deletions strictly to regular files inside `.lpm/added-source-backups/`.
    let backup_dir_abs = project_root_canonical
        .join(".lpm")
        .join("added-source-backups");
    let live_backup_paths: HashSet<PathBuf> = added_sources_state
        .packages
        .values()
        .flat_map(|rec| rec.files.values())
        .filter_map(|f| f.backup_path.as_deref())
        .map(|bp| project_root_canonical.join(bp))
        .collect();
    let mut removed_obsolete_backups: HashSet<PathBuf> = HashSet::new();
    for old_backup in obsolete_transferred_backups {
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
/// shadow metadata) for both dry-run preview and real delivery, deterministically
/// preferring active records, top-of-chain layers, on-disk matches, and
/// `Overwrite` over `Create`.
struct PreviousGraphFileIndexes {
    by_path: HashMap<PathBuf, Vec<(String, AddedSourceFile)>>,
    by_id: HashMap<String, Vec<(PathBuf, String, AddedSourceFile)>>,
    shadowed_digests: HashSet<(String, String)>,
    out_of_graph_shadowed_digests: HashMap<(String, String), Vec<PathBuf>>,
    all_installed_digests: HashSet<(String, String)>,
}

fn local_backup_available(
    project_dir: &Path,
    owner_key: &str,
    manifest_path: &Path,
    file: &AddedSourceFile,
) -> bool {
    file.backup_path
        .as_deref()
        .and_then(|bp| {
            crate::added_sources_state::validate_recorded_backup_path(owner_key, manifest_path, bp)
                .ok()
        })
        .and_then(|rel| {
            crate::added_sources_state::local_backup(
                project_dir,
                &rel,
                file.backup_digest.as_deref(),
            )
            .ok()
            .flatten()
        })
        .is_some()
}

/// Validates `file.backup_path` through `validate_recorded_backup_path` before
/// downgrading `file` to `Create` and scheduling its backup for removal.
fn retire_validated_backup(
    project_root_canonical: &Path,
    owner_key: &str,
    manifest_path: &Path,
    file: &mut AddedSourceFile,
    obsolete_backups: &mut Vec<PathBuf>,
) -> Result<(), LpmError> {
    if let Some(bp) = file.backup_path.take() {
        let validated_rel = crate::added_sources_state::validate_recorded_backup_path(
            owner_key,
            manifest_path,
            &bp,
        )?;
        obsolete_backups.push(project_root_canonical.join(validated_rel));
    }
    file.action = Some(AddedSourceFileAction::Create);
    file.backup_digest = None;
    file.backup_mode = None;
    Ok(())
}

/// Checks whether `effective_previous` is shadowed by a live out-of-graph
/// `Overwrite` layer on the exact same physical file (shared between dry-run
/// preview and Pass 1).
/// - For a `Create(old_d)` record, nothing can sit below it, so any `Overwrite`
///   with `backup_digest == old_d && installed_digest != old_d` shadows it.
/// - For a non-self-same `Overwrite(old_d, bak)`, an `Overwrite` with
///   `backup_digest == old_d` shadows it only when that upper layer's
///   `installed_digest` matches the current disk bytes (so buried predecessors
///   in repeated-digest cycles never falsely shadow the live top owner).
fn is_shadowed_by_other_overwrite(
    project_root_canonical: &Path,
    manifest_path: &Path,
    dest_path: &Path,
    migrated_old_manifest_path: Option<&Path>,
    effective_previous: Option<&AddedSourceFile>,
    current_digest: Option<&str>,
    other_packages: &std::collections::BTreeMap<String, AddedSourceRecord>,
) -> Result<bool, LpmError> {
    let Some(prev) = effective_previous else {
        return Ok(false);
    };
    let Some(old_d) = prev.installed_digest.as_deref() else {
        return Ok(false);
    };
    let check_create = prev.action == Some(AddedSourceFileAction::Create);
    let check_overwrite = prev.action == Some(AddedSourceFileAction::Overwrite)
        && prev.backup_digest != prev.installed_digest;
    if !check_create && !check_overwrite {
        return Ok(false);
    }
    let manifest_id = portable_manifest_identity(manifest_path);
    for rec in other_packages.values() {
        for (other_path, f) in &rec.files {
            if f.action != Some(AddedSourceFileAction::Overwrite)
                || f.backup_digest.as_deref() != Some(old_d)
            {
                continue;
            }
            let shadows_by_digest = if check_create {
                f.installed_digest.as_deref() != Some(old_d)
            } else {
                current_digest.is_some() && f.installed_digest.as_deref() == current_digest
            };
            if !shadows_by_digest {
                continue;
            }
            let same_file = other_path == manifest_path
                || migrated_old_manifest_path == Some(other_path.as_path())
                || (portable_manifest_identity(other_path) == manifest_id
                    && classify_existing_alias(
                        &project_root_canonical.join(other_path),
                        dest_path,
                    )?
                    .is_some());
            if same_file {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Among matching out-of-graph owners, picks at most one top-most `Overwrite`
/// peer to receive a digest refresh when a `Create` peer updates the file.
/// Prefers a self-same-digest layer first, then an upper layer whose
/// `backup_digest` is another active owner's `installed_digest` over a bottom
/// layer whose `backup_digest` is an unmanaged user original.
fn pick_top_overwrite_peer(
    matching_other_owners: &[(String, PathBuf)],
    other_packages: &std::collections::BTreeMap<String, AddedSourceRecord>,
    all_installed_digests: &HashSet<(String, String)>,
) -> Option<(String, PathBuf)> {
    let overwrites: Vec<(&String, &PathBuf, &AddedSourceFile)> = matching_other_owners
        .iter()
        .filter_map(|(k, p)| {
            let f = other_packages.get(k)?.files.get(p)?;
            (f.action == Some(AddedSourceFileAction::Overwrite)).then_some((k, p, f))
        })
        .collect();
    if overwrites.is_empty() {
        return None;
    }
    if overwrites.len() == 1 {
        return Some((overwrites[0].0.clone(), overwrites[0].1.clone()));
    }
    overwrites
        .iter()
        .min_by(|(ka, pa, fa), (kb, pb, fb)| {
            let id_a = portable_manifest_identity(pa);
            let id_b = portable_manifest_identity(pb);
            let non_self_a = u8::from(fa.backup_digest != fa.installed_digest);
            let non_self_b = u8::from(fb.backup_digest != fb.installed_digest);
            let backup_not_layer_a = u8::from(!fa.backup_digest.as_ref().is_some_and(|bd| {
                fa.installed_digest.as_ref() != Some(bd)
                    && all_installed_digests.contains(&(id_a, bd.clone()))
            }));
            let backup_not_layer_b = u8::from(!fb.backup_digest.as_ref().is_some_and(|bd| {
                fb.installed_digest.as_ref() != Some(bd)
                    && all_installed_digests.contains(&(id_b, bd.clone()))
            }));
            (non_self_a, backup_not_layer_a, ka).cmp(&(non_self_b, backup_not_layer_b, kb))
        })
        .map(|(k, p, _)| ((*k).clone(), (*p).clone()))
}

fn build_previous_graph_file_indexes(
    planned_items: &[PlannedShadcnItem],
    graph_items: &[super::resolver::ResolvedShadcnItem],
    previous_records: &[Option<AddedSourceRecord>],
    other_packages: &std::collections::BTreeMap<String, AddedSourceRecord>,
) -> PreviousGraphFileIndexes {
    let mut shadowed_digests: HashSet<(String, String)> = HashSet::new();
    let mut out_of_graph_shadowed_digests: HashMap<(String, String), Vec<PathBuf>> = HashMap::new();
    let mut all_installed_digests: HashSet<(String, String)> = HashSet::new();
    for rec in previous_records.iter().flatten() {
        for (path, file) in &rec.files {
            let id = portable_manifest_identity(path);
            if file.action.is_some()
                && let Some(d) = &file.installed_digest
            {
                all_installed_digests.insert((id.clone(), d.clone()));
            }
            if file.action == Some(AddedSourceFileAction::Overwrite)
                && let Some(backup_digest) = &file.backup_digest
                && file.installed_digest.as_ref() != Some(backup_digest)
            {
                shadowed_digests.insert((id, backup_digest.clone()));
            }
        }
    }
    for rec in other_packages.values() {
        for (path, file) in &rec.files {
            let id = portable_manifest_identity(path);
            if file.action.is_some()
                && let Some(d) = &file.installed_digest
            {
                all_installed_digests.insert((id.clone(), d.clone()));
            }
            if file.action == Some(AddedSourceFileAction::Overwrite)
                && let Some(backup_digest) = &file.backup_digest
                && file.installed_digest.as_ref() != Some(backup_digest)
            {
                shadowed_digests.insert((id.clone(), backup_digest.clone()));
                out_of_graph_shadowed_digests
                    .entry((id, backup_digest.clone()))
                    .or_default()
                    .push(path.clone());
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
        shadowed_digests,
        out_of_graph_shadowed_digests,
        all_installed_digests,
    }
}

/// Transfers ownership and overwrite backup provenance when an update moves a
/// file from one item in the shadcn graph (`old_owner`) to another (`new_owner`).
#[expect(
    clippy::too_many_arguments,
    reason = "provenance transfer requires project paths, old/new owner keys, file metadata, and transaction handles"
)]
fn transfer_file_provenance(
    project_dir: &Path,
    project_root_canonical: &Path,
    old_owner: &str,
    new_owner: &str,
    old_manifest_path: &Path,
    new_manifest_path: &Path,
    new_source_path: &str,
    old_file: &AddedSourceFile,
    tx: &mut crate::manifest_tx::ManifestTransaction,
    obsolete_backups: &mut Vec<PathBuf>,
) -> Result<AddedSourceFile, LpmError> {
    let (action, old_backup_path, backup_digest, backup_mode) =
        validate_previous_file_provenance(project_dir, old_owner, old_manifest_path, old_file)?;
    let new_backup_path = match action {
        AddedSourceFileAction::Create => None,
        AddedSourceFileAction::Overwrite => {
            let old_rel = old_backup_path.ok_or_else(|| {
                LpmError::SourcePackage(format!(
                    "source state for '{}' is missing its overwrite backup",
                    old_manifest_path.display()
                ))
            })?;
            let old_abs = project_root_canonical.join(&old_rel);
            let new_rel =
                crate::added_sources_state::backup_path_for_file(new_owner, new_manifest_path);
            let new_abs = project_root_canonical.join(&new_rel);
            if new_abs != old_abs {
                if let Some(parent) = new_abs.parent() {
                    let backup_dirs = directories_to_create(project_root_canonical, parent);
                    crate::install_recovery::record_source_directories(&backup_dirs)?;
                    tx.remove_dirs_on_rollback(backup_dirs);
                }
                tx.snapshot_optional_path(&new_abs).map_err(LpmError::Io)?;
                crate::added_sources_state::write_backup(project_dir, &new_rel, &old_abs)?;
                tx.restore_only_if_current(&new_abs).map_err(LpmError::Io)?;
                obsolete_backups.push(old_abs);
            }
            Some(new_rel)
        }
    };
    Ok(AddedSourceFile {
        source: Some(PathBuf::from(new_source_path)),
        installed_digest: old_file.installed_digest.clone(),
        action: Some(action),
        backup_path: new_backup_path,
        backup_digest,
        backup_mode,
    })
}

fn portable_manifest_identity(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let nfc = lpm_common::names::composed(&normalized);
    let folded = lpm_common::names::fold_name(&nfc);
    lpm_common::names::composed(&folded.to_lowercase()).into_owned()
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

/// Component-wise strict case/NFC equality across normalized relative paths so
/// `MissingCaseAlias` never equates distinct filenames separated by invisible
/// characters (e.g. `foo\u{200b}.ts` vs `foo.ts`) or `ß` vs `ss`.
fn paths_case_or_nfc_only_equal(a: &Path, b: &Path) -> bool {
    let comps_a: Vec<_> = a.components().collect();
    let comps_b: Vec<_> = b.components().collect();
    if comps_a.len() != comps_b.len() {
        return false;
    }
    comps_a
        .iter()
        .zip(comps_b.iter())
        .all(|(ca, cb)| match (ca, cb) {
            (Component::Normal(oa), Component::Normal(ob)) => case_or_nfc_only_equal(oa, ob),
            _ => ca == cb,
        })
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
                if graph_declared_manifest_paths.contains(candidate)
                    || !paths_case_or_nfc_only_equal(candidate, manifest_path)
                {
                    continue;
                }
                if matches!(
                    std::fs::symlink_metadata(project_root_canonical.join(candidate)),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ) && let Some((k, v)) = record.files.get_key_value(candidate)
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
    let rank_candidate =
        |path: &Path, owner: &str, file: &AddedSourceFile, disk_digest: Option<&str>| {
            let id = portable_manifest_identity(path);
            let inactive = u8::from(file.action.is_none());
            let shadowed = u8::from(
                file.installed_digest
                    .as_ref()
                    .is_some_and(|d| indexes.shadowed_digests.contains(&(id.clone(), d.clone()))),
            );
            let disk_mismatch =
                u8::from(disk_digest.is_some() && file.installed_digest.as_deref() != disk_digest);
            let non_overwrite = u8::from(file.action != Some(AddedSourceFileAction::Overwrite));
            let backup_not_layer = u8::from(!file.backup_digest.as_ref().is_some_and(|bd| {
                file.installed_digest.as_ref() != Some(bd)
                    && indexes.all_installed_digests.contains(&(id, bd.clone()))
            }));
            (
                inactive,
                shadowed,
                disk_mismatch,
                non_overwrite,
                backup_not_layer,
                owner.to_string(),
            )
        };
    let is_shadowed_out_of_graph = |path: &Path, file: &AddedSourceFile, disk_d: Option<&str>| {
        let Some(disk_d) = disk_d else {
            return false;
        };
        file.installed_digest.as_deref() != Some(disk_d)
            && file.installed_digest.as_ref().is_some_and(|d| {
                indexes
                    .out_of_graph_shadowed_digests
                    .get(&(portable_manifest_identity(path), d.clone()))
                    .is_some_and(|paths| {
                        paths.iter().any(|other_path| {
                            other_path == path
                                || classify_existing_alias(
                                    &project_root_canonical.join(other_path),
                                    dest_path,
                                )
                                .ok()
                                .flatten()
                                .is_some()
                        })
                    })
            })
    };

    if let Some(entries) = indexes.by_path.get(manifest_path) {
        let eligible: Vec<&(String, AddedSourceFile)> = entries
            .iter()
            .filter(|(owner, _)| owner != current_owner)
            .collect();
        if !eligible.is_empty() {
            let disk_digest = match std::fs::symlink_metadata(dest_path) {
                Ok(meta) if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() => {
                    crate::added_sources_state::digest_file(dest_path).ok()
                }
                _ => None,
            };
            let best = eligible
                .into_iter()
                .filter(|(_, file)| {
                    !is_shadowed_out_of_graph(manifest_path, file, disk_digest.as_deref())
                })
                .min_by_key(|(owner, file)| {
                    rank_candidate(manifest_path, owner, file, disk_digest.as_deref())
                });
            if let Some((owner, file)) = best {
                return Ok(Some((
                    manifest_path.to_path_buf(),
                    owner.clone(),
                    file.clone(),
                    PreviousFileMatchKind::Exact,
                )));
            }
        }
    }
    let Some(bucket) = indexes.by_id.get(&target_id) else {
        return Ok(None);
    };
    match std::fs::symlink_metadata(dest_path) {
        Ok(meta) if !lpm_common::is_symlink_or_junction(&meta) && meta.is_file() => {
            let mut dest_digest_cache: Option<Option<String>> = None;
            let disk_digest = crate::added_sources_state::digest_file(dest_path).ok();
            let mut matches: Vec<(PathBuf, String, AddedSourceFile, PreviousFileMatchKind)> =
                Vec::new();
            for (old_path, owner, file) in bucket {
                if owner == current_owner
                    || graph_declared_manifest_paths.contains(old_path)
                    || is_shadowed_out_of_graph(old_path, file, disk_digest.as_deref())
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
            Ok(matches
                .into_iter()
                .min_by_key(|(p, o, f, _)| rank_candidate(p, o, f, disk_digest.as_deref())))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut matches: Vec<(PathBuf, String, AddedSourceFile, PreviousFileMatchKind)> =
                Vec::new();
            for (old_path, owner, file) in bucket {
                if owner == current_owner
                    || graph_declared_manifest_paths.contains(old_path)
                    || !paths_case_or_nfc_only_equal(old_path, manifest_path)
                {
                    continue;
                }
                if matches!(
                    std::fs::symlink_metadata(project_root_canonical.join(old_path)),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ) {
                    matches.push((
                        old_path.clone(),
                        owner.clone(),
                        file.clone(),
                        PreviousFileMatchKind::MissingCaseAlias,
                    ));
                }
            }
            Ok(matches
                .into_iter()
                .min_by_key(|(p, o, f, _)| rank_candidate(p, o, f, None)))
        }
        _ => Ok(None),
    }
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
}
